package sso

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func never(string) bool  { return false }
func always(string) bool { return true }

// TestGuard covers names that point to an internal address. What the transport
// does about them is tested in package netx.
func TestGuard(t *testing.T) {
	t.Parallel()
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++; _, _ = w.Write([]byte("{}")) }))
	t.Cleanup(server.Close)
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, server.Listener.Addr().String())
	}
	proxy, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	direct := &http.Transport{DialContext: dial, DisableKeepAlives: true}
	proxied := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true} // which has an internal address
	const internal, address = "resolves to a non-publicly-routable address (127.0.0.1)", "93.184.216.34"
	for name, c := range map[string]struct {
		transport *http.Transport
		lookup    netx.LookupFunc
		trusts    func(string) bool
		refusal   string // "" if the request is sent
	}{
		"internal address":                         {direct, answer("127.0.0.1"), never, internal},
		"public address":                           {direct, answer(address), never, ""},
		"trusted":                                  {direct, answer("127.0.0.1"), always, ""},
		"does not resolve":                         {direct, unknownHost, never, "could not be resolved"},
		"internal address and a proxy":             {proxied, answer("127.0.0.1"), never, internal},
		"public address and a proxy":               {proxied, answer(address), never, ""},
		"only the proxy may be able to resolve it": {proxied, unknownHost, never, ""},
	} {
		f, before := newFetcher(&http.Client{Transport: c.transport}, c.lookup), hits
		res, err := f.clientFor(tokenEndpoint, c.trusts).Get("http://idp.internal.example/token")
		if err == nil {
			_ = res.Body.Close()
		}
		f.close()
		if c.refusal == "" {
			if err != nil || hits != before+1 {
				t.Errorf("%s: %d requests, error %v", name, hits-before, err)
			}
			continue
		}
		e, ok := errors.AsType[*DiscoveryError](err)
		if err == nil || !strings.Contains(err.Error(), c.refusal) || hits != before || ok != (c.refusal == internal) {
			t.Errorf("%s: %d requests, error %v", name, hits-before, err)
		}
		if want := `The tokenEndpoint host "idp.internal.example" ` + internal + ". If this is an internal IdP, add its origin to trustedOrigins."; ok && (e.Code != DiscoveryPrivateHost || e.Message != want) {
			t.Errorf("%s: %s: %s", name, e.Code, e.Message)
		}
	}
	// A name can be private as written, and then has no address to speak of.
	if err := notPublic(jwksEndpoint, &netx.NotPublicError{Host: "idp.internal"}).Error(); !strings.HasSuffix(err, `The jwksEndpoint host "idp.internal" is not publicly routable. If this is an internal IdP, add its origin to trustedOrigins.`) {
		t.Error(err)
	}
}

// answer is a lookup with the same addresses for every name.
func answer(addresses ...string) netx.LookupFunc {
	return func(context.Context, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range addresses {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

func unknownHost(context.Context, string) ([]netip.Addr, error) {
	return nil, errors.New("no such host")
}

// TestLookupGuard covers transports whose connections are out of reach.
func TestLookupGuard(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		url     string
		lookup  netx.LookupFunc
		trusts  func(string) bool
		lookups int
		sent    bool
		code    DiscoveryCode // of the refusal, or "" if it is for want of an answer
	}{
		"public":                   {"https://idp.example.net/x", answer("93.184.216.34"), never, 1, true, ""},
		"loopback":                 {"https://idp.example.net/x", answer("127.0.0.1"), never, 1, false, DiscoveryPrivateHost},
		"link-local":               {"https://idp.example.net/x", answer("169.254.169.254"), never, 1, false, DiscoveryPrivateHost},
		"private":                  {"https://idp.example.net/x", answer("10.0.0.5"), never, 1, false, DiscoveryPrivateHost},
		"IPv6 loopback":            {"https://idp.example.net/x", answer("::1"), never, 1, false, DiscoveryPrivateHost},
		"IPv4 in IPv6":             {"https://idp.example.net/x", answer("::ffff:10.0.0.5"), never, 1, false, DiscoveryPrivateHost},
		"one of several":           {"https://idp.example.net/x", answer("93.184.216.34", "127.0.0.1"), never, 1, false, DiscoveryPrivateHost},
		"trusted":                  {"https://idp.internal/x", unknownHost, always, 0, true, ""},
		"public address":           {"https://93.184.216.34/x", unknownHost, never, 0, true, ""},
		"internal address":         {"https://169.254.169.254/x", unknownHost, never, 0, false, DiscoveryPrivateHost},
		"internal address, 1 part": {"https://2130706433/x", unknownHost, never, 0, false, DiscoveryPrivateHost},
		"does not resolve":         {"https://idp.example.net/x", unknownHost, never, 1, false, ""},
		"no address":               {"https://idp.example.net/x", answer(), never, 1, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lookups, sent := 0, false
			f := newFetcher(&http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				sent = true
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
			})}, func(ctx context.Context, host string) ([]netip.Addr, error) { lookups++; return c.lookup(ctx, host) })
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, c.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := f.clientFor(jwksEndpoint, c.trusts).Do(req)
			if err == nil {
				_ = res.Body.Close()
			}
			var code DiscoveryCode
			if e, ok := errors.AsType[*DiscoveryError](err); ok {
				code = e.Code
			}
			if sent != c.sent || (err == nil) != sent || lookups != c.lookups || code != c.code || unanswered(err) != (!sent && code == "") {
				t.Errorf("sent %v, %d lookups, error %v", sent, lookups, err)
			}
		})
	}
}

// TestRedirect covers an endpoint that sends the request elsewhere, possibly into
// the network of the server.
func TestRedirect(t *testing.T) {
	t.Parallel()
	requests := 0
	f := newFetcher(&http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"http://169.254.169.254/"}}, Body: http.NoBody, Request: r}, nil
	})}, nil)
	res, err := f.clientFor(jwksEndpoint, always).Get("https://idp.example.com/jwks")
	if err == nil {
		_ = res.Body.Close()
	}
	if e, ok := errors.AsType[*DiscoveryError](err); !ok || e.Code != DiscoveryRedirect || requests != 1 {
		t.Errorf("%d requests, error %v", requests, err)
	}
}

func TestDiscoveryTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := &Plugin{fetch: newFetcher(&http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		})}, nil)}
		began := time.Now()
		_, err := p.discover(t.Context(), "https://idp.example.com", &OIDCConfig{}, always)
		if e, ok := errors.AsType[*DiscoveryError](err); !ok || e.Code != DiscoveryTimeout || time.Since(began) != discoveryLimit {
			t.Errorf("after %v: %v", time.Since(began), err)
		}
	})
}

func TestKeySets(t *testing.T) {
	t.Parallel()
	f := newFetcher(&http.Client{Transport: roundTrip(nil)}, nil)
	var k keySets
	a := k.get(f, "https://a.example.com/jwks", false)
	if k.get(f, "https://a.example.com/jwks", false) != a {
		t.Error("the key set is not kept")
	}
	if k.get(f, "https://a.example.com/jwks", true) == a {
		t.Error("a trusted URL shares its key set with one that is not")
	}
	for i := range maxKeySets * 2 {
		k.get(f, "https://a.example.com/"+strings.Repeat("x", i%100)+string(rune('a'+i%26))+time.Duration(i).String(), false)
	}
	if len(k.sets) > maxKeySets {
		t.Errorf("%d key sets", len(k.sets))
	}
}

func TestResolveEndpoint(t *testing.T) {
	t.Parallel()
	const want = "https://idp.example.com/base/oauth2/token"
	for name, c := range map[string]struct{ endpoint, issuer, want, message string }{
		"absolute":              {want, "https://other.example.com", want, ""},
		"leading slash":         {"/oauth2/token", "https://idp.example.com/base", want, ""},
		"no leading slash":      {"oauth2/token", "https://idp.example.com/base", want, ""},
		"issuer with a slash":   {"/oauth2/token", "https://idp.example.com/base/", want, ""},
		"many slashes":          {"//oauth2/token", "https://idp.example.com/base//", want, ""},
		"issuer without a path": {"/token", "https://idp.example.com", "https://idp.example.com/token", ""},
		"issuer is no URL":      {"oauth2/token", "not-a-url", "", `The url "token_endpoint" must be valid: not-a-url`},
		"unsupported protocol":  {"not-a-url", "ftp://idp.example.com", "", `The url "token_endpoint" must use the http or https supported protocols: ftp://idp.example.com`},
	} {
		got, err := resolveEndpoint("token_endpoint", c.endpoint, c.issuer)
		if e, ok := errors.AsType[*DiscoveryError](err); got != c.want || ok != (c.message != "") || ok && (e.Code != DiscoveryInvalidURL || e.Message != c.message) {
			t.Errorf("%s: %q, error %v", name, got, err)
		}
	}
	for issuer, want := range map[string]string{
		"https://a.example.com": "https://a.example.com/.well-known/openid-configuration", "https://a.example.com/": "https://a.example.com/.well-known/openid-configuration",
		"https://a.example.com/x": "https://a.example.com/x/.well-known/openid-configuration", "https://a.example.com/x/": "https://a.example.com/x/.well-known/openid-configuration",
	} {
		if got := discoveryURL(issuer); got != want {
			t.Errorf("%s: %s", issuer, got)
		}
	}
}
