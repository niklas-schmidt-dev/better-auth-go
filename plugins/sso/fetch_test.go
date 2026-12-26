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
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func never(string) bool  { return false }
func always(string) bool { return true }

// TestDialGuard covers names that point to an internal address. The server
// listens on loopback, so reaching it is the attack.
func TestDialGuard(t *testing.T) {
	t.Parallel()
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++; _, _ = w.Write([]byte("{}")) }))
	t.Cleanup(server.Close)
	address := server.Listener.Addr().String()
	dials := 0
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		dials++
		return new(net.Dialer).DialContext(ctx, network, address)
	}
	get := func(c *http.Client) error {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://idp.internal.example/token", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Do(req)
		if err == nil {
			_ = res.Body.Close()
		}
		return err
	}
	refused := func(err error) bool {
		e, ok := errors.AsType[*DiscoveryError](err)
		return ok && e.Code == DiscoveryPrivateHost && strings.Contains(e.Message, "tokenEndpoint") && strings.Contains(e.Message, "idp.internal.example") && strings.Contains(e.Message, "(127.0.0.1)")
	}

	f := newFetcher(&http.Client{Transport: &http.Transport{DialContext: dial}}, unknownHost)
	defer f.close()
	if err := get(f.clientFor(tokenEndpoint, never)); !refused(err) || hits != 0 || dials != 1 {
		t.Errorf("%d requests, %d connections, error %v", hits, dials, err)
	}
	if err := get(f.clientFor(tokenEndpoint, always)); err != nil || hits != 1 {
		t.Errorf("trusted: %d requests, error %v", hits, err)
	}
	// A connection of a trusted request must not be reused for one that is not.
	if err := get(f.clientFor(tokenEndpoint, never)); !refused(err) || hits != 1 {
		t.Errorf("after a trusted one: %d requests, error %v", hits, err)
	}

	// The name is looked up before a custom dialer sees it. If the dialer connects
	// to another address, that one counts as well.
	for lookup, want := range map[string]int{"127.0.0.1": 0, "93.184.216.34": 1} {
		dials = 0
		f := newFetcher(&http.Client{Transport: &http.Transport{DialContext: dial}}, answer(lookup))
		if err := get(f.clientFor(tokenEndpoint, never)); !refused(err) || hits != 1 || dials != want {
			t.Errorf("name of %s: %d requests, %d connections, error %v", lookup, hits, dials, err)
		}
		f.close()
	}

	// The dialer of the standard library checks before it connects.
	for _, c := range []*http.Client{{}, {Transport: &http.Transport{}}} {
		f := newFetcher(c, nil)
		ctx := context.WithValue(t.Context(), targetKey{}, target{tokenEndpoint, "http://idp.internal.example/token", "idp.internal.example"})
		if conn, err := f.guarded.DialContext(ctx, "tcp", address); !refused(err) {
			t.Errorf("connected to %v, error %v", conn, err)
		}
		f.close()
	}

	// A proxy may have an internal address, so the target is looked up instead.
	proxy, _ := url.Parse(server.URL)
	proxied := func(lookup lookupFunc) *fetcher {
		return newFetcher(&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}, lookup)
	}
	f = proxied(answer("127.0.0.1"))
	if err := get(f.clientFor(tokenEndpoint, never)); !refused(err) || hits != 1 {
		t.Errorf("proxy: %d requests, error %v", hits, err)
	}
	f.close()
	f = proxied(answer("93.184.216.34"))
	if err := get(f.clientFor(tokenEndpoint, never)); err != nil || hits != 2 {
		t.Errorf("proxy: %d requests, error %v", hits, err)
	}
	f.close()
	// The proxy may know a name that this server does not.
	f = proxied(unknownHost)
	if err := get(f.clientFor(tokenEndpoint, never)); err != nil || hits != 3 {
		t.Errorf("proxy and an unknown name: %d requests, error %v", hits, err)
	}
	f.close()
}

type lookupFunc = func(context.Context, string) ([]netip.Addr, error)

// answer is a lookup with the same addresses for every name.
func answer(addresses ...string) lookupFunc {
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

// TestOldDialers covers the fields that http.Transport had before those with a context,
// and still uses.
func TestOldDialers(t *testing.T) {
	t.Parallel()
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++; _, _ = w.Write([]byte("{}")) }))
	t.Cleanup(server.Close)
	dialed := ""
	dial := func(network, address string) (net.Conn, error) {
		dialed = address
		return net.Dial(network, server.Listener.Addr().String())
	}
	//lint:ignore SA1019 this is about the old fields
	f := newFetcher(&http.Client{Transport: &http.Transport{Dial: dial, DialTLS: dial}}, unknownHost)
	defer f.close()
	for url, address := range map[string]string{"http://idp.internal.example/token": "idp.internal.example:80", "https://idp.internal.example/token": "idp.internal.example:443"} {
		dialed = ""
		res, err := f.clientFor(tokenEndpoint, never).Get(url)
		if err == nil {
			_ = res.Body.Close()
		}
		if e, ok := errors.AsType[*DiscoveryError](err); !ok || e.Code != DiscoveryPrivateHost || dialed != address || hits != 0 {
			t.Errorf("%s: dialed %q, %d requests, error %v", url, dialed, hits, err)
		}
	}
}

// TestLookupGuard covers transports whose connections are out of reach.
func TestLookupGuard(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		url     string
		lookup  lookupFunc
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
