package genericoauth_test

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/genericoauth"
)

// flaky is a provider that is down until up is set. gate holds the next request
// for the document.
type flaky struct {
	*betterauthtest.IdentityProvider
	up      atomic.Bool
	fetches atomic.Int32
	gate    atomic.Pointer[chan struct{}]
}

func newFlaky() *flaky {
	f := &flaky{IdentityProvider: newIDP()}
	idp := newIDP()
	f.Handle("/.well-known/openid-configuration", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.fetches.Add(1)
		if gate := f.gate.Swap(nil); gate != nil {
			<-*gate
		}
		if !f.up.Load() {
			http.Error(w, "", http.StatusServiceUnavailable)
			return
		}
		idp.ServeHTTP(w, r)
	}))
	return f
}

func trySignIn(t *testing.T, srv *betterauthtest.Instance, provider string) error {
	t.Helper()
	res, err := srv.API.SignInSocial.Call(t.Context(), betterauth.SignInSocialInput{Provider: provider, CallbackURL: "/"})
	if err == nil && !strings.HasPrefix(res.URL, issuer+"/authorize?") {
		t.Errorf("sent to %s", res.URL)
	}
	return err
}

func TestDiscoveryRetry(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		idp := newFlaky()
		healthy := discovered(func(c *genericoauth.ProviderConfig) {
			c.ID, c.DiscoveryURL = "plain", ""
			c.AuthorizationURL = issuer + "/a"
			c.TokenURL = issuer + "/t"
		})
		srv := start(t, idp.IdentityProvider, []genericoauth.ProviderConfig{discovered(), healthy})
		if _, ok := srv.Provider("acme"); ok || idp.fetches.Load() != 1 {
			t.Fatalf("registered: %t after %d requests", ok, idp.fetches.Load())
		}
		if _, ok := srv.Provider("plain"); !ok {
			t.Error("the other provider is missing")
		}
		srv.SignIn(t) // the server works

		for range 2 {
			if err := trySignIn(t, srv, "acme"); !errors.Is(err, betterauth.ErrProviderNotFound) {
				t.Errorf("error %v", err)
			}
		}
		srv.Client().Get(t, "/ok") // names no provider
		if n := idp.fetches.Load(); n != 3 {
			t.Errorf("%d requests, want one per sign-in", n)
		}

		// A request that hangs does not hold up the next one.
		idp.up.Store(true)
		gate := make(chan struct{})
		idp.gate.Store(&gate)
		var hanging sync.WaitGroup
		hanging.Go(func() {
			if err := trySignIn(t, srv, "acme"); err != nil {
				t.Error(err)
			}
		})
		synctest.Wait()
		if err := trySignIn(t, srv, "acme"); err != nil {
			t.Error(err)
		}
		close(gate)
		hanging.Wait()
		if err := trySignIn(t, srv, "acme"); err != nil {
			t.Error(err)
		}
		if n := idp.fetches.Load(); n != 5 {
			t.Errorf("%d requests, want none once the document is there", n)
		}
	})
}

func TestDiscoveryTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		idp := newIDP()
		idp.Handle("/.well-known/openid-configuration", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
		started := time.Now()
		srv := start(t, idp, one(discovered()))
		if _, ok := srv.Provider("acme"); ok || time.Since(started) != 10*time.Second {
			t.Errorf("registered: %t after %s", ok, time.Since(started))
		}
	})
}

func TestDiscoveryDocument(t *testing.T) {
	t.Parallel()
	explicit := func(c *genericoauth.ProviderConfig) {
		c.AuthorizationURL, c.TokenURL = issuer+"/authorize", issuer+"/token"
	}
	verified := func(c *genericoauth.ProviderConfig) { c.RequireVerifiedIDToken = true }
	for name, test := range map[string]struct {
		document map[string]any // changes, nil if the request fails
		edit     func(*genericoauth.ProviderConfig)
		want     bool
		issuer   string
	}{
		"complete":                               {map[string]any{}, nil, true, issuer},
		"no authorization endpoint":              {map[string]any{"authorization_endpoint": nil}, nil, false, ""},
		"no token endpoint":                      {map[string]any{"token_endpoint": nil}, nil, false, ""},
		"no endpoints":                           {map[string]any{"token_endpoint": nil, "authorization_endpoint": nil}, nil, false, ""},
		"no endpoints but configured ones":       {map[string]any{"token_endpoint": nil, "authorization_endpoint": nil}, explicit, true, issuer},
		"no token endpoint but a function":       {map[string]any{"token_endpoint": nil}, func(c *genericoauth.ProviderConfig) { c.Exchange = exchangeNothing }, true, issuer},
		"unreachable":                            {nil, nil, false, ""},
		"unreachable but configured endpoints":   {nil, explicit, true, ""},
		"unreachable, verified tokens required":  {nil, func(c *genericoauth.ProviderConfig) { explicit(c); verified(c) }, false, ""},
		"no keys, verified tokens required":      {map[string]any{"jwks_uri": nil}, verified, false, ""},
		"no issuer, verified tokens required":    {map[string]any{"issuer": nil}, verified, false, ""},
		"no issuer":                              {map[string]any{"issuer": nil}, nil, false, ""},
		"another issuer, configured endpoints":   {map[string]any{"issuer": "https://other.test"}, explicit, false, ""},
		"no keys":                                {map[string]any{"jwks_uri": nil}, nil, true, issuer},
		"malformed key URL":                      {map[string]any{"jwks_uri": "https://[bad"}, nil, false, ""},
		"malformed issuer":                       {map[string]any{"issuer": "not a url"}, nil, false, ""},
		"relative key URL":                       {map[string]any{"jwks_uri": "/jwks"}, verified, true, issuer},
		"malformed issuer, configured endpoints": {map[string]any{"issuer": "not a url"}, explicit, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := newIDP()
			idp.Discovery = test.document
			if test.document == nil {
				idp.Handle("/.well-known/openid-configuration", http.NotFoundHandler())
			}
			config := discovered()
			if test.edit != nil {
				test.edit(&config)
			}
			srv := start(t, idp, one(config))
			p, ok := srv.Provider("acme")
			if ok != test.want {
				t.Fatalf("registered: %t, want %t", ok, test.want)
			}
			if ok && p.Policy().Issuer != test.issuer {
				t.Errorf("issuer %q, want %q", p.Policy().Issuer, test.issuer)
			}
			if !ok {
				return
			}
			if err := oauth.VerifyIDToken(t.Context(), p, "token", ""); errors.Is(err, oauth.ErrIDTokenNotSupported) == (test.issuer != "" && test.document["jwks_uri"] != nil || name == "complete" || strings.HasPrefix(name, "no endpoints but") || strings.HasPrefix(name, "no token endpoint but")) {
				t.Errorf("ID tokens: %v", err)
			}
		})
	}
}

// A document only counts for the issuer it was asked for.
func TestDiscoveredIssuer(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		url, configured string
		issuer          string
		want            bool
	}{
		"same":                                  {"/.well-known/openid-configuration", "", issuer, true},
		"slash at the end":                      {"/.well-known/openid-configuration", "", issuer + "/", true},
		"two slashes":                           {"/.well-known/openid-configuration", "", issuer + "//", false},
		"another tenant":                        {"/tenant-a/.well-known/openid-configuration", "", issuer + "/tenant-b", false},
		"another host":                          {"/.well-known/openid-configuration", "", "https://other.test", false},
		"another host that looks the same":      {"/.well-known/openid-configuration", "", "https://attacker@idp.test", false},
		"well-known path before the tenant":     {"/.well-known/oauth-authorization-server/tenant-a", "", issuer + "/tenant-a", true},
		"the same with a slash at the end":      {"/.well-known/oauth-authorization-server/tenant-a/", "", issuer + "/tenant-a", true},
		"another name for the tenant":           {"/acme.example/v2.0/.well-known/openid-configuration", issuer + "/7f0c2d4e/v2.0", issuer + "/7f0c2d4e/v2.0", true},
		"not the configured one":                {"/acme.example/v2.0/.well-known/openid-configuration", issuer + "/7f0c2d4e/v2.0", issuer + "/other/v2.0", false},
		"not exactly the configured one":        {"/.well-known/openid-configuration", issuer, issuer + "/", false},
		"no well-known URL":                     {"/oauth/metadata", "", issuer, false},
		"no well-known URL, configured":         {"/oauth/metadata", issuer, issuer, true},
		"no well-known URL and no issuer":       {"/oauth/metadata", "", "", false},
		"configured, but the document has none": {"/.well-known/openid-configuration", issuer, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := newIDP()
			document := object{"authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token"}
			if test.issuer != "" {
				document["issuer"] = test.issuer
			}
			idp.Handle(test.url, api(document, nil))
			srv := start(t, idp, one(discovered(func(c *genericoauth.ProviderConfig) { c.DiscoveryURL, c.Issuer = issuer+test.url, test.configured })))
			p, ok := srv.Provider("acme")
			if ok != test.want || ok && p.Policy().Issuer != test.issuer {
				t.Errorf("registered: %t, provider %+v", ok, p)
			}
			if err := trySignIn(t, srv, "acme"); errors.Is(err, betterauth.ErrProviderNotFound) == test.want {
				t.Errorf("error %v", err)
			}
		})
	}
}

// An unusable provider does not hide a built-in one with the same id.
func TestUnavailableProvider(t *testing.T) {
	t.Parallel()
	idp := newIDP()
	idp.Handle("/.well-known/openid-configuration", http.NotFoundHandler())
	srv := start(t, idp, one(discovered(func(c *genericoauth.ProviderConfig) { c.ID = "google" })))
	if p, ok := srv.Provider("google"); !ok || p.Name() != "Google" {
		t.Errorf("provider %v", p)
	}
}

func TestDiscoveryHeader(t *testing.T) {
	t.Parallel()
	const header = "X-Gate"
	for name, test := range map[string]struct {
		path    string // redirects to
		target  string
		keys    string
		want    bool
		sent    []string // paths that got the header
		without []string
	}{
		"keys on the same origin":    {"/.well-known/openid-configuration", "", issuer + "/jwks", true, []string{"/.well-known/openid-configuration", "/jwks"}, nil},
		"keys on another origin":     {"/.well-known/openid-configuration", "", "https://keys.test/jwks", true, []string{"/.well-known/openid-configuration"}, []string{"/jwks"}},
		"redirect within the origin": {"/moved", "/.well-known/openid-configuration", issuer + "/jwks", true, []string{"/moved", "/.well-known/openid-configuration", "/jwks"}, nil},
		"redirect to another origin": {"/moved", "https://keys.test/.well-known/openid-configuration", issuer + "/jwks", false, []string{"/moved"}, nil},
		"endless redirects":          {"/moved", "/moved", issuer + "/jwks", false, slices.Repeat([]string{"/moved"}, 6), nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := newIDP()
			idp.Discovery = map[string]any{"jwks_uri": test.keys}
			if test.target != "" {
				idp.Handle("/moved", http.RedirectHandler(test.target, http.StatusFound))
			}
			srv := start(t, idp, one(discovered(func(c *genericoauth.ProviderConfig) {
				c.DiscoveryURL, c.Issuer, c.DiscoveryHeader = issuer+test.path, issuer, http.Header{header: {"token"}}
			})), func(c *betterauth.Config) { network(c).Handle("keys.test", idp) })

			_, ok := srv.Provider("acme")
			if ok != test.want {
				t.Fatalf("registered: %t, want %t", ok, test.want)
			}
			if ok {
				token, err := idp.IDToken(nil)
				if err != nil {
					t.Fatal(err)
				}
				srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "acme", "idToken": map[string]any{"token": token}}).Want(t, 200)
			}
			var sent, without []string
			for _, r := range srv.Network.Requests("") {
				if r.Header.Get(header) == "token" {
					sent = append(sent, r.URL.Path)
				} else {
					without = append(without, r.URL.Path)
				}
			}
			if !slices.Equal(sent, test.sent) || !slices.Equal(without, test.without) {
				t.Errorf("the header was sent to %v and not to %v, want %v and %v", sent, without, test.sent, test.without)
			}
		})
	}
	t.Run("redirect without a header", func(t *testing.T) {
		t.Parallel()
		idp := newIDP()
		idp.Handle("/moved", http.RedirectHandler("https://keys.test/.well-known/openid-configuration", http.StatusFound))
		srv := start(t, idp, one(discovered(func(c *genericoauth.ProviderConfig) { c.DiscoveryURL, c.Issuer = issuer+"/moved", issuer })),
			func(c *betterauth.Config) { network(c).Handle("keys.test", idp) })
		if _, ok := srv.Provider("acme"); !ok {
			t.Error("a redirect was not followed")
		}
	})
}
