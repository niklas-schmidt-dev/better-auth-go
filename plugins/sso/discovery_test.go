package sso_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
)

const document = "/.well-known/openid-configuration"

// TestDiscovery covers what a registration takes from the discovery document.
func TestDiscovery(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		issuer    string // the default is that of the fake
		discovery object // changes to the document
		config    object
		want      object // members of the stored configuration
	}{
		"everything": {want: object{
			"issuer": issuer, "authorizationEndpoint": issuer + "/authorize", "tokenEndpoint": issuer + "/token", "userInfoEndpoint": issuer + "/userinfo",
			"jwksEndpoint": issuer + "/jwks", "discoveryEndpoint": issuer + document, "tokenEndpointAuthentication": "client_secret_basic", "pkce": true,
			"clientId": "corp-client", "clientSecret": "corp-secret",
		}},
		"own values win": {
			config: object{"tokenEndpoint": issuer + "/own", "tokenEndpointAuthentication": "client_secret_post", "scopes": []string{"openid"}},
			want:   object{"tokenEndpoint": issuer + "/own", "tokenEndpointAuthentication": "client_secret_post", "jwksEndpoint": issuer + "/jwks", "scopes": []any{"openid"}},
		},
		"own private_key_jwt": {config: object{"tokenEndpointAuthentication": "private_key_jwt"}, want: object{"tokenEndpointAuthentication": "private_key_jwt"}},
		"without userinfo":    {discovery: object{"userinfo_endpoint": nil}, want: object{"userInfoEndpoint": nil}},
		"unknown members":     {discovery: object{"x": object{}, "scopes_supported": nil}, want: object{"jwksEndpoint": issuer + "/jwks"}},
		"relative paths": {
			discovery: object{"authorization_endpoint": "/oauth/authorize", "token_endpoint": "/oauth/token", "jwks_uri": "keys", "userinfo_endpoint": "/me"},
			want:      object{"authorizationEndpoint": issuer + "/oauth/authorize", "tokenEndpoint": issuer + "/oauth/token", "jwksEndpoint": issuer + "/keys", "userInfoEndpoint": issuer + "/me"},
		},
		"only post":               {discovery: object{"token_endpoint_auth_methods_supported": []string{"client_secret_post"}}, want: object{"tokenEndpointAuthentication": "client_secret_post"}},
		"only private_key_jwt":    {discovery: object{"token_endpoint_auth_methods_supported": []string{"tls_client_auth", "private_key_jwt"}}, want: object{"tokenEndpointAuthentication": "private_key_jwt"}},
		"private_key_jwt or less": {discovery: object{"token_endpoint_auth_methods_supported": []string{"private_key_jwt", "client_secret_basic"}}, want: object{"tokenEndpointAuthentication": "client_secret_basic"}},
		"only mutual TLS":         {discovery: object{"token_endpoint_auth_methods_supported": []string{"tls_client_auth"}}, want: object{"tokenEndpointAuthentication": "client_secret_basic"}},
		"empty list of methods":   {discovery: object{"token_endpoint_auth_methods_supported": []string{}}, want: object{"tokenEndpointAuthentication": "client_secret_basic"}},
		"no list of methods":      {discovery: object{"token_endpoint_auth_methods_supported": nil}, want: object{"tokenEndpointAuthentication": "client_secret_basic"}},
		"issuer with a path": {issuer: issuer + "/tenant/", discovery: object{"issuer": issuer + "/tenant/", "token_endpoint": "/token"}, want: object{
			"discoveryEndpoint": issuer + "/tenant" + document, "tokenEndpoint": issuer + "/tenant/token",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, sso.Config{ResolvePrivateKey: noKey})
			s.idp.Discovery = c.discovery
			in := oidc(c.config, nil)
			if c.issuer != "" {
				in["issuer"] = c.issuer
				served := betterauthtest.NewIdentityProvider(issuer)
				served.Discovery = c.discovery
				s.idp.Handle("/tenant"+document, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					r.URL.Path = document
					served.ServeHTTP(w, r)
				}))
			}
			s.register(t, in)
			got := stored(t, s.provider(t, "corp").OIDCConfig)
			for name, want := range c.want {
				equalJSON(t, got[name], want)
			}
		})
	}
}

func TestDiscoveryByteOrderMark(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{})
	plain := betterauthtest.NewIdentityProvider(issuer)
	s.idp.Handle(document, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("\ufeff"))
		plain.ServeHTTP(w, r)
	}))
	s.register(t, oidc(nil, nil))
}

func TestDiscoveryErrors(t *testing.T) {
	t.Parallel()
	answer := func(status int, body string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
	}
	untrusted := "https://elsewhere.example.org"
	for name, c := range map[string]struct {
		in            object
		discovery     object
		handler       http.Handler
		status        int
		code, message string
	}{
		"not found":      {handler: http.NotFoundHandler(), status: 400, code: "discovery_not_found", message: "OIDC discovery endpoint not found. The issuer may not support OIDC discovery, or the URL is incorrect. Discovery endpoint not found"},
		"408":            {handler: answer(408, "{}"), status: 502, code: "discovery_timeout", message: "OIDC discovery timed out: Discovery request timed out"},
		"server error":   {handler: answer(500, "{}"), status: 502, code: "discovery_unexpected_error", message: "OIDC discovery failed: Unexpected discovery error: Internal Server Error"},
		"empty":          {handler: answer(200, " "), status: 400, code: "discovery_invalid_json", message: "OIDC discovery returned invalid data: Discovery endpoint returned an empty response"},
		"HTML":           {handler: answer(200, "<html>"), status: 400, code: "discovery_invalid_json", message: "OIDC discovery returned invalid data: Discovery endpoint returned invalid JSON"},
		"redirect":       {handler: http.RedirectHandler("/other", http.StatusFound), status: 400, code: "oidc_endpoint_redirect", message: "The discoveryEndpoint (" + issuer + document + ") returned an HTTP 302 redirect. Configure the final OIDC endpoint URL instead of a redirecting URL."},
		"other issuer":   {discovery: object{"issuer": "https://evil.example.com"}, status: 400, code: "issuer_mismatch", message: `OIDC issuer mismatch: Discovered issuer "https://evil.example.com" does not match configured issuer "` + issuer + `"`},
		"slash found":    {discovery: object{"issuer": issuer + "/"}, status: 400, code: "issuer_mismatch", message: `OIDC issuer mismatch: Discovered issuer "` + issuer + `/" does not match configured issuer "` + issuer + `"`},
		"slash given":    {in: object{"issuer": issuer + "/"}, status: 400, code: "issuer_mismatch", message: `OIDC issuer mismatch: Discovered issuer "` + issuer + `" does not match configured issuer "` + issuer + `/"`},
		"no issuer":      {discovery: object{"issuer": nil}, status: 400, code: "discovery_incomplete", message: "OIDC discovery document is missing required fields: Discovery document is missing required fields: issuer"},
		"no authorize":   {discovery: object{"authorization_endpoint": ""}, status: 400, code: "discovery_incomplete", message: "OIDC discovery document is missing required fields: Discovery document is missing required fields: authorization_endpoint"},
		"no token":       {discovery: object{"token_endpoint": nil}, status: 400, code: "discovery_incomplete", message: "OIDC discovery document is missing required fields: Discovery document is missing required fields: token_endpoint"},
		"no keys":        {discovery: object{"jwks_uri": nil}, status: 400, code: "discovery_incomplete", message: "OIDC discovery document is missing required fields: Discovery document is missing required fields: jwks_uri"},
		"a list":         {handler: answer(200, "[]"), status: 400, code: "discovery_incomplete", message: "OIDC discovery document is missing required fields: Discovery document is missing required fields: issuer, authorization_endpoint, token_endpoint, jwks_uri"},
		"untrusted":      {in: object{"issuer": untrusted}, status: 400, code: "discovery_untrusted_origin", message: `Untrusted OIDC discovery URL: The main discovery endpoint "` + untrusted + document + `" is not trusted by your trusted origins configuration.`},
		"foreign token":  {discovery: object{"token_endpoint": untrusted + "/token"}, status: 400, code: "discovery_untrusted_origin", message: `Untrusted OIDC discovery URL: The token_endpoint "` + untrusted + `/token" is not trusted by your trusted origins configuration.`},
		"foreign logout": {discovery: object{"end_session_endpoint": untrusted + "/x"}, status: 400, code: "discovery_untrusted_origin", message: `Untrusted OIDC discovery URL: The end_session_endpoint "` + untrusted + `/x" is not trusted by your trusted origins configuration.`},
		"unreachable":    {in: object{"issuer": "https://app.example.com"}, status: 502, code: "discovery_unexpected_error", message: "OIDC discovery failed: Unexpected error during discovery: fetch failed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, sso.Config{})
			s.idp.Discovery = c.discovery
			if c.handler != nil {
				s.idp.Handle(document, c.handler)
			}
			r := s.SignIn(t).Post(t, "/sso/register", oidc(nil, c.in)).Want(t, c.status)
			if r.Code() != c.code || r.Message() != c.message {
				t.Errorf("code %q, message %q", r.Code(), r.Message())
			}
			if n := s.count[sso.Provider](t); n != 0 {
				t.Errorf("%d providers", n)
			}
			for _, r := range s.Network.Requests("elsewhere.example.org") {
				t.Errorf("%s %s", r.Method, r.URL)
			}
		})
	}
}

// TestDiscoveryAtSignIn covers providers that are stored without some endpoints.
func TestDiscoveryAtSignIn(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{})
	owner := s.register(t, oidc(object{"skipDiscovery": true, "tokenEndpoint": issuer + "/token", "jwksEndpoint": issuer + "/jwks"}, nil))
	if got := stored(t, s.provider(t, "corp").OIDCConfig); got["authorizationEndpoint"] != nil {
		t.Fatalf("stored %v", got)
	}
	if browser, target := s.complete(t, object{"providerId": "corp"}); target != "/welcome" || signedIn(t, browser) != "ada@example.com" {
		t.Errorf("ended at %s", target)
	}
	// The endpoints are not written back.
	if got := stored(t, s.provider(t, "corp").OIDCConfig); got["authorizationEndpoint"] != nil {
		t.Errorf("stored %v", got)
	}
	browser := s.Client()
	u := signIn(t, browser, object{"providerId": "corp"})
	s.idp.Handle(document, http.NotFoundHandler())
	r := owner.Post(t, "/sign-in/sso", object{"providerId": "corp", "callbackURL": "/x"}).Want(t, 400)
	if r.Code() != "discovery_not_found" {
		t.Errorf("code %q", r.Code())
	}
	wantFailure(t, browser.Follow(t, u).Location(), "discovery_failed", "Discovery endpoint not found")
}

// TestInternalEndpoints covers providers that were stored before their hosts were
// refused, and names that point into the network of the server.
func TestInternalEndpoints(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		endpoint string
		message  string
	}{
		"metadata service": {"http://169.254.169.254/token", "The tokenEndpoint URL (http://169.254.169.254/token) is not publicly routable: 169.254.169.254. If this is an internal IdP, add its origin to trustedOrigins."},
		"loopback":         {"http://localhost:6379/token", "The tokenEndpoint URL (http://localhost:6379/token) is not publicly routable: localhost. If this is an internal IdP, add its origin to trustedOrigins."},
		"no URL":           {"gopher://x/1", `Invalid OIDC endpoint URL: The url "tokenEndpoint" must use the http or https supported protocols: gopher://x/1`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(func(p *sso.ConfiguredProvider) {
				p.OIDC.AuthorizationURL, p.OIDC.KeysURL, p.OIDC.TokenURL = issuer+"/authorize", issuer+"/jwks", c.endpoint
			})}})
			if r := s.Client().Post(t, "/sign-in/sso", object{"providerId": "corp", "callbackURL": "/x"}).Want(t, 400); r.Message() != c.message {
				t.Errorf("message %q", r.Message())
			}
			if n := len(s.Network.Requests("")); n != 0 {
				t.Errorf("%d requests", n)
			}
		})
	}

	t.Run("resolved address", func(t *testing.T) {
		t.Parallel()
		s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(func(p *sso.ConfiguredProvider) {
			p.OIDC.AuthorizationURL, p.OIDC.KeysURL, p.OIDC.TokenURL = issuer+"/authorize", issuer+"/jwks", "https://rebound.example.net/token"
		})}}, func(b *betterauth.Config) { b.LookupHost = resolveTo("169.254.169.254") })
		_, target := s.complete(t, object{"providerId": "corp"})
		if _, d := failure(t, target); !strings.Contains(d, `"rebound.example.net" resolves to a non-publicly-routable address (169.254.169.254)`) {
			t.Errorf("ended at %s", target)
		}
		if n := len(s.Network.Requests("rebound.example.net")); n != 0 {
			t.Errorf("%d requests", n)
		}
	})
}

// TestCompleteEndpoints covers providers with an endpoint that is not known, or
// that must not be called.
func TestCompleteEndpoints(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change  func(*sso.OIDCConfig)
		trusted bool
		message string // of the refusal
	}{
		"token endpoint":    {change: func(c *sso.OIDCConfig) { c.TokenURL = "" }, trusted: true},
		"keys":              {change: func(c *sso.OIDCConfig) { c.KeysURL = "" }, trusted: true},
		"untrusted issuer":  {change: func(c *sso.OIDCConfig) { c.KeysURL = "" }, message: `Untrusted OIDC discovery URL: The main discovery endpoint "https://other.example.org` + document + `" is not trusted by your trusted origins configuration.`},
		"internal token":    {change: func(c *sso.OIDCConfig) { c.TokenURL = "http://10.1.2.3/x" }, message: "The tokenEndpoint URL (http://10.1.2.3/x) is not publicly routable: 10.1.2.3. If this is an internal IdP, add its origin to trustedOrigins."},
		"internal userinfo": {change: func(c *sso.OIDCConfig) { c.UserInfoURL = "http://10.1.2.3/x" }, message: "The userInfoEndpoint URL (http://10.1.2.3/x) is not publicly routable: 10.1.2.3. If this is an internal IdP, add its origin to trustedOrigins."},
		"internal keys":     {change: func(c *sso.OIDCConfig) { c.KeysURL = "http://10.1.2.3/x" }, message: "The jwksEndpoint URL (http://10.1.2.3/x) is not publicly routable: 10.1.2.3. If this is an internal IdP, add its origin to trustedOrigins."},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			from := "https://other.example.org"
			if c.trusted {
				from = issuer
			}
			config := &sso.OIDCConfig{
				Issuer: from, ClientID: "corp-client", ClientSecret: "corp-secret",
				AuthorizationURL: from + "/authorize", TokenURL: from + "/token", KeysURL: from + "/jwks",
			}
			c.change(config)
			s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{{ID: "corp", Domain: "example.com", OIDC: config}}})
			if c.message != "" {
				if r := s.Client().Post(t, "/sign-in/sso", object{"providerId": "corp", "callbackURL": "/x"}).Want(t, 400); r.Message() != c.message {
					t.Errorf("message %q", r.Message())
				}
				return
			}
			if browser, target := s.complete(t, object{"providerId": "corp"}); signedIn(t, browser) != "ada@example.com" {
				t.Errorf("ended at %s", target)
			}
		})
	}
	// Of all endpoints that the server itself calls, the address is checked.
	for _, name := range []string{"token", "userinfo", "jwks"} {
		s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(func(p *sso.ConfiguredProvider) {
			c := p.OIDC
			c.AuthorizationURL, c.TokenURL, c.UserInfoURL, c.KeysURL = issuer+"/authorize", issuer+"/token", issuer+"/userinfo", issuer+"/jwks"
			*map[string]*string{"token": &c.TokenURL, "userinfo": &c.UserInfoURL, "jwks": &c.KeysURL}[name] = "https://rebound.example.net/" + name
		})}}, func(b *betterauth.Config) { b.LookupHost = resolveTo("10.1.2.3") })
		s.Network.Handle("rebound.example.net", s.idp)
		_, target := s.complete(t, object{"providerId": "corp"})
		if _, d := failure(t, target); !strings.Contains(d, "non-publicly-routable address (10.1.2.3)") || len(s.Network.Requests("rebound.example.net")) != 0 {
			t.Errorf("%s: ended at %s", name, target)
		}
	}
}

func TestCustomDiscoveryEndpoint(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{})
	doc := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = document
		betterauthtest.NewIdentityProvider(issuer).ServeHTTP(w, r)
	})
	s.idp.Handle(document, http.NotFoundHandler())
	s.idp.Handle("/custom", doc)
	s.register(t, oidc(object{"discoveryEndpoint": issuer + "/custom"}, nil))
	got := stored(t, s.provider(t, "corp").OIDCConfig)
	if got["discoveryEndpoint"] != issuer+"/custom" || got["tokenEndpoint"] != issuer+"/token" {
		t.Errorf("stored %v", got)
	}
}

// TestHostOfRequest covers a server without a base URL, which takes its own origin from
// each request. Whoever sends the request chooses the header Host, so that origin does
// not open the network of the server.
func TestHostOfRequest(t *testing.T) {
	t.Parallel()
	const internal = "https://169.254.169.254"
	s := start(t, sso.Config{}, func(c *betterauth.Config) { c.BaseURL = "" })
	metadata := betterauthtest.NewIdentityProvider(internal)
	s.Network.Add(metadata)
	browser := betterauthtest.NewClient(s.Auth, internal+"/api/auth", nil)
	browser.SignUp(t, betterauthtest.Credentials{Name: "User", Email: "someone@example.com", Password: "password1234"})
	for name, config := range map[string]object{
		"discovery":     nil,
		"own endpoints": {"skipDiscovery": true, "authorizationEndpoint": internal + "/authorize", "tokenEndpoint": internal + "/token", "jwksEndpoint": internal + "/jwks"},
	} {
		r := browser.Post(t, "/sso/register", oidc(config, object{"providerId": "internal", "issuer": internal}))
		if r.Status != http.StatusBadRequest {
			t.Errorf("%s: answered with %d %s", name, r.Status, r.Body)
		}
	}
	if sent := s.Network.Requests("169.254.169.254"); len(sent) > 0 {
		t.Errorf("%d requests to an internal host", len(sent))
	}
	// An origin that the operator has configured is another matter.
	s = start(t, sso.Config{}, func(c *betterauth.Config) {
		c.BaseURL = ""
		c.TrustedOriginsFunc = func(context.Context) ([]string, error) { return []string{internal}, nil }
	})
	s.Network.Add(metadata)
	browser = betterauthtest.NewClient(s.Auth, "https://auth.example.com/api/auth", nil)
	browser.SignUp(t, betterauthtest.Credentials{Name: "User", Email: "someone@example.com", Password: "password1234"})
	browser.Post(t, "/sso/register", oidc(nil, object{"providerId": "internal", "issuer": internal})).Want(t, http.StatusOK)
}
