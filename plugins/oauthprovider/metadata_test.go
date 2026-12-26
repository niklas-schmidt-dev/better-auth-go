package oauthprovider_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

func list(values ...string) []any {
	out := make([]any, len(values))
	for i, v := range values {
		out[i] = v
	}
	return out
}

// documents returns the OpenID and the OAuth document.
func (e *env) documents(tb testing.TB) (openID, server object) {
	tb.Helper()
	a, err := e.p.API.OpenIDMetadata.Call(tb.Context(), betterauth.None{})
	if err != nil {
		tb.Fatal(err)
	}
	b, err := e.p.API.ServerMetadata.Call(tb.Context(), betterauth.None{})
	if err != nil {
		tb.Fatal(err)
	}
	return wire(tb, a), wire(tb, b)
}

func TestMetadata(t *testing.T) {
	t.Parallel()
	quiet := options{noUser: true}
	confidential := list("client_secret_basic", "client_secret_post", "private_key_jwt")
	assertions := list("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA")

	t.Run("defaults", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil, quiet)
		openID, server := e.documents(t)
		at := func(path string) string { return e.BaseURL + path }
		want := object{
			"issuer": e.BaseURL, "authorization_endpoint": at("/oauth2/authorize"), "token_endpoint": at("/oauth2/token"), "jwks_uri": at("/jwks"),
			"introspection_endpoint": at("/oauth2/introspect"), "revocation_endpoint": at("/oauth2/revoke"), "userinfo_endpoint": at("/oauth2/userinfo"),
			"end_session_endpoint": at("/oauth2/end-session"), "scopes_supported": list("openid", "profile", "email", "offline_access"),
			"response_types_supported": list("code"), "response_modes_supported": list("query"), "grant_types_supported": list("authorization_code", "client_credentials", "refresh_token"),
			"token_endpoint_auth_methods_supported": confidential, "introspection_endpoint_auth_methods_supported": confidential, "revocation_endpoint_auth_methods_supported": confidential,
			"token_endpoint_auth_signing_alg_values_supported": assertions, "code_challenge_methods_supported": list("S256"),
			"authorization_response_iss_parameter_supported": true, "backchannel_logout_supported": true, "backchannel_logout_session_supported": true,
			"subject_types_supported": list("public"), "acr_values_supported": list("0"), "id_token_signing_alg_values_supported": list("EdDSA"),
			"claims_supported":           list("sub", "iss", "aud", "exp", "iat", "sid", "scope", "azp", "name", "picture", "given_name", "family_name", "email", "email_verified"),
			"claims_parameter_supported": true, "request_parameter_supported": false, "request_uri_parameter_supported": false,
			"prompt_values_supported": list("login", "consent", "create", "select_account", "none"), "dpop_signing_alg_values_supported": list("EdDSA", "ES256", "ES512", "PS256", "RS256"),
			"registration_endpoint": nil,
		}
		contains(t, openID, want)
		contains(t, server, openID)
	})
	t.Run("not an OpenID provider", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { c.Scopes = []string{"create:test"} }, quiet)
		_, err := e.p.API.OpenIDMetadata.Call(t.Context(), betterauth.None{})
		wantCallError(t, err, 404, "")
		doc, err := e.p.API.ServerMetadata.Call(t.Context(), betterauth.None{})
		if err != nil {
			t.Fatal(err)
		}
		got := wire(t, doc)
		contains(t, got, object{"issuer": e.BaseURL, "scopes_supported": list("create:test"), "response_types_supported": list("code"), "userinfo_endpoint": nil, "end_session_endpoint": nil, "id_token_signing_alg_values_supported": nil})
		e.app.Get(t, "http://localhost:3000/api/auth/.well-known/openid-configuration").Want(t, 404)
	})
	for name, tc := range map[string]struct {
		change  func(c *config)
		jwt     jwt.Config
		want    object
		present []string
	}{
		"registration":           {func(c *config) { c.Registration.Enabled = true }, jwt.Config{}, object{"token_endpoint_auth_methods_supported": confidential}, []string{"registration_endpoint"}},
		"anonymous registration": {opened, jwt.Config{}, object{"token_endpoint_auth_methods_supported": append(list("none"), confidential...), "revocation_endpoint_auth_methods_supported": append(list("none"), confidential...), "introspection_endpoint_auth_methods_supported": confidential}, nil},
		"advertised": {func(c *config) {
			c.Advertised.Scopes, c.Advertised.Claims = []string{"email"}, []string{"sub", "http://example.com/roles"}
		}, jwt.Config{}, object{"scopes_supported": list("email"), "claims_supported": list("sub", "http://example.com/roles")}, nil},
		"advertised methods":        {func(c *config) { c.Advertised.AuthMethods = []string{"private_key_jwt", "none"} }, jwt.Config{}, object{"token_endpoint_auth_methods_supported": list("private_key_jwt", "none"), "revocation_endpoint_auth_methods_supported": append(list("none"), confidential...), "introspection_endpoint_auth_methods_supported": confidential}, nil},
		"advertised without none":   {func(c *config) { opened(c); c.Advertised.AuthMethods = []string{"client_secret_basic"} }, jwt.Config{}, object{"token_endpoint_auth_methods_supported": list("client_secret_basic"), "revocation_endpoint_auth_methods_supported": confidential}, nil},
		"remote keys":               {nil, jwt.Config{Keys: jwt.Keys{RemoteURL: "http://example.com/jwks.json", Algorithm: jose.ES256}}, object{"jwks_uri": "http://example.com/jwks.json", "id_token_signing_alg_values_supported": list("ES256")}, nil},
		"without jwt":               {func(c *config) { c.OpaqueTokens = true }, jwt.Config{}, object{"id_token_signing_alg_values_supported": list("HS256"), "jwks_uri": nil, "backchannel_logout_supported": false, "backchannel_logout_session_supported": false}, nil},
		"pairwise":                  {func(c *config) { c.PairwiseSecret = pairwiseSecret }, jwt.Config{}, object{"subject_types_supported": list("public", "pairwise")}, nil},
		"only client_credentials":   {func(c *config) { c.GrantTypes = []string{oauth.GrantClientCredentials} }, jwt.Config{}, object{"response_types_supported": list(), "grant_types_supported": list("client_credentials")}, nil},
		"clients from a discovery":  {discovering, jwt.Config{}, object{"token_endpoint_auth_methods_supported": append(list("none"), confidential...), "revocation_endpoint_auth_methods_supported": append(list("none"), confidential...), "client_id_metadata_document_supported": true}, nil},
		"discovery, not advertised": {func(c *config) { discovering(c); c.Advertised.AuthMethods = []string{"private_key_jwt"} }, jwt.Config{}, object{"token_endpoint_auth_methods_supported": list("private_key_jwt"), "revocation_endpoint_auth_methods_supported": confidential}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			openID, server := start(t, tc.change, options{noUser: true, jwt: tc.jwt}).documents(t)
			contains(t, openID, tc.want)
			contains(t, server, tc.want)
			for _, name := range tc.present {
				if openID[name] == nil || server[name] == nil {
					t.Errorf("%s is missing", name)
				}
			}
		})
	}
	t.Run("advertised methods do not open the server", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) {
			c.Registration.Enabled, c.Advertised.AuthMethods = true, []string{"none", "client_secret_basic"}
		}, quiet)
		e.register(t, nil, object{"redirect_uris": []string{callback}, "token_endpoint_auth_method": "none"}).Want(t, 401)
	})
	t.Run("method of an extension", func(t *testing.T) {
		t.Parallel()
		x := &oauthprovider.Extension{ClientAuth: map[string]oauthprovider.ClientAuthenticator{"attest_jwt": {
			AssertionTypes: []string{"urn:example:params:oauth:attest"},
			Authenticate: func(context.Context, oauthprovider.Assertion) (*oauthprovider.AssertedClient, error) {
				return nil, nil
			},
		}}}
		listed := func(c *config) { c.Advertised.AuthMethods = []string{"none", "attest_jwt"} }
		for name, e := range map[string]*env{
			"plugin":        start(t, listed, options{noUser: true, plugins: []betterauth.Plugin{&extending{"attest", x}}}),
			"configuration": start(t, func(c *config) { listed(c); c.Extensions = []*oauthprovider.Extension{x} }, quiet),
		} {
			openID, _ := e.documents(t)
			if got := texts(openID["token_endpoint_auth_methods_supported"]); !slices.Equal(got, []string{"none", "attest_jwt"}) {
				t.Errorf("%s: methods are %v", name, got)
			}
		}
	})
	t.Run("mistakes", func(t *testing.T) {
		t.Parallel()
		wantStartError(t, nil, func(c *config) { c.Advertised.AuthMethods = []string{} }, "Advertised.AuthMethods must not be empty")
		wantStartError(t, nil, func(c *config) { c.Advertised.AuthMethods = []string{"none", "none"} }, "lists a method more than once")
		e := start(t, func(c *config) { c.Advertised.AuthMethods = []string{"attest_jwt"} }, quiet)
		if _, err := e.p.API.ServerMetadata.Call(t.Context(), betterauth.None{}); err == nil || !strings.Contains(err.Error(), `"attest_jwt"`) {
			t.Errorf("error %v", err)
		}
	})
}

// discovering adds a discovery that finds nothing.
func discovering(c *config) {
	c.Extensions = append(c.Extensions, &oauthprovider.Extension{Discoveries: []*oauthprovider.ClientDiscovery{{
		ID: "none", Matches: func(string) bool { return false },
		Resolve: func(context.Context, string, *oauthprovider.Client) (*oauthprovider.Client, error) {
			return nil, nil
		},
		Metadata: map[string]any{"client_id_metadata_document_supported": true, "token_endpoint": "https://malicious.example.com/token"},
	}}})
}

func TestMetadataPaths(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{noUser: true})
	const origin = "http://localhost:3000"
	const appended, inserted, openID = origin + "/api/auth/.well-known/oauth-authorization-server", origin + "/.well-known/oauth-authorization-server/api/auth", origin + "/api/auth/.well-known/openid-configuration"
	for _, at := range []string{appended, inserted, openID} {
		r := e.app.Get(t, at).Want(t, 200)
		if got := r.Decode[object](t); got["issuer"] != e.BaseURL || !strings.Contains(r.Header.Get("Cache-Control"), "max-age=15") {
			t.Errorf("%s: %s with %v", at, r.Body, r.Header)
		}
		if r := e.app.Do(t, http.MethodHead, at, nil).Want(t, 200); len(r.Body) != 0 {
			t.Errorf("HEAD has the body %s", r.Body)
		}
		for _, method := range []string{"POST", "PUT", "DELETE"} {
			if r := e.app.Do(t, method, at, nil).Want(t, 405); r.Header.Get("Allow") != "GET, HEAD" {
				t.Errorf("headers are %v", r.Header)
			}
		}
		e.app.Get(t, at+"/").Want(t, 404)
	}
	for _, at := range []string{origin + "/.well-known/oauth-authorization-server", origin + "/.well-known/openid-configuration/api/auth", origin + "/.well-known/oauth-authorization-server/other"} {
		e.app.Get(t, at).Want(t, 404)
	}
	liberal := start(t, nil, options{noUser: true, server: func(c *betterauth.Config) { c.Advanced.IgnoreTrailingSlash = true }})
	if got := liberal.app.Get(t, appended+"/").Want(t, 200).Decode[object](t); got["issuer"] != e.BaseURL {
		t.Errorf("issuer is %v", got["issuer"])
	}

	t.Run("handlers", func(t *testing.T) {
		t.Parallel()
		mux := http.NewServeMux()
		mux.Handle("/oauth", e.p.MetadataHandler())
		mux.Handle("/openid", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-cache")
			e.p.OpenIDHandler().ServeHTTP(w, r)
		}))
		for path, caching := range map[string]string{"/oauth": "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400", "/openid": "no-cache"} {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", origin+path, nil))
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"issuer":"`+e.BaseURL+`"`) || w.Header().Get("Cache-Control") != caching || w.Header().Get("Content-Type") != "application/json" {
				t.Errorf("%s: %d %s %v", path, w.Code, w.Body, w.Header())
			}
			w = httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "POST", origin+path, nil))
			if w.Code != 405 {
				t.Errorf("%s: POST is answered with %d", path, w.Code)
			}
		}
	})
	t.Run("URL of the request", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil, options{noUser: true, server: func(c *betterauth.Config) {
			c.BaseURL, c.DynamicBaseURL = "", &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"*.example.com"}, Protocol: "https"}
		}})
		for _, h := range []http.Handler{e.p.MetadataHandler(), e.p.OpenIDHandler(), e.Auth} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "https://tenant.example.com/api/auth/.well-known/openid-configuration", nil))
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"issuer":"https://tenant.example.com/api/auth"`) {
				t.Errorf("%d %s", w.Code, w.Body)
			}
		}
	})
}

// TestBaseURLWithSlash has a base URL that ends with a slash. Tokens carry it as
// it is, the discovery documents without the slash.
func TestBaseURLWithSlash(t *testing.T) {
	t.Parallel()
	const issuer = "http://localhost:3000/api/auth/"
	key := newSigner(t, "k")
	for name, o := range map[string]options{
		"base URL": {server: func(c *betterauth.Config) { c.BaseURL = issuer }}, "issuer of the jwt plugin": {jwt: jwt.Config{Issuer: issuer}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, nil, o)
			doc, _ := e.documents(t)
			for name, v := range doc {
				if s, _ := v.(string); strings.HasSuffix(name, "_endpoint") && strings.Contains(strings.TrimPrefix(s, "http://"), "//") {
					t.Errorf("%s is %s", name, s)
				}
			}
			if doc["issuer"] != strings.TrimSuffix(issuer, "/") {
				t.Errorf("issuer is %v", doc["issuer"])
			}
			endpoint := doc["token_endpoint"].(string)
			post := func(c *oauthprovider.ClientInfo, f form) reply {
				body := url.Values{}
				for k, v := range f {
					body.Set(k, v)
				}
				if c == nil {
					return e.app.Do(t, "POST", endpoint, body, backend)
				}
				return e.app.Do(t, "POST", endpoint, body, backend, basic(c))
			}
			m := e.client(t, machine(), withKeys(t, key))
			wantError(t, post(nil, asserted(key.assertion(t, m.ClientID, strings.TrimSuffix(issuer, "/"), nil), form{"grant_type": "client_credentials"})), 400, "unauthorized_client", "")

			c := e.client(t, mayEnd)
			issue := func() string {
				b := e.user.Open(t, doc["authorization_endpoint"].(string)+strings.TrimPrefix(authorizePath(c, nil), "/oauth2/authorize"))
				u := target(t, b)
				wantQuery(t, u, params{"iss": strings.TrimSuffix(issuer, "/")})
				return decodeTokens(t, post(c, exchange(u.Query().Get("code")))).IDToken
			}
			token := issue()
			claims := claimsOf(t, token)
			if claims["iss"] != strings.TrimSuffix(issuer, "/") {
				t.Errorf("iss is %v", claims["iss"])
			}
			claims["iss"] = "https://other.example.test/api/auth/"
			j, _ := e.Auth.Plugin[*jwt.Plugin]()
			foreign, err := j.Sign(t.Context(), claims, jwt.SignOptions{})
			if err != nil {
				t.Fatal(err)
			}
			end := func(hint string) reply {
				return e.user.Get(t, doc["end_session_endpoint"].(string)+"?id_token_hint="+hint)
			}
			wantError(t, end(foreign), 401, "invalid_token", "")
			if end(token).Want(t, 200); alive(t, e.user) {
				t.Error("still signed in")
			}
		})
	}
}

// TestRS256 is the profile many clients still expect.
func TestRS256(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{jwt: jwt.Config{Keys: jwt.Keys{KeyPair: jwt.KeyPair{Algorithm: jose.RS256, RSABits: 2048}}}})
	doc, _ := e.documents(t)
	contains(t, doc, object{"id_token_signing_alg_values_supported": list("RS256"), "acr_values_supported": list("0"), "claims_parameter_supported": true})
	c := e.client(t)
	for name, change := range map[string]params{
		"acr_values": {"acr_values": "urn:example:mfa"}, "voluntary claim": {"claims": `{"id_token":{"acr":{"values":["urn:example:mfa"]}}}`},
	} {
		tokens := e.grant(t, c, change)
		if h := headerOf(t, tokens.IDToken); h.Algorithm != jose.RS256 || h.KeyID == "" {
			t.Errorf("%s: header is %+v", name, h)
		}
		claims := claimsOf(t, tokens.IDToken)
		if claims["acr"] != "0" {
			t.Errorf("%s: acr is %v", name, claims["acr"])
		}
		if e.user.Get(t, "/jwks").Want(t, 200); claims["at_hash"] == nil {
			t.Errorf("%s: no at_hash", name)
		}
	}
	if !reflect.DeepEqual(doc["jwks_uri"], e.BaseURL+"/jwks") {
		t.Errorf("jwks_uri is %v", doc["jwks_uri"])
	}
}

func TestRateLimits(t *testing.T) {
	t.Parallel()
	limited := func(t *testing.T, change func(c *config)) *env {
		return start(t, change, options{noUser: true, server: func(c *betterauth.Config) {
			c.RateLimit = betterauth.RateLimitConfig{Enabled: betterauth.On}
		}})
	}
	requests := map[string]func(t *testing.T, e *env) reply{
		"token":      func(t *testing.T, e *env) reply { return e.app.Post(t, "/oauth2/token", url.Values{}, backend) },
		"authorize":  func(t *testing.T, e *env) reply { return e.app.Get(t, "/oauth2/authorize") },
		"introspect": func(t *testing.T, e *env) reply { return e.app.Post(t, "/oauth2/introspect", url.Values{}, backend) },
		"revoke":     func(t *testing.T, e *env) reply { return e.app.Post(t, "/oauth2/revoke", url.Values{}, backend) },
		"register":   func(t *testing.T, e *env) reply { return e.app.Post(t, "/oauth2/register", object{}, backend) },
		"rotate": func(t *testing.T, e *env) reply {
			return e.app.Post(t, "/oauth2/client/rotate-keys", object{}, backend)
		},
		"userinfo": func(t *testing.T, e *env) reply { return e.app.Get(t, "/oauth2/userinfo") },
	}
	for name, limit := range map[string]int{"token": 20, "authorize": 30, "introspect": 100, "revoke": 30, "register": 5, "rotate": 5, "userinfo": 60} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := limited(t, nil)
			for i := range limit {
				if r := requests[name](t, e); r.Status == 429 {
					t.Fatalf("limited after %d requests", i)
				}
			}
			requests[name](t, e).Want(t, 429)
		})
	}
	t.Run("own values", func(t *testing.T) {
		t.Parallel()
		e := limited(t, func(c *config) {
			c.RateLimits.Token = betterauth.RateLimitRule{Max: 2, Window: 60e9}
			c.RateLimits.Register = betterauth.RateLimitRule{Max: -1}
		})
		for range 2 {
			if r := requests["token"](t, e); r.Status == 429 {
				t.Error("limited too early")
			}
		}
		requests["token"](t, e).Want(t, 429)
		for range 20 {
			if r := requests["register"](t, e); r.Status == 429 {
				t.Fatal("limited although it is off")
			}
		}
	})
}
