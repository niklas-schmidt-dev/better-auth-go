package oauthprovider_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

func TestResourceMetadataURL(t *testing.T) {
	t.Parallel()
	const at = ".example.com/.well-known/oauth-protected-resource"
	for resource, want := range map[string]string{
		"https://api.example.com":                    "https://api" + at,
		"https://api.example.com/":                   "https://api" + at,
		"https://api.example.com/mcp/tools?tenant=a": "https://api" + at + "/mcp/tools?tenant=a",
		"https://api.example.com/calendar/":          "https://api" + at + "/calendar",
		"https://api.example.com/calendar":           "https://api" + at + "/calendar",
		"http://api.example.com:8080/x":              "http://api.example.com:8080/.well-known/oauth-protected-resource/x",
		"urn:example:mcp":                            "",
		"not a url":                                  "",
	} {
		if got, err := oauthprovider.ResourceMetadataURL(resource); got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q, %v", resource, got, err)
		}
	}
}

func TestChallenges(t *testing.T) {
	t.Parallel()
	const metadata = `resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"`
	mapped := oauth.ChallengeOptions{ResourceMetadata: []string{"https://api.example.com/.well-known/oauth-protected-resource"}, DPoPAlgorithms: []jose.Algorithm{jose.ES256}}
	with := func(scopes ...string) oauth.ChallengeOptions {
		o := mapped
		o.Scopes = scopes
		return o
	}
	missing := func(description string) *oauth.TokenError {
		return &oauth.TokenError{Status: 403, Code: "insufficient_scope", Description: description, Scopes: []string{"files:write", "files:delete"}}
	}
	invalid := func(description string) *oauth.TokenError {
		return &oauth.TokenError{Status: 401, Code: "invalid_token", Description: description}
	}
	proof := func(description string) *oauth.TokenError {
		return &oauth.TokenError{Status: 401, Code: "invalid_dpop_proof", Description: description}
	}
	for name, tc := range map[string]struct {
		err           *oauth.TokenError
		authorization string
		options       oauth.ChallengeOptions
		want          string
	}{
		"no token":                  {&oauth.TokenError{Status: 401, Description: "missing authorization header"}, "", mapped, "Bearer " + metadata + ", DPoP " + metadata + `, algs="ES256"`},
		"no token, scopes":          {&oauth.TokenError{Status: 401}, "", with("mcp:read"), "Bearer " + metadata + `, scope="mcp:read", DPoP ` + metadata + `, scope="mcp:read", algs="ES256"`},
		"two resources":             {&oauth.TokenError{Status: 401}, "", oauth.ChallengeOptions{ResourceMetadata: []string{"https://a.example/x", "https://b.example/x"}, DPoPAlgorithms: mapped.DPoPAlgorithms}, `Bearer resource_metadata="https://a.example/x", Bearer resource_metadata="https://b.example/x", DPoP resource_metadata="https://a.example/x", algs="ES256", DPoP resource_metadata="https://b.example/x", algs="ES256"`},
		"proof, two resources":      {proof("no"), "DPoP x", oauth.ChallengeOptions{ResourceMetadata: []string{"https://a.example/x", "https://b.example/x"}, DPoPAlgorithms: mapped.DPoPAlgorithms}, `DPoP error="invalid_dpop_proof", error_description="no", resource_metadata="https://a.example/x", algs="ES256", DPoP error="invalid_dpop_proof", error_description="no", resource_metadata="https://b.example/x", algs="ES256"`},
		"nonce":                     {&oauth.TokenError{Status: 401, Code: "use_dpop_nonce", Description: "DPoP proof must include a server-provided nonce"}, "DPoP x", mapped, `DPoP error="use_dpop_nonce", error_description="DPoP proof must include a server-provided nonce", ` + metadata + `, algs="ES256"`},
		"missing scope":             {missing("access token is missing required scope: files:write files:delete"), "Bearer x", mapped, `Bearer error="insufficient_scope", scope="files:write files:delete", ` + metadata + `, error_description="access token is missing required scope: files:write files:delete"`},
		"missing scope, not hint":   {missing(""), "Bearer x", with("files:read"), `Bearer error="insufficient_scope", scope="files:write files:delete", ` + metadata},
		"missing scope, DPoP":       {missing("no"), "DPoP x", with("files:read"), `DPoP error="insufficient_scope", scope="files:write files:delete", error_description="no", ` + metadata + `, algs="ES256"`},
		"header injection":          {missing("bad \"scope\"\r\nSet-Cookie: x=y"), "Bearer x", mapped, `Bearer error="insufficient_scope", scope="files:write files:delete", ` + metadata + `, error_description="bad 'scope' Set-Cookie: x=y"`},
		"nothing left to say":       {missing("\u00e9\u00e8"), "Bearer x", mapped, `Bearer error="insufficient_scope", scope="files:write files:delete", ` + metadata},
		"invalid token":             {invalid("token expired"), "Bearer x", with("mcp:read"), `Bearer error="invalid_token", error_description="token expired", ` + metadata + `, scope="mcp:read"`},
		"invalid token, DPoP":       {invalid("token expired"), "DPoP x", mapped, `DPoP error="invalid_token", error_description="token expired", ` + metadata + `, algs="ES256"`},
		"invalid token, dpop":       {invalid("token expired"), "dpop x", mapped, `DPoP error="invalid_token", error_description="token expired", ` + metadata + `, algs="ES256"`},
		"other scheme":              {invalid("token expired"), "Basic dXNlcjpwYXNz", mapped, `Bearer error="invalid_token", error_description="token expired", ` + metadata},
		"no code, DPoP":             {&oauth.TokenError{Status: 401, Description: "invalid access token"}, "DPoP x", mapped, `DPoP error="invalid_token", error_description="invalid access token", ` + metadata + `, algs="ES256"`},
		"no code and text, DPoP":    {&oauth.TokenError{Status: 401}, "DPoP x", mapped, `DPoP error="invalid_token", ` + metadata + `, algs="ES256"`},
		"proof":                     {proof("DPoP proof header is required"), "DPoP x", mapped, `DPoP error="invalid_dpop_proof", error_description="DPoP proof header is required", ` + metadata + `, algs="ES256"`},
		"proof, sent as Bearer":     {proof("DPoP proof header is required"), "Bearer x", mapped, `DPoP error="invalid_dpop_proof", error_description="DPoP proof header is required", ` + metadata + `, algs="ES256"`},
		"bound token as Bearer":     {invalid("DPoP proof required for DPoP-bound token"), "Bearer x", mapped, `DPoP error="invalid_token", error_description="DPoP proof required for DPoP-bound token", ` + metadata + `, algs="ES256"`},
		"proof without credentials": {proof("DPoP proof header is required"), "", mapped, "Bearer " + metadata + ", DPoP " + metadata + `, algs="ES256"`},
		"proof with other scheme":   {proof("DPoP proof header is required"), "Basic dXNlcjpwYXNz", mapped, "Bearer " + metadata + ", DPoP " + metadata + `, algs="ES256"`},
		"quotes":                    {proof(`DPoP proof typ must be "dpop+jwt"`), "DPoP x", mapped, `DPoP error="invalid_dpop_proof", error_description="DPoP proof typ must be 'dpop+jwt'", ` + metadata + `, algs="ES256"`},
		"backslash":                 {proof(`bad\slash`), "DPoP x", mapped, `DPoP error="invalid_dpop_proof", error_description="bad slash", ` + metadata + `, algs="ES256"`},
		"other letters":             {proof("caf\u00e9 au lait"), "DPoP x", mapped, `DPoP error="invalid_dpop_proof", error_description="caf au lait", ` + metadata + `, algs="ES256"`},
		"line break":                {proof("bad\r\ninjected"), "DPoP x", mapped, `DPoP error="invalid_dpop_proof", error_description="bad injected", ` + metadata + `, algs="ES256"`},
		"tab and spaces":            {proof("  tab\tand\u007fdel  "), "DPoP x", mapped, `DPoP error="invalid_dpop_proof", error_description="tab and del", ` + metadata + `, algs="ES256"`},
		"only a line break":         {proof("\r\n"), "DPoP x", mapped, `DPoP error="invalid_dpop_proof", ` + metadata + `, algs="ES256"`},
	} {
		if got := tc.err.Challenge(tc.authorization, tc.options); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
}

// TestAccessTokenVerifier protects an API in the process of the server.
func TestAccessTokenVerifier(t *testing.T) {
	t.Parallel()
	const resource = "https://api.example.com/v1"
	e := start(t, func(c *config) {
		withScopes("read:posts")(c)
		c.Resources, c.AnyClientResource = []oauthprovider.ResourceConfig{{Identifier: resource}}, true
	})
	requests := len(e.Network.Requests(""))
	c := e.client(t, machine("read:posts"))
	issue := func(opts ...betterauthtest.RequestOption) string {
		return decodeTokens(t, e.token(t, c, form{"grant_type": "client_credentials", "resource": resource}, opts...)).AccessToken
	}
	verifier := func(change func(c *oauth.AccessTokenConfig)) *oauth.AccessTokenVerifier {
		c := oauth.AccessTokenConfig{Expect: jose.Expect{Audiences: []string{resource}}, PublicURL: "https://api.example.com"}
		if change != nil {
			change(&c)
		}
		v, err := e.p.AccessTokenVerifier(c)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := verifier(nil)
	got, err := v.VerifyBearer(t.Context(), issue())
	if err != nil || got.ClientID != c.ClientID || got.Claims["iss"] != e.BaseURL || !slices.Equal(got.Scopes, []string{"read:posts"}) {
		t.Errorf("got %+v, %v", got, err)
	}
	if n := len(e.Network.Requests("")); n != requests {
		t.Errorf("%d requests to read the keys", n-requests)
	}

	send := func(v *oauth.AccessTokenVerifier, header map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), "GET", "https://api.example.com/v1/posts", nil)
		for name, value := range header {
			r.Header.Set(name, value)
		}
		w := httptest.NewRecorder()
		v.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, _ := oauth.AccessTokenFrom(r.Context())
			_, _ = io.WriteString(w, token.ClientID)
		})).ServeHTTP(w, r)
		return w
	}
	key := newProofKey(t)
	bound := issue(key.forToken(t, e))
	proof := key.proof(t, "GET", "https://api.example.com/v1/posts", bound)
	const metadata = `resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1"`
	const algorithms = `algs="EdDSA ES256 ES512 PS256 RS256"`
	session := e.user.Get(t, "/token").Decode[map[string]string](t)["token"]
	for _, tc := range []struct {
		name      string
		v         *oauth.AccessTokenVerifier
		header    map[string]string
		status    int
		challenge string // a part
	}{
		{"bearer", v, map[string]string{"Authorization": "Bearer " + issue()}, 200, ""},
		{"proof", v, map[string]string{"Authorization": "DPoP " + bound, "DPoP": proof}, 200, ""},
		{"no token", v, nil, 401, "Bearer " + metadata},
		{"other scheme", v, map[string]string{"Authorization": "Basic dXNlcjpwYXNz"}, 401, "Bearer " + metadata + ", DPoP " + metadata},
		{"no scheme", v, map[string]string{"Authorization": "access-token"}, 401, "Bearer " + metadata + ", DPoP " + metadata},
		{"garbage with DPoP", v, map[string]string{"Authorization": "DPoP not-a-valid-token"}, 401, algorithms},
		{"session token", v, map[string]string{"Authorization": "Bearer " + session}, 401, `error="invalid_token"`},
		{"session token, its audience", verifier(func(c *oauth.AccessTokenConfig) { c.Expect.Audiences = []string{e.BaseURL} }), map[string]string{"Authorization": "Bearer " + session}, 401, `error="invalid_token"`},
		{"other audience", verifier(func(c *oauth.AccessTokenConfig) { c.Expect.Audiences = []string{"https://other.example.com"} }), map[string]string{"Authorization": "Bearer " + issue()}, 401, `error="invalid_token"`},
		{"scope", verifier(func(c *oauth.AccessTokenConfig) { c.Scopes = []string{"write:posts"} }), map[string]string{"Authorization": "DPoP " + bound, "DPoP": key.proof(t, "GET", "https://api.example.com/v1/posts", bound)}, 403, `DPoP error="insufficient_scope", scope="write:posts"`},
		// Another verifier, like that of another instance, knows the used proof.
		{"used proof", verifier(nil), map[string]string{"Authorization": "DPoP " + bound, "DPoP": proof}, 401, `DPoP error="invalid_dpop_proof"`},
	} {
		w := send(tc.v, tc.header)
		got := w.Header().Get("WWW-Authenticate")
		if w.Code != tc.status || !strings.Contains(got, tc.challenge) || tc.status == 200 && got != "" {
			t.Errorf("%s: %d %s, challenge %s", tc.name, w.Code, w.Body, got)
		}
		if tc.status != 200 && w.Header().Get("Access-Control-Expose-Headers") != "WWW-Authenticate" {
			t.Errorf("%s: headers are %v", tc.name, w.Header())
		}
	}
	// Another token would not change the decision of the application.
	t.Run("own refusal", func(t *testing.T) {
		t.Parallel()
		w := httptest.NewRecorder()
		v.WriteError(w, httptest.NewRequestWithContext(t.Context(), "GET", "/", nil), &oauth.TokenError{Status: 403, Code: "access_denied", Description: "not a member"})
		if w.Code != 403 || w.Header().Get("WWW-Authenticate") != "" || !strings.Contains(w.Body.String(), "not a member") {
			t.Errorf("%d %s with %v", w.Code, w.Body, w.Header())
		}
	})
	t.Run("other keys", func(t *testing.T) {
		t.Parallel()
		token := issue()
		var asked betterauthtest.Recorder[string]
		keys := jose.NewRemoteKeySet(e.BaseURL+"/jwks", jose.RemoteOptions{Client: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			_ = asked.Record(r.Context(), r.URL.String())
			w := httptest.NewRecorder()
			e.ServeHTTP(w, r)
			return w.Result(), nil
		})}})
		if _, err := verifier(func(c *oauth.AccessTokenConfig) { c.Keys = keys }).VerifyBearer(t.Context(), token); err != nil {
			t.Error(err)
		}
		if asked.Last(t) != e.BaseURL+"/jwks" {
			t.Errorf("asked %v", asked.All())
		}
	})
	t.Run("mistakes", func(t *testing.T) {
		t.Parallel()
		if _, err := e.p.AccessTokenVerifier(oauth.AccessTokenConfig{}); err == nil || !strings.Contains(err.Error(), "audience") {
			t.Errorf("error %v", err)
		}
		opaque := start(t, func(c *config) { c.OpaqueTokens = true }, options{noUser: true})
		if _, err := opaque.p.AccessTokenVerifier(oauth.AccessTokenConfig{Expect: jose.Expect{Audiences: []string{resource}}}); err == nil || !strings.Contains(err.Error(), "Introspection") {
			t.Errorf("error %v", err)
		}
	})
}

type transport func(r *http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestVerifyByIntrospection asks the server about every token.
func TestVerifyByIntrospection(t *testing.T) {
	t.Parallel()
	for name, opaque := range map[string]bool{"JWT": false, "opaque": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, func(c *config) { anyResource(c); c.OpaqueTokens = opaque })
			server := e.client(t, linked(api), func(in *clientInput) { in.AuthMethod = ptr("client_secret_post") })
			v, err := oauth.NewAccessTokenVerifier(oauth.AccessTokenConfig{
				Expect: jose.Expect{Issuers: []string{e.BaseURL}, Audiences: []string{api}, Type: "at+jwt"},
				Introspection: &oauth.Introspection{URL: e.BaseURL + "/oauth2/introspect", ClientID: server.ClientID, ClientSecret: server.Secret, HTTPClient: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
					w := httptest.NewRecorder()
					e.ServeHTTP(w, r)
					return w.Result(), nil
				})}},
			})
			if err != nil {
				t.Fatal(err)
			}
			c := e.client(t)
			token := e.grant(t, c, params{"resource": api}).AccessToken
			if got, err := v.VerifyBearer(t.Context(), token); err != nil || got.ClientID != c.ClientID || got.Subject != e.userID(t) {
				t.Errorf("got %+v, %v", got, err)
			}
			if !opaque {
				if _, err := v.VerifyBearer(t.Context(), e.user.Get(t, "/token").Decode[map[string]string](t)["token"]); err == nil {
					t.Error("a session token is accepted")
				}
			}
			e.user.Post(t, "/sign-out", nil).Want(t, 200)
			if _, err := v.VerifyBearer(t.Context(), token); err == nil {
				t.Error("the token outlives its session")
			}
		})
	}
}

func TestResourceMetadata(t *testing.T) {
	t.Parallel()
	const issuer = "https://auth.example.com"
	e := start(t, withScopes("read:posts"), options{noUser: true, jwt: jwt.Config{Issuer: issuer}})
	for name, tc := range map[string]struct {
		in       oauthprovider.ResourceMetadata
		external []string
		want     object
		problem  string
	}{
		"defaults":        {oauthprovider.ResourceMetadata{Resource: api}, nil, object{"resource": api, "authorization_servers": list(issuer), "dpop_signing_alg_values_supported": list("EdDSA", "ES256", "ES512", "PS256", "RS256"), "scopes_supported": nil}, ""},
		"own values":      {oauthprovider.ResourceMetadata{Resource: files, AuthorizationServers: []string{"https://admin.example.com"}, Extra: map[string]any{"x": "y"}}, nil, object{"resource": files, "authorization_servers": list("https://admin.example.com"), "x": "y"}, ""},
		"scopes":          {oauthprovider.ResourceMetadata{Resource: api, Scopes: []string{"read:posts"}}, nil, object{"scopes_supported": list("read:posts"), "authorization_servers": list(issuer)}, ""},
		"openid":          {oauthprovider.ResourceMetadata{Resource: api, Scopes: []string{"openid"}}, nil, nil, "the scope openid is for the authorization server"},
		"unknown scope":   {oauthprovider.ResourceMetadata{Resource: api, Scopes: []string{"write:posts"}}, nil, nil, `the scope "write:posts" is neither`},
		"external scopes": {oauthprovider.ResourceMetadata{Resource: api, Scopes: []string{"read:posts", "write:posts"}, AuthorizationServers: []string{issuer, "https://other.example.com"}}, []string{"write:posts"}, object{"scopes_supported": list("read:posts", "write:posts"), "authorization_servers": list(issuer, "https://other.example.com")}, ""},
		"external alone":  {oauthprovider.ResourceMetadata{Resource: api}, []string{"write:posts"}, nil, "external scopes need another authorization server"},
	} {
		got, err := e.p.ResourceMetadata(t.Context(), tc.in, tc.external...)
		if tc.problem != "" {
			if err == nil || !strings.Contains(err.Error(), tc.problem) {
				t.Errorf("%s: error %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		contains(t, wire(t, got), tc.want)
	}
	plain := start(t, func(c *config) { c.OpaqueTokens = true }, options{noUser: true})
	if got, err := plain.p.ResourceMetadata(t.Context(), oauthprovider.ResourceMetadata{Resource: api}); err != nil || !slices.Equal(got.AuthorizationServers, []string{plain.BaseURL}) {
		t.Errorf("got %+v, %v", got, err)
	}
}

// tenantKeys has a set of keys for each tenant, which the request names.
type tenantKeys struct {
	keys map[string][]jwt.Key
	seen []string
}

func tenant(ctx context.Context) string {
	if r, ok := betterauth.RequestFrom(ctx); ok {
		return r.Header.Get("X-Tenant")
	}
	return ""
}

func (s *tenantKeys) Keys(ctx context.Context) ([]jwt.Key, error) {
	s.seen = append(s.seen, tenant(ctx))
	return s.keys[tenant(ctx)], nil
}

func (s *tenantKeys) CreateKey(ctx context.Context, k *jwt.Key) error {
	k.ID = "key-" + tenant(ctx)
	s.keys[tenant(ctx)] = append(s.keys[tenant(ctx)], *k)
	return nil
}

func TestKeyStoreGetsRequest(t *testing.T) {
	t.Parallel()
	store := &tenantKeys{keys: map[string][]jwt.Key{}}
	e := start(t, anyResource, options{jwt: jwt.Config{Keys: jwt.Keys{Store: store}}})
	c := e.client(t, mayEnd)
	of := func(name string) betterauthtest.RequestOption { return betterauthtest.WithHeader("X-Tenant", name) }
	issue := func(name string) *tokens {
		code := e.code(t, c, params{"resource": api})
		return decodeTokens(t, e.token(t, c, exchange(code), of(name)))
	}
	acme := issue("acme")
	issue("globex")
	seen := func(want string) {
		t.Helper()
		if len(store.seen) == 0 || slices.ContainsFunc(store.seen, func(s string) bool { return s != want }) {
			t.Errorf("the store saw %q, want only %q", store.seen, want)
		}
		store.seen = nil
	}
	ask := func(name string) object {
		store.seen = nil
		return e.post(t, "/oauth2/introspect", c, form{"token": acme.AccessToken}, of(name)).Want(t, 200).Decode[object](t)
	}
	if in := ask("acme"); in["active"] != true {
		t.Errorf("introspection is %v", in)
	}
	seen("acme")
	// Keys of one tenant must not be used for another.
	inactive(t, ask("globex"))
	seen("globex")
	wantError(t, e.post(t, "/oauth2/revoke", c, form{"token": acme.AccessToken}, of("acme")), 400, "unsupported_token_type", "")
	seen("acme")
	hint := "/oauth2/end-session?" + url.Values{"id_token_hint": {acme.IDToken}}.Encode()
	wantError(t, e.user.Get(t, hint, of("globex")), 401, "invalid_token", "")
	seen("globex")
	if e.user.Get(t, hint, of("acme")).Want(t, 200); alive(t, e.user) {
		t.Error("still signed in")
	}
	seen("acme")
}

// TestKeysOfTwoServers checks that servers do not mix up their keys.
func TestKeysOfTwoServers(t *testing.T) {
	t.Parallel()
	first, second := start(t, anyResource), start(t, anyResource)
	a, b := first.client(t), second.client(t)
	ofA, ofB := first.grant(t, a, params{"resource": api}).AccessToken, second.grant(t, b, params{"resource": api}).AccessToken
	for range 2 {
		if in := first.introspect(t, a, ofA); in["active"] != true {
			t.Errorf("introspection is %v", in)
		}
		if in := second.introspect(t, b, ofB); in["active"] != true {
			t.Errorf("introspection is %v", in)
		}
		inactive(t, first.introspect(t, a, ofB))
	}
}
