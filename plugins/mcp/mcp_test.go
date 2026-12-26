package mcp_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/deviceauthorization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/mcp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

func TestResource(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{
		"https://api.example.com/mcp":           "",
		"http://localhost:3000/mcp":             "",
		"http://my-branch.api.localhost/mcp":    "",
		"http://127.0.0.1:3000/mcp":             "",
		"http://127.42.0.1/mcp":                 "",
		"http://[::1]:3000/mcp":                 "",
		"":                                      "must be an absolute URL",
		"/mcp":                                  "must be an absolute URL",
		"urn:example:mcp":                       "must use HTTPS",
		"http://api.example.com/mcp":            "must use HTTPS",
		"http://mcp.internal/mcp":               "must use HTTPS",
		"http://127.example.com/mcp":            "must use HTTPS",
		"https://user:pass@api.example.com/mcp": "credentials",
		"https://api.example.com/mcp#tools":     "query or a fragment",
		"https://api.example.com/mcp?tenant=a":  "query or a fragment",
		"https://api.example.com/mcp?":          "query or a fragment",
	} {
		check := func(what string, err error) {
			if (err == nil) != (want == "") || err != nil && (!strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "MCP resource")) {
				t.Errorf("%s with %q: error %v, want %q", what, value, err, want)
			}
		}
		p := mcp.New(mcp.Config{Resource: value, Provider: oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}})
		a, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Database: memory.New(), Plugins: []betterauth.Plugin{jwt.New(jwt.Config{}), p}})
		if err == nil {
			_ = a.Close(t.Context())
		} else if _, protectErr := p.Protect(echo); protectErr == nil {
			t.Errorf("%q: Protect works without a server", value)
		}
		check("New", err)
		_, err = mcp.NewAccessTokenVerifier(oauth.AccessTokenConfig{
			Keys: &jose.KeySet{}, Expect: jose.Expect{Issuers: []string{"https://auth.example.com"}, Audiences: []string{value}},
		})
		check("NewAccessTokenVerifier", err)
	}
	for _, audiences := range [][]string{nil, {resource, "https://other.example.com/mcp"}} {
		if _, err := mcp.NewAccessTokenVerifier(oauth.AccessTokenConfig{Keys: &jose.KeySet{}, Expect: jose.Expect{Issuers: []string{"https://auth.example.com"}, Audiences: audiences}}); err == nil {
			t.Errorf("audiences %q are accepted", audiences)
		}
	}
	if _, err := mcp.New(mcp.Config{Resource: resource}).Protect(echo); err == nil {
		t.Error("Protect works before betterauth.New")
	}
}

func TestConfig(t *testing.T) {
	t.Parallel()
	own := oauthprovider.ResourceConfig{Identifier: resource, Name: "Tools", DPoPRequired: true}
	other := oauthprovider.ResourceConfig{Identifier: "https://files.example.com"}
	for name, tc := range map[string]struct {
		change       func(c *oauthprovider.Config)
		resources    []oauthprovider.ResourceConfig
		registration []string
		reuse        time.Duration
	}{
		"zero":           {nil, []oauthprovider.ResourceConfig{{Identifier: resource}}, []string{resource}, 30 * time.Second},
		"other resource": {func(c *oauthprovider.Config) { c.Resources = []oauthprovider.ResourceConfig{other} }, []oauthprovider.ResourceConfig{other, {Identifier: resource}}, []string{resource}, 30 * time.Second},
		"configured already": {func(c *oauthprovider.Config) {
			c.Resources, c.Registration.Resources = []oauthprovider.ResourceConfig{own}, []string{resource}
		}, []oauthprovider.ResourceConfig{own}, []string{resource}, 30 * time.Second},
		"own interval": {func(c *oauthprovider.Config) { c.ReuseInterval = time.Minute }, []oauthprovider.ResourceConfig{{Identifier: resource}}, []string{resource}, time.Minute},
		"no interval":  {func(c *oauthprovider.Config) { c.ReuseInterval = -1 }, []oauthprovider.ResourceConfig{{Identifier: resource}}, []string{resource}, 0},
	} {
		c := mcp.Config{Resource: resource}
		if tc.change != nil {
			tc.change(&c.Provider)
		}
		got := mcp.New(c).Config()
		if !slices.EqualFunc(got.Resources, tc.resources, func(a, b oauthprovider.ResourceConfig) bool {
			return a.Identifier == b.Identifier && a.Name == b.Name && a.DPoPRequired == b.DPoPRequired
		}) || !slices.Equal(got.Registration.Resources, tc.registration) || got.ReuseInterval != tc.reuse {
			t.Errorf("%s: %+v, %q, %s", name, got.Resources, got.Registration.Resources, got.ReuseInterval)
		}
	}
	e := start(t, nil)
	if e.p.ID() != "oauth-provider" || e.p.Resource() != resource {
		t.Errorf("id %s, resource %s", e.p.ID(), e.p.Resource())
	}
	if p, ok := e.Auth.Plugin[*oauthprovider.Plugin](); !ok || p != e.p.Plugin {
		t.Error("the provider is not found")
	}
}

func TestRegistration(t *testing.T) {
	t.Parallel()
	in := object{"client_name": "client", "redirect_uris": []string{callback}, "token_endpoint_auth_method": "none"}
	t.Run("off", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil)
		e.app.Post(t, "/oauth2/register", in, backend).Want(t, 403)
		m, err := e.p.API.ServerMetadata.Call(t.Context(), betterauth.None{})
		if err != nil || m.RegistrationEndpoint != "" || m.Extra["client_id_metadata_document_supported"] != nil {
			t.Errorf("metadata %+v, %v", m, err)
		}
	})
	t.Run("on", func(t *testing.T) {
		t.Parallel()
		e := start(t, anybody)
		m, err := e.p.API.ServerMetadata.Call(t.Context(), betterauth.None{})
		if err != nil || m.RegistrationEndpoint != e.BaseURL+"/oauth2/register" || m.Extra["client_id_metadata_document_supported"] != nil {
			t.Errorf("metadata %+v, %v", m, err)
		}
		c := e.app.Post(t, "/oauth2/register", in, backend).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
		if !slices.Equal(c.Resources, []string{resource}) || *c.AuthMethod != "none" {
			t.Errorf("client %+v", c)
		}
	})
}

func TestServerMetadata(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{plugins: []betterauth.Plugin{oauthprovider.NewDeviceAuthorization(deviceauthorization.Config{})}})
	m := e.app.Get(t, "/.well-known/oauth-authorization-server").Want(t, 200).Decode[oauthprovider.ServerMetadata](t)
	if m.Issuer != e.BaseURL || m.AuthorizationEndpoint != e.BaseURL+"/oauth2/authorize" || m.TokenEndpoint != e.BaseURL+"/oauth2/token" || m.UserInfoEndpoint != e.BaseURL+"/oauth2/userinfo" {
		t.Errorf("metadata %+v", m)
	}
	if !slices.Contains(m.Scopes, "offline_access") || len(m.IDTokenAlgorithms) == 0 || slices.Contains(m.IDTokenAlgorithms, "none") || m.RegistrationEndpoint != "" {
		t.Errorf("metadata %+v", m)
	}
	if m.Extra["device_authorization_endpoint"] != e.BaseURL+"/device/code" || !slices.Contains(m.GrantTypes, "urn:ietf:params:oauth:grant-type:device_code") {
		t.Errorf("metadata %+v", m)
	}
}

func TestProtectedResource(t *testing.T) {
	t.Parallel()
	const root = betterauthtest.BaseURL + "/.well-known/oauth-protected-resource"
	const algorithms = `"dpop_signing_alg_values_supported":["EdDSA","ES256","ES512","PS256","RS256"]`
	const issuer = betterauthtest.BaseURL + "/api/auth"
	for name, tc := range map[string]struct {
		configure func(c *mcp.Config)
		jwt       jwt.Config
		lenient   bool
		found     []string // below root
		missing   []string
		want      string
	}{
		"default": {
			found: []string{"", "/mcp"}, missing: []string{"/", "/mcp/", "/other"},
			want: `{"resource":"` + resource + `","authorization_servers":["` + issuer + `"],"bearer_methods_supported":["header"],` + algorithms + `}`,
		},
		"trailing slashes": {
			lenient: true, found: []string{"", "/", "/mcp", "/mcp/"}, missing: []string{"/other"},
			want: `{"resource":"` + resource + `","authorization_servers":["` + issuer + `"],"bearer_methods_supported":["header"],` + algorithms + `}`,
		},
		"scopes": {
			configure: func(c *mcp.Config) { c.Provider.Scopes = []string{"openid", "offline_access", "tools:call"} },
			found:     []string{"/mcp"},
			want:      `{"resource":"` + resource + `","authorization_servers":["` + issuer + `"],"scopes_supported":["tools:call"],"bearer_methods_supported":["header"],` + algorithms + `}`,
		},
		"advertised scopes": {
			configure: func(c *mcp.Config) { withTools(c); c.Provider.Advertised.Scopes = []string{"openid", "tools:read"} },
			found:     []string{"/mcp"},
			want:      `{"resource":"` + resource + `","authorization_servers":["` + issuer + `"],"scopes_supported":["tools:read"],"bearer_methods_supported":["header"],` + algorithms + `}`,
		},
		"slash at the end": {
			configure: func(c *mcp.Config) { c.Resource = betterauthtest.BaseURL + "/api/" },
			found:     []string{"", "/api"}, missing: []string{"/api/"},
			want: `{"resource":"` + betterauthtest.BaseURL + `/api/","authorization_servers":["` + issuer + `"],"bearer_methods_supported":["header"],` + algorithms + `}`,
		},
		"DPoP": {
			configure: func(c *mcp.Config) {
				c.Provider.Resources = []oauthprovider.ResourceConfig{{Identifier: "https://other.example.com"}, {Identifier: resource, DPoPRequired: true}}
				c.Provider.DPoP.Algorithms = []jose.Algorithm{jose.ES256}
			},
			found: []string{"/mcp"},
			want:  `{"resource":"` + resource + `","authorization_servers":["` + issuer + `"],"bearer_methods_supported":["header"],"dpop_signing_alg_values_supported":["ES256"],"dpop_bound_access_tokens_required":true}`,
		},
		"own issuer": {
			jwt: jwt.Config{Issuer: "https://auth.example.com/?x=1"}, found: []string{"/mcp"},
			want: `{"resource":"` + resource + `","authorization_servers":["https://auth.example.com"],"bearer_methods_supported":["header"],` + algorithms + `}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, tc.configure, options{jwt: tc.jwt, server: func(c *betterauth.Config) { c.Advanced.IgnoreTrailingSlash = tc.lenient }})
			for _, path := range tc.found {
				r := e.app.Get(t, root+path).Want(t, 200)
				if got := string(r.Body); got != tc.want || r.Header.Get("Cache-Control") != "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400" {
					t.Errorf("%s\n got %s\nwant %s\nheaders %v", path, got, tc.want, r.Header)
				}
			}
			for _, path := range tc.missing {
				e.app.Get(t, root+path).Want(t, 404)
			}
			if r := e.app.Do(t, "HEAD", root, nil).Want(t, 200); len(r.Body) != 0 || r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("HEAD: %q with %v", r.Body, r.Header)
			}
			if r := e.app.Post(t, root, nil).Want(t, 405); r.Header.Get("Allow") != "GET, HEAD" {
				t.Errorf("POST: headers %v", r.Header)
			}
		})
	}
}

func TestProtect(t *testing.T) {
	t.Parallel()
	const metadata = `resource_metadata="` + metadataURL + `"`
	const algorithms = `algs="EdDSA ES256 ES512 PS256 RS256"`
	// Session tokens have the same keys, and here also the issuer and audience.
	issuer := betterauthtest.BaseURL + "/api/auth"
	e := start(t, withTools, options{jwt: jwt.Config{Issuer: issuer, Audience: []string{resource}}})
	requests := len(e.Network.Requests(""))
	protect := func(tb testing.TB, next http.Handler, change func(c *oauth.AccessTokenConfig)) http.Handler {
		tb.Helper()
		c := oauth.AccessTokenConfig{}
		if change != nil {
			change(&c)
		}
		v, err := e.p.AccessTokenVerifier(c)
		if err != nil {
			tb.Fatal(err)
		}
		return v.RequireToken(next)
	}
	scopes := func(list ...string) func(c *oauth.AccessTokenConfig) {
		return func(c *oauth.AccessTokenConfig) { c.Scopes = list }
	}

	t.Run("token", func(t *testing.T) {
		t.Parallel()
		h, err := e.p.Protect(echo, "tools:read")
		if err != nil {
			t.Fatal(err)
		}
		w := call(t, h, "Authorization", "Bearer "+e.machine(t, "tools:read tools:call"))
		var got struct {
			Client   string   `json:"client"`
			Audience string   `json:"aud"`
			Scopes   []string `json:"scopes"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || got.Client == "" || got.Audience != resource || !equalSets(got.Scopes, []string{"tools:read", "tools:call"}) {
			t.Errorf("status %d, body %s, %v", w.Code, w.Body, err)
		}
		// The keys are in the same process.
		if n := len(e.Network.Requests("")); n != requests {
			t.Errorf("%d requests", n-requests)
		}
	})
	t.Run("token of the user", func(t *testing.T) {
		t.Parallel()
		c := e.client(t, nil)
		form := exchange(e.code(t, c.ClientID, params{"scope": "openid tools:read", "resource": resource}).Get("code"), params{"resource": resource})
		tokens := e.post(t, "/oauth2/token", form, basic(c.ClientID, c.Secret)).Want(t, 200).Decode[oauthprovider.TokenResponse](t)
		h := protect(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, _ := oauth.AccessTokenFrom(r.Context())
			user := e.user.Get(t, "/get-session").Decode[betterauth.SessionUser](t).User
			presented := oauth.ParseAuthorization(r.Header.Get("Authorization"))
			if token.Subject != user.ID || token.ClientID != c.ClientID || token.Claims["azp"] != c.ClientID || presented.Token != tokens.AccessToken ||
				!equalSets(token.Scopes, []string{"openid", "tools:read"}) || time.Until(token.ExpiresAt) < 50*time.Minute {
				t.Errorf("token %+v", token)
			}
			w.WriteHeader(http.StatusAccepted)
		}), nil)
		if w := call(t, h, "Authorization", "Bearer "+tokens.AccessToken); w.Code != 202 {
			t.Errorf("status %d, body %s", w.Code, w.Body)
		}
	})
	t.Run("DPoP", func(t *testing.T) {
		t.Parallel()
		key, err := jose.GenerateKey(jose.ES256)
		if err != nil {
			t.Fatal(err)
		}
		proof := func(address, token string) string {
			p, err := oauth.NewDPoPProof(key, oauth.DPoPProofRequest{Method: "POST", URL: address, AccessToken: token})
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		token := e.machine(t, "tools:read", betterauthtest.WithHeader("DPoP", proof(e.BaseURL+"/oauth2/token", "")))
		h := protect(t, echo, func(c *oauth.AccessTokenConfig) { c.PublicURL = "https://api.example.com" })
		used := proof(resource, token)
		if w := call(t, h, "Authorization", "DPoP "+token, "DPoP", used); w.Code != 200 {
			t.Errorf("status %d, body %s", w.Code, w.Body)
		}
		// Another verifier, like that of another instance, knows the proof.
		h = protect(t, unreachable(t), func(c *oauth.AccessTokenConfig) { c.PublicURL = "https://api.example.com" })
		if w := call(t, h, "Authorization", "DPoP "+token, "DPoP", used); w.Code != 401 || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), `DPoP error="invalid_dpop_proof"`) {
			t.Errorf("status %d, headers %v", w.Code, w.Header())
		}
		wantRefused(t, call(t, h, "Authorization", "DPoP "+token), 401, "DPoP proof header is required", `DPoP error="invalid_dpop_proof", error_description="DPoP proof header is required", `+metadata+", "+algorithms)
		t.Run("handler asks for more", func(t *testing.T) {
			v, err := e.p.AccessTokenVerifier(oauth.AccessTokenConfig{PublicURL: "https://api.example.com", DPoP: oauth.DPoPPolicy{Algorithms: []jose.Algorithm{jose.ES256}}})
			if err != nil {
				t.Fatal(err)
			}
			h := v.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				v.WriteError(w, r, oauth.InsufficientScope("", "tools:admin"))
			}))
			const message = "access token is missing required scope: tools:admin"
			wantRefused(t, call(t, h, "Authorization", "DPoP "+token, "DPoP", proof(resource, token)), 403, message, `DPoP error="insufficient_scope", scope="tools:admin", error_description="`+message+`", `+metadata+`, algs="ES256"`)
		})
		w := call(t, protect(t, unreachable(t), func(c *oauth.AccessTokenConfig) { c.DPoP.Algorithms = []jose.Algorithm{jose.ES256} }), "Authorization", "DPoP "+token)
		wantRefused(t, w, 401, "DPoP proof header is required", `DPoP error="invalid_dpop_proof", error_description="DPoP proof header is required", `+metadata+`, algs="ES256"`)
	})

	session := e.user.Get(t, "/token").Decode[map[string]string](t)["token"]
	weak := e.machine(t, "tools:read")
	none := func(scope string) string {
		return "Bearer " + metadata + scope + ", DPoP " + metadata + scope + ", " + algorithms
	}
	invalid := func(message string) string {
		return `Bearer error="invalid_token", error_description="` + message + `", ` + metadata
	}
	for name, tc := range map[string]struct {
		change        func(c *oauth.AccessTokenConfig)
		authorization string
		status        int
		message       string
		challenge     string
	}{
		"no token":              {nil, "", 401, "missing authorization header", none("")},
		"no token, hint":        {func(c *oauth.AccessTokenConfig) { c.ChallengeScopes = []string{"openid", "tools:read"} }, "", 401, "missing authorization header", none(`, scope="openid tools:read"`)},
		"no token, scopes":      {scopes("tools:read", "tools:call"), "", 401, "missing authorization header", none(`, scope="tools:read tools:call"`)},
		"garbage":               {nil, "Bearer invalid-token", 401, "token inactive", invalid("token inactive")},
		"session token":         {nil, "Bearer " + session, 401, "token inactive", invalid("token inactive")},
		"other scheme":          {nil, "Basic access-token", 401, "authorization scheme must be Bearer or DPoP", none("")},
		"only a scheme":         {nil, "Bearer", 401, "authorization scheme must be Bearer or DPoP", none("")},
		"scheme and a space":    {nil, "Bearer ", 401, "authorization scheme must be Bearer or DPoP", none("")},
		"more than a token":     {nil, "Bearer " + weak + " trailing", 401, "token inactive", invalid("token inactive")},
		"only the DPoP scheme":  {nil, "DPoP ", 401, "authorization scheme must be Bearer or DPoP", none("")},
		"other resource":        {func(c *oauth.AccessTokenConfig) { c.Expect.Audiences = []string{"https://other.example.com/x"} }, "Bearer " + weak, 401, "invalid access token", `Bearer error="invalid_token", error_description="invalid access token", resource_metadata="https://other.example.com/.well-known/oauth-protected-resource/x"`},
		"other issuer":          {func(c *oauth.AccessTokenConfig) { c.Expect.Issuers = []string{betterauthtest.BaseURL} }, "Bearer " + weak, 401, "invalid access token", invalid("invalid access token")},
		"missing scope":         {scopes("tools:read", "tools:call"), "Bearer " + weak, 403, "access token is missing required scope: tools:call", `Bearer error="insufficient_scope", scope="tools:call", ` + metadata + `, error_description="access token is missing required scope: tools:call"`},
		"bearer token as DPoP":  {nil, "DPoP " + weak, 401, "DPoP authorization requires a DPoP-bound access token", `DPoP error="invalid_token", error_description="DPoP authorization requires a DPoP-bound access token", ` + metadata + ", " + algorithms},
		"missing scope as DPoP": {scopes("tools:call"), "DPoP " + weak, 403, "access token is missing required scope: tools:call", `DPoP error="insufficient_scope", scope="tools:call", error_description="access token is missing required scope: tools:call", ` + metadata + ", " + algorithms},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := call(t, protect(t, unreachable(t), tc.change), "Authorization", tc.authorization)
			wantRefused(t, w, tc.status, tc.message, tc.challenge)
		})
	}
	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e := start(t, withTools)
			token := e.machine(t, "tools:read")
			h, err := e.p.Protect(unreachable(t))
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Hour)
			wantRefused(t, call(t, h, "Authorization", "Bearer "+token), 401, "token inactive", invalid("token inactive"))
		})
	})
	t.Run("own rule for scopes", func(t *testing.T) {
		t.Parallel()
		h := protect(t, echo, func(c *oauth.AccessTokenConfig) {
			c.Scopes = []string{"tools:read:all"}
			c.ScopeSatisfied = func(required string, granted []string) bool {
				return slices.ContainsFunc(granted, func(s string) bool { return strings.HasPrefix(required, s) })
			}
		})
		if w := call(t, h, "Authorization", "Bearer "+weak); w.Code != 200 {
			t.Errorf("status %d, body %s", w.Code, w.Body)
		}
	})
	t.Run("wrong settings", func(t *testing.T) {
		t.Parallel()
		for name, change := range map[string]func(c *oauth.AccessTokenConfig){
			"header injection": func(c *oauth.AccessTokenConfig) { c.ChallengeScopes = []string{"mcp:read\r\nX-Test: injected"} },
			"required scope":   func(c *oauth.AccessTokenConfig) { c.Scopes = []string{`a"b`} },
			"opaque resource":  func(c *oauth.AccessTokenConfig) { c.Expect.Audiences = []string{"urn:example:mcp"} },
			"query":            func(c *oauth.AccessTokenConfig) { c.Expect.Audiences = []string{resource + "?tenant=a"} },
		} {
			c := oauth.AccessTokenConfig{}
			change(&c)
			if _, err := e.p.AccessTokenVerifier(c); err == nil {
				t.Errorf("%s: no error", name)
			}
		}
		if _, err := e.p.Protect(echo, "two scopes"); err == nil {
			t.Error("Protect: no error")
		}
	})

	t.Run("handler", func(t *testing.T) {
		t.Parallel()
		token := []string{"Authorization", "Bearer " + weak}
		v, err := e.p.AccessTokenVerifier(oauth.AccessTokenConfig{ChallengeScopes: []string{"tools:read"}})
		if err != nil {
			t.Fatal(err)
		}
		asks := func(description string) http.Handler {
			return v.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				v.WriteError(w, r, oauth.InsufficientScope(description, "tools:admin"))
			}))
		}
		wantRefused(t, call(t, asks(""), token...), 403, "access token is missing required scope: tools:admin", `Bearer error="insufficient_scope", scope="tools:admin", `+metadata+`, error_description="access token is missing required scope: tools:admin"`)
		wantRefused(t, call(t, asks("tool requires tools:admin"), token...), 403, "tool requires tools:admin", `Bearer error="insufficient_scope", scope="tools:admin", `+metadata+`, error_description="tool requires tools:admin"`)

		// Its own answers are not touched, since a new token would not help.
		for _, status := range []int{401, 403, 500} {
			w := call(t, v.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "not a member", status) })), token...)
			if w.Code != status || w.Body.String() != "not a member\n" || w.Header().Get("WWW-Authenticate") != "" {
				t.Errorf("status %d, body %q, headers %v", w.Code, w.Body, w.Header())
			}
		}
		// The same goes for refusals that only look alike.
		w := httptest.NewRecorder()
		v.WriteError(w, httptest.NewRequestWithContext(t.Context(), "POST", resource, nil), &oauth.TokenError{Status: 403, Code: "access_denied", Description: "not a member"})
		if w.Code != 403 || w.Header().Get("WWW-Authenticate") != "" || w.Body.String() != `{"jsonrpc":"2.0","error":{"code":-32000,"message":"not a member"},"id":null}` {
			t.Errorf("status %d, body %s, headers %v", w.Code, w.Body, w.Header())
		}
		for _, v2 := range []any{errors.New("database connection lost"), "primitive failure"} {
			func() {
				defer func() {
					if got := recover(); got != v2 {
						t.Errorf("panic %v, want %v", got, v2)
					}
				}()
				call(t, v.RequireToken(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(v2) })), token...)
			}()
		}
	})
	t.Run("keys are not available", func(t *testing.T) {
		t.Parallel()
		h := protect(t, unreachable(t), func(c *oauth.AccessTokenConfig) {
			c.Keys = jose.KeySourceFunc(func(context.Context, jose.Header) (*jose.Key, error) {
				return nil, errors.New("private store details")
			})
		})
		w := call(t, h, "Authorization", "Bearer "+weak)
		if want := `{"jsonrpc":"2.0","error":{"code":-32603,"message":"Internal Server Error"},"id":null}`; w.Code != 500 || w.Body.String() != want || w.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("status %d, body %s, headers %v", w.Code, w.Body, w.Header())
		}
	})
}

// keyStore remembers for which tenants it was asked.
type keyStore struct {
	auth    *betterauth.Auth
	tenants []string
}

type tenantKey struct{}

func (s *keyStore) Keys(ctx context.Context) ([]jwt.Key, error) {
	if tenant, ok := ctx.Value(tenantKey{}).(string); ok {
		s.tenants = append(s.tenants, tenant)
	}
	return s.auth.DB().Find[jwt.Key](ctx, db.NoLimit())
}

func (s *keyStore) CreateKey(ctx context.Context, k *jwt.Key) error {
	return s.auth.DB().Insert(ctx, k)
}

// TestKeySources reads the keys of the server from other places.
func TestKeySources(t *testing.T) {
	t.Parallel()
	t.Run("store", func(t *testing.T) {
		t.Parallel()
		store := &keyStore{}
		e := start(t, withTools, options{jwt: jwt.Config{Keys: jwt.Keys{Store: store}}, server: func(c *betterauth.Config) {
			c.Plugins = append(c.Plugins, setAuth{store})
		}})
		h, err := e.p.Protect(echo)
		if err != nil {
			t.Fatal(err)
		}
		token := e.machine(t, "tools:read")
		tenant := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tenantKey{}, r.Header.Get("X-Tenant"))))
		})
		if w := call(t, tenant, "Authorization", "Bearer "+token, "X-Tenant", "acme"); w.Code != 200 || !slices.Contains(store.tenants, "acme") {
			t.Errorf("status %d, body %s, tenants %q", w.Code, w.Body, store.tenants)
		}
	})
	t.Run("own URL", func(t *testing.T) {
		t.Parallel()
		e := start(t, withTools)
		var asked []string
		keys := jose.NewRemoteKeySet(e.BaseURL+"/jwks", jose.RemoteOptions{Client: &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
			asked = append(asked, r.URL.String())
			w := httptest.NewRecorder()
			e.ServeHTTP(w, r)
			return w.Result(), nil
		})}})
		v, err := e.p.AccessTokenVerifier(oauth.AccessTokenConfig{Keys: keys})
		if err != nil {
			t.Fatal(err)
		}
		if w := call(t, v.RequireToken(echo), "Authorization", "Bearer "+e.machine(t, "tools:read")); w.Code != 200 || !slices.Equal(asked, []string{e.BaseURL + "/jwks"}) {
			t.Errorf("status %d, body %s, asked %q", w.Code, w.Body, asked)
		}
	})
	t.Run("published elsewhere", func(t *testing.T) {
		t.Parallel()
		asked := 0
		e := start(t, withTools, options{jwt: jwt.Config{Keys: jwt.Keys{RemoteURL: "https://keys.example.com/jwks", KeyPair: jwt.KeyPair{Algorithm: jose.EdDSA}}}})
		e.Network.Handle("keys.example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"keys":[]}`))
		}))
		h, err := e.p.Protect(unreachable(t))
		if err != nil {
			t.Fatal(err)
		}
		if w := call(t, h, "Authorization", "Bearer "+e.machine(t, "tools:read")); w.Code != 401 || asked == 0 {
			t.Errorf("status %d, asked %d times", w.Code, asked)
		}
	})
	t.Run("none", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *mcp.Config) { withTools(c); c.Provider.OpaqueTokens = true })
		h, err := e.p.Protect(echo)
		if err != nil {
			t.Fatal(err)
		}
		if w := call(t, h, "Authorization", "Bearer "+e.machine(t, "tools:read")); w.Code != 200 {
			t.Errorf("answered with %d %s", w.Code, w.Body)
		}
	})
}

// setAuth gives the store its server.
type setAuth struct{ store *keyStore }

func (setAuth) ID() string { return "set-auth" }

func (s setAuth) Register(reg *betterauth.Registry) error { s.store.auth = reg.Auth(); return nil }

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// TestSeparateServer checks tokens in another process than the one that issues
// them.
func TestSeparateServer(t *testing.T) {
	t.Parallel()
	key, err := jose.GenerateKey(jose.RS256)
	if err != nil {
		t.Fatal(err)
	}
	key = key.WithID("key-1")
	public, err := key.PublicJWK()
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://auth.example.com"
	sign := func(change object) string {
		now := time.Now().Unix()
		claims := object{"iss": issuer, "aud": resource, "sub": "user-1", "azp": "client-1", "iat": now, "exp": now + 60, "scope": "tools:read tools:read"}
		for name, v := range change {
			claims[name] = v
		}
		token, err := jose.Sign(key, jose.Header{Type: "at+jwt"}, claims)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	keys := &jose.KeySet{Keys: []jose.JWK{public}}
	protect := func(change func(c *oauth.AccessTokenConfig)) http.Handler {
		c := oauth.AccessTokenConfig{Keys: keys, Expect: jose.Expect{Issuers: []string{issuer}, Audiences: []string{resource}, Type: "at+jwt"}}
		if change != nil {
			change(&c)
		}
		v, err := mcp.NewAccessTokenVerifier(c)
		if err != nil {
			t.Fatal(err)
		}
		return v.RequireToken(echo)
	}
	const challenge = `resource_metadata="` + metadataURL + `"`
	h := protect(nil)
	if w := call(t, h, "Authorization", "Bearer "+sign(nil)); w.Code != 200 || w.Body.String() != `{"aud":"https://api.example.com/mcp","client":"client-1","scopes":["tools:read"],"sub":"user-1"}` {
		t.Errorf("status %d, body %s", w.Code, w.Body)
	}
	wantRefused(t, call(t, h), 401, "missing authorization header", "Bearer "+challenge+", DPoP "+challenge+`, algs="EdDSA ES256 ES512 PS256 RS256"`)
	wantRefused(t, call(t, h, "Authorization", "Bearer "+sign(object{"scope": []string{"tools:read"}})), 401, "access token scope claim is invalid", `Bearer error="invalid_token", error_description="access token scope claim is invalid", `+challenge)

	if w := call(t, h, "Authorization", "Bearer "+sign(object{"iss": issuer + "/"})); w.Code != 401 {
		t.Errorf("another issuer: status %d", w.Code)
	}

	h = protect(func(c *oauth.AccessTokenConfig) { c.Scopes = []string{"tools:call"} })
	w := call(t, h, "Authorization", "Bearer "+sign(nil))
	if got := challengeParams(w.Header().Get("WWW-Authenticate")); w.Code != 403 || got["scope"] != "tools:call" {
		t.Errorf("status %d, challenge %v", w.Code, got)
	}
	if w := call(t, h, "Authorization", "Bearer "+sign(object{"scope": "tools:read tools:call"})); w.Code != 200 {
		t.Errorf("status %d, body %s", w.Code, w.Body)
	}
	h = protect(func(c *oauth.AccessTokenConfig) { c.Expect.Algorithms = []jose.Algorithm{jose.ES256} })
	if w := call(t, h, "Authorization", "Bearer "+sign(nil)); w.Code != 401 {
		t.Errorf("status %d, body %s", w.Code, w.Body)
	}
	h = protect(func(c *oauth.AccessTokenConfig) { c.ErrorBody = func(int, string) any { return "own" } })
	if w := call(t, h); w.Body.String() != `"own"` {
		t.Errorf("body %s", w.Body)
	}
}

func TestRefresh(t *testing.T) {
	t.Parallel()
	t.Run("public client", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e := start(t, nil)
			c := e.client(t, func(in *oauthprovider.AdminCreateClientInput) { in.AuthMethod, in.SkipConsent = ptr("none"), nil })
			answer := e.code(t, c.ClientID, nil)
			if answer.Get("state") != "state-1" || answer.Get("iss") != e.BaseURL {
				t.Errorf("answer %v", answer)
			}
			tokens := e.post(t, "/oauth2/token", exchange(answer.Get("code"), params{"client_id": c.ClientID})).Want(t, 200).Decode[oauthprovider.TokenResponse](t)
			if tokens.AccessToken == "" || tokens.IDToken == "" || tokens.RefreshToken == "" || tokens.TokenType != "Bearer" || tokens.Scope != "openid offline_access" {
				t.Errorf("tokens %+v", tokens)
			}
			refresh := func() reply {
				return e.post(t, "/oauth2/token", params{"grant_type": "refresh_token", "refresh_token": tokens.RefreshToken, "client_id": c.ClientID})
			}
			first := refresh().Want(t, 200).Decode[object](t)
			time.Sleep(29 * time.Second)
			second := refresh().Want(t, 200).Decode[object](t)
			for _, name := range []string{"access_token", "refresh_token", "expires_at", "token_type", "scope", "id_token"} {
				if first[name] == nil || first[name] != second[name] {
					t.Errorf("%s: %v, then %v", name, first[name], second[name])
				}
			}
			if second["expires_in"].(float64) > first["expires_in"].(float64) {
				t.Errorf("expires in %v, then %v", first["expires_in"], second["expires_in"])
			}
			time.Sleep(2 * time.Second)
			refresh().Want(t, 400)
		})
	})
	e := start(t, anybody)
	c := e.app.Post(t, "/oauth2/register", object{"client_name": "confidential", "redirect_uris": []string{callback}, "token_endpoint_auth_method": "client_secret_basic"}, backend).
		Want(t, 201).Decode[oauthprovider.ClientInfo](t)
	mint := func(t *testing.T) params {
		t.Helper()
		form := exchange(e.code(t, c.ClientID, nil).Get("code"), nil)
		tokens := e.post(t, "/oauth2/token", form, basic(c.ClientID, c.Secret)).Want(t, 200).Decode[oauthprovider.TokenResponse](t)
		return params{"grant_type": "refresh_token", "refresh_token": tokens.RefreshToken}
	}
	refused := func(t *testing.T, r reply, status int) {
		t.Helper()
		if body := r.Want(t, status).Decode[object](t); body["error"] != "invalid_client" || body["access_token"] != nil {
			t.Errorf("answer %s", r.Body)
		}
	}
	t.Run("without the secret", func(t *testing.T) {
		form := mint(t)
		form["client_id"] = c.ClientID
		refused(t, e.post(t, "/oauth2/token", form), 400)
	})
	t.Run("wrong secret", func(t *testing.T) {
		refused(t, e.post(t, "/oauth2/token", mint(t), basic(c.ClientID, "wrong-secret")), 401)
	})
	t.Run("right secret", func(t *testing.T) {
		form := mint(t)
		tokens := e.post(t, "/oauth2/token", form, basic(c.ClientID, c.Secret)).Want(t, 200).Decode[oauthprovider.TokenResponse](t)
		if tokens.AccessToken == "" || tokens.RefreshToken == "" || tokens.RefreshToken == form["refresh_token"] {
			t.Errorf("tokens %+v", tokens)
		}
	})
	t.Run("disabled client", func(t *testing.T) {
		form := mint(t)
		set := func(disabled bool) {
			if _, err := e.DB().Update[oauthprovider.Client](t.Context(), db.Patch{"disabled": disabled}, db.Eq("clientId", c.ClientID)); err != nil {
				t.Fatal(err)
			}
		}
		set(true)
		defer set(false)
		r := e.post(t, "/oauth2/token", form, basic(c.ClientID, c.Secret))
		if refused(t, r, 401); r.Header.Get("WWW-Authenticate") != `Basic realm="oauth"` {
			t.Errorf("headers %v", r.Header)
		}
	})
}
