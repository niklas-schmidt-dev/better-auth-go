package mcp_test

import (
	"encoding/json/v2"
	"net/http"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/mcp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const inactive = `error="invalid_token", error_description="token inactive"`

func protect(t *testing.T, e *env, next http.Handler, change func(c *oauth.AccessTokenConfig)) http.Handler {
	t.Helper()
	c := oauth.AccessTokenConfig{}
	if change != nil {
		change(&c)
	}
	v, err := e.p.AccessTokenVerifier(c)
	if err != nil {
		t.Fatal(err)
	}
	return v.RequireToken(next)
}

func wantStatus(t *testing.T, h http.Handler, token string, status int) {
	t.Helper()
	w := call(t, h, "Authorization", "Bearer "+token)
	if w.Code != status || status == 401 && !strings.Contains(w.Header().Get("WWW-Authenticate"), inactive) {
		t.Errorf("status %d, want %d; challenge %s, body %s", w.Code, status, w.Header().Get("WWW-Authenticate"), w.Body)
	}
}

// TestRecords checks that a token is worth nothing once the server has ended it.
func TestRecords(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(c *mcp.Config){
		"JWT": func(c *mcp.Config) { withTools(c); c.Provider.RevocableJWTs = true },
		"opaque": func(c *mcp.Config) {
			withTools(c)
			c.Provider.Resources = []oauthprovider.ResourceConfig{{Identifier: resource, AccessTokenFormat: oauthprovider.FormatOpaque}}
		},
		"no jwt plugin": func(c *mcp.Config) { withTools(c); c.Provider.OpaqueTokens = true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, configure)
			c := e.client(t, nil)
			credentials := basic(c.ClientID, c.Secret)
			tokens := func() oauthprovider.TokenResponse {
				t.Helper()
				form := exchange(e.code(t, c.ClientID, params{"scope": "openid tools:read", "resource": resource}).Get("code"), nil)
				return e.post(t, "/oauth2/token", form, credentials).Want(t, 200).Decode[oauthprovider.TokenResponse](t)
			}
			h := protect(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				token, _ := oauth.AccessTokenFrom(r.Context())
				_, float := token.Claims["exp"].(float64)
				if token.ExpiresAt.IsZero() || !float || token.ClientID != c.ClientID || !equalSets(token.Scopes, []string{"openid", "tools:read"}) {
					t.Errorf("token %+v", token)
				}
			}), nil)

			first, second := tokens().AccessToken, tokens().AccessToken
			if name != "JWT" && strings.Contains(first, ".") {
				t.Fatal("the token is a JWT")
			}
			wantStatus(t, h, first, 200)
			e.post(t, "/oauth2/revoke", params{"token": first}, credentials).Want(t, 200)
			wantStatus(t, h, first, 401)
			wantStatus(t, h, second, 200)
			setDisabled := func(disabled bool) {
				if _, err := e.DB().Update[oauthprovider.Client](t.Context(), db.Patch{"disabled": disabled}, db.Eq("clientId", c.ClientID)); err != nil {
					t.Fatal(err)
				}
			}
			setDisabled(true)
			wantStatus(t, h, second, 401)
			setDisabled(false)
			wantStatus(t, h, second, 200)
			e.user.Post(t, "/sign-out", nil).Want(t, 200)
			wantStatus(t, h, second, 401)
		})
	}
	t.Run("signed by the application", func(t *testing.T) {
		t.Parallel()
		tokens := jwt.New(jwt.Config{})
		e := start(t, withTools, options{server: func(c *betterauth.Config) { c.Plugins[0] = tokens }})
		claims := object{"iss": e.BaseURL, "aud": resource, "azp": e.client(t, nil).ClientID, "scope": "tools:read"}
		for kind, status := range map[string]int{"": 401, "at+jwt": 200} {
			token, err := tokens.Sign(t.Context(), claims, jwt.SignOptions{Type: kind})
			if err != nil {
				t.Fatal(err)
			}
			wantStatus(t, protect(t, e, echo, nil), token, status)
		}
	})
}

// TestIssuer has a server whose issuer is written with a slash at the end. Tokens of
// older versions have it like that.
func TestIssuer(t *testing.T) {
	t.Parallel()
	const clean = "https://auth.example.com/tenant"
	elsewhere := jwt.Keys{RemoteURL: "https://keys.example.com/jwks", KeyPair: jwt.KeyPair{Algorithm: jose.ES256}}
	for name, keys := range map[string]jwt.Keys{"own keys": {}, "keys elsewhere": elsewhere} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			plugin := jwt.New(jwt.Config{Issuer: clean + "/", Keys: keys})
			e := start(t, withTools, options{server: func(c *betterauth.Config) { c.Plugins[0] = plugin }})
			id := e.client(t, nil).ClientID
			e.Network.Handle("keys.example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rows, err := e.DB().Find[jwt.Key](r.Context())
				if err != nil {
					t.Error(err)
				}
				var keys []object
				for _, row := range rows {
					var key object
					if err := json.Unmarshal([]byte(row.PublicKey), &key); err != nil {
						t.Error(err)
					}
					key["kid"], key["alg"] = row.ID, row.Algorithm
					keys = append(keys, key)
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.MarshalWrite(w, object{"keys": keys})
			}))
			sign := func(issuer string) string {
				token, err := plugin.Sign(t.Context(), object{"iss": issuer, "aud": resource, "azp": id, "sub": id}, jwt.SignOptions{Type: "at+jwt"})
				if err != nil {
					t.Fatal(err)
				}
				return token
			}
			fresh, old := sign(clean), sign(clean+"/")
			records := protect(t, e, echo, nil)
			published := func(c *oauth.AccessTokenConfig) { c.Keys = plugin.PublishedKeys() }
			signatures := protect(t, e, echo, published)
			only := func(change ...func(c *oauth.AccessTokenConfig)) http.Handler {
				return protect(t, e, echo, func(c *oauth.AccessTokenConfig) {
					c.Expect.Issuers = []string{clean + "/"}
					for _, f := range change {
						f(c)
					}
				})
			}
			for check, tc := range map[string]struct {
				h          http.Handler
				fresh, old int
			}{
				"records":              {records, 200, 200},
				"signatures":           {signatures, 200, 401},
				"issuer as configured": {only(), 401, 200},
				"the same, signatures": {only(published), 401, 200},
			} {
				for token, status := range map[string]int{fresh: tc.fresh, old: tc.old} {
					if w := call(t, tc.h, "Authorization", "Bearer "+token); w.Code != status {
						t.Errorf("%s: status %d, want %d: %s", check, w.Code, status, w.Body)
					}
				}
			}
		})
	}
}

// TestSubject has a client that knows users by its own ids. The MCP server gets these, and
// not those of the users.
func TestSubject(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(c *oauthprovider.Config){
		"JWT":    func(c *oauthprovider.Config) { c.PairwiseAccessTokens = true },
		"opaque": func(c *oauthprovider.Config) { c.OpaqueTokens = true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, func(c *mcp.Config) {
				c.Provider.PairwiseSecret = "0123456789abcdef0123456789abcdef"
				change(&c.Provider)
			})
			c := e.client(t, func(in *oauthprovider.AdminCreateClientInput) { in.SubjectType = ptr("pairwise") })
			form := exchange(e.code(t, c.ClientID, params{"scope": "openid", "resource": resource}).Get("code"), nil)
			tokens := e.post(t, "/oauth2/token", form, basic(c.ClientID, c.Secret)).Want(t, 200).Decode[oauthprovider.TokenResponse](t)
			id, err := jose.DecodeUnverified[object](tokens.IDToken)
			if err != nil {
				t.Fatal(err)
			}
			user := e.user.Get(t, "/get-session").Decode[betterauth.SessionUser](t).User.ID
			subject := ""
			h := protect(t, e, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				token, _ := oauth.AccessTokenFrom(r.Context())
				subject = token.Subject
			}), nil)
			wantStatus(t, h, tokens.AccessToken, 200)
			if subject != id.Claims["sub"] || subject == user || subject == "" {
				t.Errorf("the subject is %q, that of the ID token %v and the user %q", subject, id.Claims["sub"], user)
			}
		})
	}
}

// TestNonces uses the nonces of the authorization server for the MCP server as well.
func TestNonces(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *mcp.Config) { withTools(c); c.Provider.DPoP.Nonce.Required = true })
	key, err := jose.GenerateKey(jose.ES256)
	if err != nil {
		t.Fatal(err)
	}
	proof := func(address, token, nonce string) string {
		p, err := oauth.NewDPoPProof(key, oauth.DPoPProofRequest{Method: "POST", URL: address, AccessToken: token, Nonce: nonce})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	c := e.client(t, func(in *oauthprovider.AdminCreateClientInput) {
		in.RedirectURIs, in.GrantTypes, in.MachineScopes = nil, []string{oauth.GrantClientCredentials}, []string{"tools:read"}
	})
	ask := func(nonce string) reply {
		form := params{"grant_type": "client_credentials", "resource": resource}
		return e.post(t, "/oauth2/token", form, basic(c.ClientID, c.Secret), betterauthtest.WithHeader("DPoP", proof(e.BaseURL+"/oauth2/token", "", nonce)))
	}
	r := ask(ask("").Want(t, 400).Header.Get("DPoP-Nonce")).Want(t, 200)
	token, nonce := r.Decode[oauthprovider.TokenResponse](t).AccessToken, r.Header.Get("DPoP-Nonce")

	keys, err := secret.New("another secret for the nonces")
	if err != nil {
		t.Fatal(err)
	}
	own := oauth.NewDPoPNonces(keys, 0)
	asked := func(change func(c *oauth.AccessTokenConfig)) http.Handler {
		return protect(t, e, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=600")
		}), func(c *oauth.AccessTokenConfig) {
			c.PublicURL = "https://api.example.com"
			if change != nil {
				change(c)
			}
		})
	}
	h := asked(nil)
	refused := call(t, h, "Authorization", "DPoP "+token, "DPoP", proof(resource, token, ""))
	if refused.Code != 401 || !strings.HasPrefix(refused.Header().Get("WWW-Authenticate"), `DPoP error="use_dpop_nonce", `) || refused.Header().Get("DPoP-Nonce") == "" ||
		refused.Header().Get("Cache-Control") != "no-store" || refused.Header().Get("Access-Control-Expose-Headers") != "DPoP-Nonce, WWW-Authenticate" ||
		!strings.Contains(refused.Body.String(), `"code":-32000`) {
		t.Errorf("status %d, headers %v, body %s", refused.Code, refused.Header(), refused.Body)
	}
	w := call(t, h, "Authorization", "DPoP "+token, "DPoP", proof(resource, token, nonce))
	if w.Code != 200 || w.Header().Get("DPoP-Nonce") == "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Access-Control-Expose-Headers") != "DPoP-Nonce" {
		t.Errorf("status %d, headers %v, body %s", w.Code, w.Header(), w.Body)
	}
	// An MCP server can have nonces of its own.
	h = asked(func(c *oauth.AccessTokenConfig) { c.DPoP.Nonces = own })
	if w := call(t, h, "Authorization", "DPoP "+token, "DPoP", proof(resource, token, nonce)); w.Code != 401 {
		t.Errorf("status %d with a nonce of another server", w.Code)
	}
	if w := call(t, h, "Authorization", "DPoP "+token, "DPoP", proof(resource, token, own.Issue())); w.Code != 200 {
		t.Errorf("status %d, body %s", w.Code, w.Body)
	}
}
