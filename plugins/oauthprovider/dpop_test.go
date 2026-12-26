package oauthprovider_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const bound = "https://bound.example.com"

// boundResource adds a resource that demands bound tokens.
func boundResource(c *config) {
	anyResource(c)
	c.Resources = append(c.Resources, oauthprovider.ResourceConfig{Identifier: bound, DPoPRequired: true})
}

func confirmed(tb testing.TB, tokens *tokens, key proofKey) {
	tb.Helper()
	cnf, _ := claimsOf(tb, tokens.AccessToken)["cnf"].(map[string]any)
	if tokens.TokenType != "DPoP" || cnf["jkt"] != key.thumbprint(tb) || len(cnf) != 1 {
		tb.Errorf("token_type is %q and cnf %v", tokens.TokenType, cnf)
	}
}

func TestDPoP(t *testing.T) {
	t.Parallel()
	e := start(t, boundResource)
	c := e.client(t)
	key, other := newProofKey(t), newProofKey(t)
	const invalid = "invalid_dpop_proof"
	// Each code is good for one more request after a refused one.
	keepsCode := func(t *testing.T, change params, refused betterauthtest.RequestOption, description string) {
		t.Helper()
		code := e.code(t, c, change)
		var opts []betterauthtest.RequestOption
		if refused != nil {
			opts = append(opts, refused)
		}
		wantError(t, e.token(t, c, exchange(code), opts...), 400, invalid, description)
		confirmed(t, decodeTokens(t, e.token(t, c, exchange(code), key.forToken(t, e))), key)
	}

	t.Run("proof is optional", func(t *testing.T) {
		t.Parallel()
		tokens := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, params{"resource": api})), key.forToken(t, e)))
		confirmed(t, tokens, key)
	})
	t.Run("opaque token", func(t *testing.T) {
		t.Parallel()
		tokens := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, nil)), key.forToken(t, e)))
		in := e.introspect(t, c, tokens.AccessToken)
		if cnf, _ := in["cnf"].(map[string]any); tokens.TokenType != "DPoP" || in["token_type"] != "DPoP" || cnf["jkt"] != key.thumbprint(t) {
			t.Errorf("tokens %+v, introspection %v", tokens, in)
		}
	})
	t.Run("resource requires one", func(t *testing.T) {
		t.Parallel()
		keepsCode(t, params{"resource": bound}, nil, "DPoP proof header is required")
	})
	t.Run("code is bound", func(t *testing.T) {
		t.Parallel()
		change := params{"resource": api, "dpop_jkt": key.thumbprint(t)}
		keepsCode(t, change, nil, "DPoP proof header is required")
		keepsCode(t, change, other.forToken(t, e), "")
	})
	for name, option := range map[string]betterauthtest.RequestOption{
		"other URL":    withProof(key.proof(t, "POST", e.BaseURL+"/oauth2/introspect", "")),
		"other method": withProof(key.proof(t, "GET", e.BaseURL+"/oauth2/token", "")),
		"garbage":      withProof("garbage"),
		"two proofs": func(r *http.Request) {
			for range 2 {
				r.Header.Add("DPoP", key.proof(t, "POST", e.BaseURL+"/oauth2/token", ""))
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			keepsCode(t, params{"resource": api}, option, "")
		})
	}
	t.Run("replayed proof", func(t *testing.T) {
		t.Parallel()
		proof := withProof(key.proof(t, "POST", e.BaseURL+"/oauth2/token", ""))
		decodeTokens(t, e.token(t, c, exchange(e.code(t, c, params{"resource": api})), proof))
		code := e.code(t, c, params{"resource": api})
		wantError(t, e.token(t, c, exchange(code), proof), 400, invalid, "DPoP proof jti has already been used")
		decodeTokens(t, e.token(t, c, exchange(code), key.forToken(t, e))) // the code is not used up
	})
	t.Run("concurrent, one proof", func(t *testing.T) {
		t.Parallel()
		var database tap
		e := start(t, func(c *config) { anyResource(c) }, options{server: database.use})
		c := e.client(t)
		code := e.code(t, c, params{"resource": api})
		proof := withProof(key.proof(t, "POST", e.BaseURL+"/oauth2/token", ""))
		var first *tokens
		database.once("insert verification", func() { // when the proof is about to be used
			first = decodeTokens(t, e.token(t, c, exchange(code), proof))
		})
		wantError(t, e.token(t, c, exchange(code), proof), 400, invalid, "DPoP proof jti has already been used")
		confirmed(t, first, key)
		if e.introspect(t, c, first.AccessToken)["active"] != true {
			t.Error("the token of the first request is not active")
		}
	})
	t.Run("client has to use it", func(t *testing.T) {
		t.Parallel()
		c := e.client(t, func(in *clientInput) { in.DPoPBound = ptr(true) })
		if !*c.DPoPBound {
			t.Error("the setting is not returned")
		}
		code := e.code(t, c, nil)
		wantError(t, e.token(t, c, exchange(code)), 400, invalid, "DPoP proof header is required")
		decodeTokens(t, e.token(t, c, exchange(code), key.forToken(t, e)))
	})
	t.Run("refresh", func(t *testing.T) {
		t.Parallel()
		tokens := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, params{"scope": "openid offline_access", "resource": api})), key.forToken(t, e)))
		wantError(t, e.token(t, c, refresh(tokens.RefreshToken)), 400, invalid, "DPoP proof header is required")
		wantError(t, e.token(t, c, refresh(tokens.RefreshToken), other.forToken(t, e)), 400, invalid, "")
		for range 2 {
			tokens = decodeTokens(t, e.token(t, c, refresh(tokens.RefreshToken), key.forToken(t, e)))
			confirmed(t, tokens, key)
		}
	})
}

func TestDPoPProofAge(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := start(t, func(c *config) { anyResource(c); c.DPoP.MaxAge = time.Minute })
		c, key := e.client(t), newProofKey(t)
		proof := key.forToken(t, e)
		time.Sleep(61 * time.Second)
		wantError(t, e.token(t, c, exchange(e.code(t, c, nil)), proof), 400, "invalid_dpop_proof", "")
	})
}

func TestDPoPRegistration(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) { c.Registration.Enabled = true })
	c := e.user.Post(t, "/oauth2/register", map[string]any{"redirect_uris": []string{callback}, "dpop_bound_access_tokens": true}).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
	if c.DPoPBound == nil || !*c.DPoPBound {
		t.Errorf("client is %+v", c)
	}
	if row := only[oauthprovider.Client](t, e); !*row.DPoPBound {
		t.Error("the setting is not stored")
	}
}

// TestDPoPReuse presents a bound refresh token that was used before.
func TestDPoPReuse(t *testing.T) {
	t.Parallel()
	begin := func(t *testing.T) (e *env, c *oauthprovider.ClientInfo, key proofKey, used string, answer *tokens) {
		e = start(t, func(c *config) { anyResource(c); c.ReuseInterval = 30 * time.Second })
		c, key = e.client(t), newProofKey(t)
		first := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, params{"scope": "openid offline_access", "resource": api})), key.forToken(t, e)))
		return e, c, key, first.RefreshToken, decodeTokens(t, e.token(t, c, refresh(first.RefreshToken), key.forToken(t, e)))
	}
	t.Run("within the interval", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e, c, key, used, answer := begin(t)
			wantError(t, e.token(t, c, refresh(used)), 400, "invalid_dpop_proof", "")
			wantError(t, e.token(t, c, refresh(used), newProofKey(t).forToken(t, e)), 400, "invalid_dpop_proof", "")
			again := decodeTokens(t, e.token(t, c, refresh(used), key.forToken(t, e)))
			if again.AccessToken != answer.AccessToken || again.RefreshToken != answer.RefreshToken || again.TokenType != "DPoP" {
				t.Errorf("got %+v, want %+v", again, answer)
			}
		})
	})
	for name, tc := range map[string]struct {
		proof func(t *testing.T, e *env, key proofKey) []betterauthtest.RequestOption
		code  string
	}{
		"without proof": {func(*testing.T, *env, proofKey) []betterauthtest.RequestOption { return nil }, "invalid_dpop_proof"},
		"other key": {func(t *testing.T, e *env, _ proofKey) []betterauthtest.RequestOption {
			return []betterauthtest.RequestOption{newProofKey(t).forToken(t, e)}
		}, "invalid_dpop_proof"},
		"its key": {func(t *testing.T, e *env, key proofKey) []betterauthtest.RequestOption {
			return []betterauthtest.RequestOption{key.forToken(t, e)}
		}, "invalid_grant"},
	} {
		t.Run("later/"+name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				e, c, key, used, answer := begin(t)
				time.Sleep(time.Minute)
				wantError(t, e.token(t, c, refresh(used), tc.proof(t, e, key)...), 400, tc.code, "")
				next := e.token(t, c, refresh(answer.RefreshToken), key.forToken(t, e))
				// Only who has the key can end the grant.
				if tc.code == "invalid_grant" {
					wantError(t, next, 400, "invalid_grant", "")
				} else if decodeTokens(t, next).RefreshToken == answer.RefreshToken {
					t.Error("the token was not rotated")
				}
			})
		})
	}
}

// issuing is a plugin with endpoints that issue tokens of the provider.
type issuing struct{ p *oauthprovider.Plugin }

type tenantInput struct {
	oauthprovider.ClientCredentials
	Tenant string `path:"tenant"`
}

func (*issuing) ID() string { return "issuing" }

func (i *issuing) Register(reg *betterauth.Registry) error {
	reg.OnInit(func(context.Context) error { i.p, _ = reg.Auth().Plugin[*oauthprovider.Plugin](); return nil })
	issue := func(ctx context.Context, r *betterauth.Request, in oauthprovider.ClientCredentials) (oauthprovider.TokenResponse, error) {
		c, err := i.p.AuthenticateClient(ctx, r, in, oauthprovider.ClientAuthOptions{})
		if err != nil {
			return oauthprovider.TokenResponse{}, err
		}
		return i.p.IssueTokens(ctx, r, "urn:example:issue", oauthprovider.Issue{Client: c.Client, Scopes: []string{"read"}, Resources: []string{api}})
	}
	reg.Endpoint(
		betterauth.NewEndpoint(betterauth.Spec{Name: "issue", Methods: []string{"POST"}, Path: "/test/issue"},
			func(ctx context.Context, r *betterauth.Request, in *oauthprovider.ClientCredentials) (oauthprovider.TokenResponse, error) {
				return issue(ctx, r, *in)
			}),
		betterauth.NewEndpoint(betterauth.Spec{Name: "issueForTenant", Methods: []string{"POST"}, Path: "/test/{tenant}/issue"},
			func(ctx context.Context, r *betterauth.Request, in *tenantInput) (oauthprovider.TokenResponse, error) {
				return issue(ctx, r, in.ClientCredentials)
			}),
	)
	return nil
}

// TestDPoPEndpoints covers for which URL a proof has to be made.
func TestDPoPEndpoints(t *testing.T) {
	t.Parallel()
	key := newProofKey(t)
	t.Run("endpoints of a plugin", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { withScopes("read")(c); anyResource(c) }, options{plugins: []betterauth.Plugin{&issuing{}}})
		c := e.client(t, machine("read"), func(in *clientInput) { in.AuthMethod = ptr("client_secret_post") })
		in := map[string]any{"client_id": c.ClientID, "client_secret": c.Secret}
		for _, path := range []string{"/test/issue", "/test/acme/issue"} {
			confirmed(t, decodeTokens(t, e.app.Post(t, path, in, backend, withProof(key.proof(t, "POST", e.BaseURL+path, "")))), key)
		}
		wantError(t, e.app.Post(t, "/test/acme/issue", in, backend, withProof(key.proof(t, "POST", e.BaseURL+"/test/other/issue", ""))), 400, "invalid_dpop_proof", "")
		wantError(t, e.app.Post(t, "/test/issue", map[string]any{"client_id": c.ClientID}, backend), 400, "invalid_client", "Missing required client credentials")
	})
	t.Run("trailing slash", func(t *testing.T) {
		t.Parallel()
		e := start(t, anyResource, options{server: func(c *betterauth.Config) { c.Advanced.IgnoreTrailingSlash = true }})
		c := e.client(t)
		f := exchange(e.code(t, c, params{"resource": api}))
		confirmed(t, decodeTokens(t, e.post(t, "/oauth2/token/", c, f, withProof(key.proof(t, "POST", e.BaseURL+"/oauth2/token/", "")))), key)
	})
	t.Run("behind a proxy", func(t *testing.T) {
		t.Parallel()
		e := start(t, anyResource, options{server: func(c *betterauth.Config) { c.BaseURL = "https://public.example.com" }})
		c := e.client(t)
		const internal = "http://internal.example:3000/api/auth/oauth2/token"
		send := func(u string) *httptest.ResponseRecorder {
			body := url.Values{}
			for k, v := range exchange(e.code(t, c, params{"resource": api})) {
				body.Set(k, v)
			}
			r := httptest.NewRequestWithContext(t.Context(), "POST", internal, strings.NewReader(body.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Authorization", oauth.EncodeBasicCredentials(c.ClientID, c.Secret))
			r.Header.Set("DPoP", key.proof(t, "POST", u, ""))
			w := httptest.NewRecorder()
			e.ServeHTTP(w, r)
			return w
		}
		if w := send("https://public.example.com/api/auth/oauth2/token"); w.Code != 200 || !strings.Contains(w.Body.String(), `"token_type":"DPoP"`) {
			t.Errorf("%d %s", w.Code, w.Body)
		}
		if w := send(internal); w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_dpop_proof") {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	})
}

// TestDPoPWithSecondaryStorage checks that used proofs are kept where all other
// verifications are.
func TestDPoPWithSecondaryStorage(t *testing.T) {
	t.Parallel()
	for name, stored := range map[string]bool{"secondary storage": false, "database": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, withScopes("read"), options{server: func(c *betterauth.Config) {
				c.SecondaryStorage, c.Session.StoreInDatabase, c.Verification.StoreInDatabase = db.NewMemoryKV(), true, stored
			}})
			c := e.client(t, machine("read"))
			kept := func() int {
				if e.Schema().Table("verification") == nil {
					return 0
				}
				return count[betterauth.Verification](t, e)
			}
			before := kept()
			proof := newProofKey(t).forToken(t, e)
			f := form{"grant_type": "client_credentials", "scope": "read"}
			if got := decodeTokens(t, e.token(t, c, f, proof)); got.TokenType != "DPoP" {
				t.Errorf("got %+v", got)
			}
			if n := kept() - before; (n == 1) != stored {
				t.Errorf("%d proofs are in the database", n)
			}
			wantError(t, e.token(t, c, f, proof), 400, "invalid_dpop_proof", "DPoP proof jti has already been used")
		})
	}
}

func TestConfirmation(t *testing.T) {
	t.Parallel()
	for want, list := range map[string][]*oauthprovider.Confirmation{"Bearer": {nil, {}, {Certificate: "x"}}, "DPoP": {{Thumbprint: "x"}}} {
		for _, c := range list {
			if got := c.TokenType(); got != want {
				t.Errorf("%+v is of type %s", c, got)
			}
		}
	}
	// A stored confirmation without a key does not make a bound token.
	e := start(t, nil)
	c := e.client(t)
	tokens := e.grant(t, c, nil)
	patch[oauthprovider.AccessToken](t, e, db.Patch{"confirmation": &oauthprovider.Confirmation{}})
	if in := e.introspect(t, c, tokens.AccessToken); in["active"] != true || in["token_type"] != "Bearer" {
		t.Errorf("introspection is %v", in)
	}
}
