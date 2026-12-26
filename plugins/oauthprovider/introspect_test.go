package oauthprovider_test

import (
	"context"
	"encoding/json/v2"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const allScopes = "openid profile email offline_access"

func inactive(tb testing.TB, in map[string]any) {
	tb.Helper()
	if in["active"] != false || len(in) != 1 {
		tb.Errorf("introspection is %v", in)
	}
}

func TestIntrospect(t *testing.T) {
	t.Parallel()
	e := start(t, anyResource)
	c := e.client(t)
	opaque, signed := e.grant(t, c, params{"scope": allScopes}), e.grant(t, c, params{"scope": allScopes, "resource": api})
	userID, sessionID := e.userID(t), e.sessionID(t)
	for name, tc := range map[string]struct {
		token  string
		hint   string
		active bool
	}{
		"JWT with hint":               {signed.AccessToken, "access_token", true},
		"JWT":                         {signed.AccessToken, "-", true},
		"opaque with hint":            {opaque.AccessToken, "access_token", true},
		"opaque":                      {opaque.AccessToken, "-", true},
		"with scheme":                 {"Bearer " + opaque.AccessToken, "-", true},
		"refresh token with hint":     {opaque.RefreshToken, "refresh_token", true},
		"refresh token":               {opaque.RefreshToken, "-", true},
		"unknown hint":                {opaque.RefreshToken, "other", true},
		"refresh token, wrong hint":   {opaque.RefreshToken, "access_token", true},
		"access token, wrong hint":    {opaque.AccessToken, "refresh_token", true},
		"unknown with hint":           {"unknown", "access_token", false},
		"unknown":                     {"unknown", "-", false},
		"JWT, wrong hint":             {signed.AccessToken, "refresh_token", true},
		"ID token is no access token": {opaque.IDToken, "-", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := e.introspect(t, c, tc.token, form{"token_type_hint": tc.hint})
			if !tc.active {
				inactive(t, in)
				return
			}
			if in["active"] != true || in["client_id"] != c.ClientID || in["iss"] != e.BaseURL || in["scope"] != allScopes || in["sub"] != userID ||
				in["sid"] != sessionID || in["exp"] == nil || in["iat"] == nil || in["token_type"] != "Bearer" {
				t.Errorf("introspection is %v", in)
			}
		})
	}
	t.Run("audience", func(t *testing.T) {
		t.Parallel()
		want := []string{api, e.BaseURL + "/oauth2/userinfo"}
		if got := audience(e.introspect(t, c, signed.AccessToken)); !same(got, want) {
			t.Errorf("aud is %v", got)
		}
		if got := e.introspect(t, c, opaque.AccessToken)["aud"]; got != nil {
			t.Errorf("aud is %v without a resource", got)
		}
	})
	t.Run("without credentials", func(t *testing.T) {
		t.Parallel()
		for _, f := range []form{{"token": opaque.AccessToken}, {"token": opaque.AccessToken, "client_id": c.ClientID}} {
			r := wantError(t, e.post(t, "/oauth2/introspect", nil, f), 401, "invalid_client", "missing required credentials")
			if r.Header.Get("WWW-Authenticate") != challenge || r.Header.Get("Access-Control-Expose-Headers") != "WWW-Authenticate" {
				t.Errorf("headers are %v", r.Header)
			}
		}
	})
	t.Run("without token", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.post(t, "/oauth2/introspect", c, form{}), 400, "invalid_request", "token is required")
	})
	t.Run("other client", func(t *testing.T) {
		t.Parallel()
		inactive(t, e.introspect(t, e.client(t), opaque.AccessToken))
		inactive(t, e.introspect(t, e.client(t), opaque.RefreshToken))
	})
	t.Run("not cached", func(t *testing.T) {
		t.Parallel()
		r := e.post(t, "/oauth2/introspect", c, form{"token": "unknown"})
		if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Pragma") != "no-cache" {
			t.Errorf("headers are %v", r.Header)
		}
	})
}

func TestIntrospectAfterSession(t *testing.T) {
	t.Parallel()
	e := start(t, anyResource)
	c := e.client(t)
	type grant struct {
		browser browser
		session string
		tokens  *tokens
	}
	begin := func(t *testing.T, change params) grant {
		b := e.SignIn(t)
		p := params{"scope": allScopes}
		maps.Copy(p, change)
		code := e.open(t, b, c, p).Query().Get("code")
		return grant{b, b.Get(t, "/get-session").Decode[betterauth.SessionUser](t).Session.ID, decodeTokens(t, e.token(t, c, exchange(code)))}
	}
	for name, change := range map[string]params{"opaque": nil, "JWT": {"resource": api}} {
		t.Run("sign-out/"+name, func(t *testing.T) {
			t.Parallel()
			g := begin(t, change)
			g.browser.Post(t, "/sign-out", nil).Want(t, 200)
			inactive(t, e.introspect(t, c, g.tokens.AccessToken))
			wantError(t, e.userInfo(t, g.tokens.AccessToken), 401, "invalid_token", "")
		})
		t.Run("expired/"+name, func(t *testing.T) {
			t.Parallel()
			g := begin(t, change)
			e.expire(t, g.session)
			inactive(t, e.introspect(t, c, g.tokens.AccessToken))
		})
	}
	t.Run("revoked", func(t *testing.T) {
		t.Parallel()
		g := begin(t, nil)
		patch[oauthprovider.AccessToken](t, e, db.Patch{"revoked": time.Now()}, db.Eq("sessionId", g.session))
		inactive(t, e.introspect(t, c, g.tokens.AccessToken))
	})
	t.Run("offline refresh token", func(t *testing.T) {
		t.Parallel()
		g := begin(t, nil)
		g.browser.Post(t, "/sign-out", nil).Want(t, 200)
		in := e.introspect(t, c, g.tokens.RefreshToken)
		if in["active"] != true || in["sid"] != nil || in["sub"] == nil {
			t.Errorf("introspection is %v", in)
		}
	})
	t.Run("refreshed after the session", func(t *testing.T) {
		t.Parallel()
		g := begin(t, params{"resource": api})
		e.expire(t, g.session)
		tokens := decodeTokens(t, e.token(t, c, refresh(g.tokens.RefreshToken)))
		if in := e.introspect(t, c, tokens.AccessToken); in["active"] != true || in["sid"] != nil {
			t.Errorf("introspection is %v", in)
		}
	})
}

func TestIntrospectKeepsKeys(t *testing.T) {
	t.Parallel()
	var database tap
	e := start(t, anyResource, options{server: database.use})
	c := e.client(t)
	tokens := e.grant(t, c, params{"scope": allScopes, "resource": api})
	reads := 0
	database.on(func(_ context.Context, statement string) error {
		if statement == "select jwks" {
			reads++
		}
		return nil
	})
	for range 3 {
		if in := e.introspect(t, c, tokens.AccessToken); in["active"] != true {
			t.Fatalf("introspection is %v", in)
		}
	}
	if reads > 1 {
		t.Errorf("the keys were read %d times", reads)
	}
}

// TestClaimsAtIntrospection compares the custom claims of JWT and opaque tokens.
func TestClaimsAtIntrospection(t *testing.T) {
	t.Parallel()
	for name, opaque := range map[string]bool{"JWT": false, "opaque": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, func(c *config) {
				anyResource(c)
				c.Resources[0].Claims = map[string]any{"tier": "gold", "client_id": "evil"}
				c.OpaqueTokens = opaque
				c.AccessTokenClaims = func(_ context.Context, in oauthprovider.ClaimsInput) (map[string]any, error) {
					out := map[string]any{"first_resource": "", "for": in.Client.ClientID, "sub": "evil", "scope": "evil", "cnf": "evil"}
					if len(in.Resources) > 0 {
						out["first_resource"] = in.Resources[0]
					}
					if in.User != nil {
						out["mail"] = in.User.Email
					}
					return out, nil
				}
			})
			c := e.client(t)
			tokens := e.grant(t, c, params{"scope": allScopes, "resource": api})
			if strings.Contains(tokens.AccessToken, ".") == opaque {
				t.Errorf("access token is %s", tokens.AccessToken)
			}
			in := e.introspect(t, c, tokens.AccessToken)
			if in["active"] != true || in["first_resource"] != api || in["tier"] != "gold" || in["for"] != c.ClientID || in["mail"] != "test@test.com" ||
				in["sub"] != e.userID(t) || in["client_id"] != c.ClientID || in["scope"] != allScopes || in["cnf"] != nil ||
				!same(audience(in), []string{api, e.BaseURL + "/oauth2/userinfo"}) {
				t.Errorf("introspection is %v", in)
			}
		})
	}
}

// TestIntrospectionByOthers covers who may ask about a token.
func TestIntrospectionByOthers(t *testing.T) {
	t.Parallel()
	for name, opaque := range map[string]bool{"JWT": false, "opaque": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, func(c *config) {
				c.Resources = []oauthprovider.ResourceConfig{{Identifier: api}, {Identifier: "https://b.example.com"}}
				c.OpaqueTokens, c.PairwiseSecret = opaque, strings.Repeat("p", 32)
			})
			c := e.client(t, linked(api), func(in *clientInput) { in.SubjectType = ptr("pairwise") })
			server, stranger := e.client(t, linked(api)), e.client(t, linked("https://b.example.com"))
			tokens := e.grant(t, c, params{"scope": allScopes, "resource": api})
			subject := claimsOf(t, tokens.IDToken)["sub"]
			if subject == e.userID(t) {
				t.Error("the subject is not pairwise")
			}
			for _, asking := range []*oauthprovider.ClientInfo{c, server} {
				if in := e.introspect(t, asking, tokens.AccessToken); in["active"] != true || in["client_id"] != c.ClientID || in["sub"] != subject {
					t.Errorf("introspection is %v, subject %v", in, subject)
				}
			}
			inactive(t, e.introspect(t, stranger, tokens.AccessToken))
			inactive(t, e.introspect(t, server, tokens.RefreshToken))
			// Without a resource nobody else serves it.
			alone := e.grant(t, c, params{"scope": allScopes})
			inactive(t, e.introspect(t, server, alone.AccessToken))
			if in := e.introspect(t, c, alone.AccessToken); in["active"] != true {
				t.Errorf("introspection is %v", in)
			}
		})
	}
}

// TestTokenOutlivesResource changes the resource after tokens were issued.
func TestTokenOutlivesResource(t *testing.T) {
	t.Parallel()
	for name, opaque := range map[string]bool{"JWT": false, "opaque": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, func(c *config) {
				c.Resources = []oauthprovider.ResourceConfig{{Identifier: api, Claims: map[string]any{"tier": "gold"}}}
				c.AnyClientResource, c.OpaqueTokens = true, opaque
			})
			c := e.client(t)
			tokens := e.grant(t, c, params{"scope": allScopes, "resource": api})
			patch[oauthprovider.Resource](t, e, db.Patch{"disabled": true})
			if in := e.introspect(t, c, tokens.AccessToken); in["active"] != true || in["tier"] != "gold" {
				t.Errorf("disabled: introspection is %v", in)
			}
			if _, err := e.p.API.DeleteResource.Call(t.Context(), oauthprovider.ResourcePath{Identifier: api}, as(e.user)); err != nil {
				t.Fatal(err)
			}
			inactive(t, e.introspect(t, c, tokens.AccessToken))
			wantError(t, e.userInfo(t, tokens.AccessToken), 401, "invalid_token", "")
		})
	}
}

func TestIntrospectPrefixes(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		withScopes("read")(c)
		c.Prefix = oauthprovider.Prefix{AccessToken: "at_", RefreshToken: "rt_"}
	})
	m, c := e.client(t, machine("read")), e.client(t)
	access := decodeTokens(t, e.token(t, m, form{"grant_type": "client_credentials"})).AccessToken
	if in := e.introspect(t, m, access); in["active"] != true || in["client_id"] != m.ClientID || in["scope"] != "read" || in["sub"] != nil {
		t.Errorf("introspection is %v", in)
	}
	token := e.grant(t, c, params{"scope": "openid offline_access"}).RefreshToken
	if in := e.introspect(t, c, token); in["active"] != true || in["scope"] != "openid offline_access" {
		t.Errorf("introspection is %v", in)
	}
	e.post(t, "/oauth2/revoke", m, form{"token": access}).Want(t, 200)
	inactive(t, e.introspect(t, m, access))
	e.post(t, "/oauth2/revoke", c, form{"token": token}).Want(t, 200)
	inactive(t, e.introspect(t, c, token))
}

// TestRefreshFormatErrors tells tokens that are not refresh tokens from failures
// of the decoder.
func TestRefreshFormatErrors(t *testing.T) {
	t.Parallel()
	begin := func(t *testing.T, opaque bool, decode func(e *env, s string) (string, error)) (*env, *oauthprovider.ClientInfo, *tokens) {
		var e *env
		e = start(t, func(c *config) {
			c.OpaqueTokens = opaque
			c.RefreshFormat = &oauthprovider.RefreshFormat{
				Encode: func(_ context.Context, t oauthprovider.SessionToken) (string, error) { return "v1." + t.Token, nil },
				Decode: func(_ context.Context, s string) (string, error) { return decode(e, s) },
			}
		})
		c := e.client(t)
		return e, c, e.grant(t, c, params{"scope": "openid offline_access"})
	}
	for name, foreign := range map[string]error{"foreign": oauthprovider.ErrForeignToken, "malformed": jose.ErrMalformed, "decryption": jose.ErrDecrypt, "refusal": oauthprovider.Error(400, "invalid_request", "no token")} {
		for _, opaque := range []bool{false, true} {
			if opaque {
				name += ", without the jwt plugin"
			}
			foreignFormat(t, name, foreign, opaque, begin)
		}
	}
	for name, failure := range map[string]error{"plain error": errStore, "timeout": context.DeadlineExceeded} {
		t.Run("failure/"+name, func(t *testing.T) {
			t.Parallel()
			e, c, tokens := begin(t, false, func(*env, string) (string, error) { return "", failure })
			for _, hint := range []string{"-", "refresh_token"} {
				for _, path := range []string{"/oauth2/introspect", "/oauth2/revoke"} {
					r := e.post(t, path, c, form{"token": tokens.RefreshToken, "token_type_hint": hint}).Want(t, http.StatusInternalServerError)
					if strings.Contains(string(r.Body), failure.Error()) {
						t.Errorf("the cause is in the answer: %s", r.Body)
					}
				}
			}
		})
	}
}

// foreignFormat has values that the decoder of refresh tokens does not know. They may be
// tokens of another kind.
func foreignFormat(t *testing.T, name string, foreign error, opaque bool, begin func(*testing.T, bool, func(*env, string) (string, error)) (*env, *oauthprovider.ClientInfo, *tokens)) {
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		e, c, tokens := begin(t, opaque, func(_ *env, s string) (string, error) {
			s, ok := strings.CutPrefix(s, "v1.")
			if !ok {
				return "", foreign
			}
			return s, nil
		})
		for _, hint := range []string{"-", "access_token", "refresh_token"} {
			inactive(t, e.introspect(t, c, "unknown", form{"token_type_hint": hint}))
		}
		for _, token := range []string{tokens.AccessToken, tokens.RefreshToken} {
			if in := e.introspect(t, c, token, form{"token_type_hint": "refresh_token"}); in["active"] != true {
				t.Errorf("introspection is %v", in)
			}
		}
		for _, token := range []string{"unknown", tokens.AccessToken, tokens.RefreshToken} {
			e.post(t, "/oauth2/revoke", c, form{"token": token, "token_type_hint": "refresh_token"}).Want(t, 200)
			inactive(t, e.introspect(t, c, token))
		}
	})
}

func TestRevoke(t *testing.T) {
	t.Parallel()
	e := start(t, anyResource)
	c := e.client(t)
	revoke := func(t *testing.T, c *oauthprovider.ClientInfo, token, hint string) reply {
		return e.post(t, "/oauth2/revoke", c, form{"token": token, "token_type_hint": hint})
	}
	for name, tc := range map[string]struct {
		refresh bool
		hint    string
	}{
		"access token with hint":    {false, "access_token"},
		"access token":              {false, "-"},
		"unknown hint":              {false, "other"},
		"access token, wrong hint":  {false, "refresh_token"},
		"refresh token with hint":   {true, "refresh_token"},
		"refresh token":             {true, "-"},
		"refresh token, wrong hint": {true, "access_token"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := e.client(t)
			tokens := e.grant(t, c, params{"scope": allScopes})
			token := tokens.AccessToken
			if tc.refresh {
				token = tokens.RefreshToken
			}
			// The second request finds a revoked token, or none.
			for range 2 {
				if r := revoke(t, c, token, tc.hint).Want(t, 200); string(r.Body) != "null" {
					t.Errorf("body is %q", r.Body)
				}
				inactive(t, e.introspect(t, c, token))
			}
			if tc.refresh { // RFC 7009 §2.1
				wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "")
			}
		})
	}
	t.Run("JWT", func(t *testing.T) {
		t.Parallel()
		tokens := e.grant(t, c, params{"scope": allScopes, "resource": api})
		for _, hint := range []string{"access_token", "-"} {
			wantError(t, revoke(t, c, tokens.AccessToken, hint), 400, "unsupported_token_type", "")
		}
	})
	t.Run("without credentials", func(t *testing.T) {
		t.Parallel()
		r := wantError(t, revoke(t, nil, "x", "-"), 401, "invalid_client", "missing required credentials")
		if r.Header.Get("WWW-Authenticate") != challenge || r.Header.Get("Access-Control-Expose-Headers") != "WWW-Authenticate" {
			t.Errorf("headers are %v", r.Header)
		}
	})
	t.Run("without token", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.post(t, "/oauth2/revoke", c, form{}), 400, "invalid_request", "token is required")
	})
	t.Run("token of another client", func(t *testing.T) {
		t.Parallel()
		c, other := e.client(t), e.client(t)
		tokens := e.grant(t, c, params{"scope": allScopes})
		signed := e.grant(t, c, params{"resource": api})
		// A client that anybody can claim to be learns nothing.
		open := e.client(t, public)
		for _, token := range []string{tokens.AccessToken, tokens.RefreshToken, signed.AccessToken} {
			for _, hint := range []string{"-", "refresh_token"} {
				wantError(t, revoke(t, other, token, hint), 400, "invalid_request", "client is not authorized to revoke the presented token")
				revoke(t, open, token, hint).Want(t, 200)
			}
		}
		e.userInfo(t, tokens.AccessToken).Want(t, 200)
		decodeTokens(t, e.token(t, c, refresh(tokens.RefreshToken)))
	})
	t.Run("unknown token", func(t *testing.T) {
		t.Parallel()
		for _, hint := range []string{"-", "access_token", "refresh_token"} {
			revoke(t, c, "unknown", hint).Want(t, 200)
		}
	})
	// A used refresh token ends the grant, but only that of its client.
	t.Run("used token", func(t *testing.T) {
		t.Parallel()
		a, b := e.client(t), e.client(t)
		first, second := e.grant(t, a, params{"scope": allScopes}), e.grant(t, b, params{"scope": allScopes})
		rotated := decodeTokens(t, e.token(t, a, refresh(first.RefreshToken)))
		wantError(t, revoke(t, b, first.RefreshToken, "refresh_token"), 400, "invalid_request", "client is not authorized to revoke the presented token")
		second = decodeTokens(t, e.token(t, b, refresh(second.RefreshToken)))
		rotated = decodeTokens(t, e.token(t, a, refresh(rotated.RefreshToken)))
		revoke(t, a, first.RefreshToken, "refresh_token").Want(t, 200)
		wantError(t, e.token(t, a, refresh(rotated.RefreshToken)), 400, "invalid_grant", "")
		decodeTokens(t, e.token(t, b, refresh(second.RefreshToken)))
	})
	t.Run("public client", func(t *testing.T) {
		t.Parallel()
		c := e.client(t, public)
		tokens := e.grant(t, c, params{"scope": allScopes})
		revoke(t, c, tokens.RefreshToken, "-").Want(t, 200)
		wantError(t, e.token(t, c, refresh(tokens.RefreshToken)), 400, "invalid_grant", "")
	})
}

// badTokens are JWTs that are no valid access tokens of the server.
func badTokens(t *testing.T, e *env, c *oauthprovider.ClientInfo) map[string]string {
	t.Helper()
	foreign, err := jose.GenerateKey(jose.EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	claims := map[string]any{"sub": "x", "azp": c.ClientID, "iss": e.BaseURL, "aud": api, "iat": now, "exp": now + 3600}
	unknown, err := jose.Sign(foreign.WithID("unknown"), jose.Header{Type: "at+jwt"}, claims)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"alg none": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.", "unknown key": unknown}
}

func TestInvalidJWTs(t *testing.T) {
	t.Parallel()
	var database tap
	e := start(t, anyResource, options{server: database.use})
	c := e.client(t)
	valid := e.grant(t, c, params{"scope": allScopes, "resource": api}).AccessToken
	if in := e.introspect(t, c, valid); in["active"] != true {
		t.Errorf("introspection is %v", in)
	}
	e.userInfo(t, valid).Want(t, 200)

	tokens := badTokens(t, e, c)
	parts := strings.Split(valid, ".")
	first := "A"
	if strings.HasPrefix(parts[2], "A") {
		first = "B"
	}
	tokens["signature"] = parts[0] + "." + parts[1] + "." + first + parts[2][1:]
	j, _ := e.Auth.Plugin[*jwt.Plugin]()
	now := time.Now().Unix()
	for name, claims := range map[string]map[string]any{
		"other issuer": {"sub": "x", "azp": c.ClientID, "iss": "https://wrong-issuer.example.com", "aud": api, "iat": now, "exp": now + 60},
		"expired":      {"sub": "x", "azp": c.ClientID, "iss": e.BaseURL, "aud": api, "iat": now - 60, "exp": now - 30},
		"no client":    {"sub": e.userID(t), "iss": e.BaseURL, "aud": api, "iat": now, "exp": now + 60},
		"other client": {"sub": "x", "azp": "nobody", "iss": e.BaseURL, "aud": api, "iat": now, "exp": now + 60},
		"audience":     {"sub": "x", "azp": c.ClientID, "iss": e.BaseURL, "aud": "https://unknown.example.com", "iat": now, "exp": now + 60},
	} {
		token, err := j.Sign(t.Context(), claims, jwt.SignOptions{Type: "at+jwt"})
		if err != nil {
			t.Fatal(err)
		}
		tokens[name] = token
	}
	for name, token := range tokens {
		t.Run(name, func(t *testing.T) {
			inactive(t, e.introspect(t, c, token))
			r := wantError(t, e.userInfo(t, token), 401, "invalid_token", "Invalid access token")
			if got := r.Header.Get("WWW-Authenticate"); got != `Bearer error="invalid_token", error_description="Invalid access token"` {
				t.Errorf("challenge is %q", got)
			}
			r = e.post(t, "/oauth2/revoke", c, form{"token": token})
			if name == "other client" {
				wantError(t, r, 400, "invalid_request", "")
			} else if r.Want(t, 200); string(r.Body) != "null" {
				t.Errorf("revocation is answered with %s", r.Body)
			}
		})
	}
	// The own session tokens of the jwt plugin are no access tokens.
	session := e.user.Get(t, "/token").Decode[map[string]string](t)["token"]
	if strings.Count(session, ".") != 2 {
		t.Fatalf("no session token: %q", session)
	}
	inactive(t, e.introspect(t, c, session))
	wantError(t, e.userInfo(t, session), 401, "invalid_token", "")

	database.on(func(_ context.Context, statement string) error {
		if statement == "select oauthResource" {
			return errStore
		}
		return nil
	})
	for _, path := range []string{"/oauth2/introspect", "/oauth2/revoke"} {
		if r := e.post(t, path, c, form{"token": valid}).Want(t, 500); strings.Contains(string(r.Body), errStore.Error()) {
			t.Errorf("the cause is in the answer: %s", r.Body)
		}
	}
}

// TestAccessTokenType has tokens that the server has signed. Only the type tells which
// of them are access tokens (RFC 9068 §4).
func TestAccessTokenType(t *testing.T) {
	t.Parallel()
	e := start(t, anyResource)
	c := e.client(t)
	j, _ := e.Auth.Plugin[*jwt.Plugin]()
	for typ, active := range map[string]bool{"": false, "JWT": false, "at+jwt": true, "application/at+jwt": true, "AT+JWT": true} {
		now := time.Now().Unix()
		claims := map[string]any{"sub": e.userID(t), "azp": c.ClientID, "iss": e.BaseURL, "aud": api, "scope": "openid", "iat": now, "exp": now + 60}
		token, err := j.Sign(t.Context(), claims, jwt.SignOptions{Type: typ})
		if err != nil {
			t.Fatal(err)
		}
		if in := e.introspect(t, c, token); in["active"] != active {
			t.Errorf("type %q: %v", typ, in)
		}
		if r := e.userInfo(t, token); (r.Status == 200) != active {
			t.Errorf("type %q: UserInfo is answered with %d", typ, r.Status)
		}
	}
}

func TestJWTsWithoutPlugin(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) { c.OpaqueTokens = true })
	c := e.client(t)
	unknown := e.post(t, "/oauth2/revoke", c, form{"token": "unknown-opaque-token"})
	for _, token := range badTokens(t, e, c) {
		inactive(t, e.introspect(t, c, token))
		wantError(t, e.userInfo(t, token), 401, "invalid_token", "")
		if r := e.post(t, "/oauth2/revoke", c, form{"token": token}); r.Status != unknown.Status || string(r.Body) != string(unknown.Body) {
			t.Errorf("revocation is answered with %d %s", r.Status, r.Body)
		}
	}
}

// TestOpaqueJWT has opaque tokens that look like JWTs of somebody else.
func TestOpaqueJWT(t *testing.T) {
	t.Parallel()
	foreign := newSigner(t, "foreign")
	e := start(t, func(c *config) {
		c.GenerateAccessToken = func(context.Context) (string, error) {
			return foreign.assertion(t, "x", api, nil), nil
		}
	})
	c := e.client(t)
	token := e.grant(t, c, params{"scope": allScopes}).AccessToken
	if strings.Count(token, ".") != 2 {
		t.Fatalf("token is %q", token)
	}
	if in := e.introspect(t, c, token); in["active"] != true {
		t.Errorf("introspection is %v", in)
	}
	e.userInfo(t, token).Want(t, 200)
	e.post(t, "/oauth2/revoke", c, form{"token": token, "token_type_hint": "access_token"}).Want(t, 200)
	inactive(t, e.introspect(t, c, token))
}

// TestRemoteKeyFailure has the signing keys at another server, which has a
// problem. That must not make tokens look invalid.
func TestRemoteKeyFailure(t *testing.T) {
	t.Parallel()
	key, err := jose.GenerateKey(jose.EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	key = key.WithID("twice")
	jwk, err := key.PublicJWK()
	if err != nil {
		t.Fatal(err)
	}
	for name, answer := range map[string]http.HandlerFunc{
		"two keys with one id": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.MarshalWrite(w, map[string]any{"keys": []jose.JWK{jwk, jwk}})
		},
		"outage": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var network http.Handler = answer
			var log logs
			e := start(t, anyResource, options{jwt: jwt.Config{Keys: jwt.Keys{RemoteURL: "https://jwks.example.com/jwks", Algorithm: jose.EdDSA}}, server: log.use})
			e.Network.Handle("jwks.example.com", network)
			c := e.client(t)
			now := time.Now().Unix()
			token, err := jose.Sign(key, jose.Header{Type: "at+jwt"}, map[string]any{"sub": "x", "azp": c.ClientID, "iss": e.BaseURL, "aud": api, "iat": now, "exp": now + 60})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range []reply{
				e.post(t, "/oauth2/introspect", c, form{"token": token}), e.userInfo(t, token), e.post(t, "/oauth2/revoke", c, form{"token": token}),
			} {
				if r.Status != 500 {
					t.Errorf("answered with %d %s", r.Status, r.Body)
				}
			}
		})
	}
}

func TestIntrospectFromGo(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	tokens := e.grant(t, c, params{"scope": allScopes})
	in, err := e.p.IntrospectAccessToken(t.Context(), &betterauth.Request{}, tokens.AccessToken, "")
	if err != nil || !in.Active() || in.Text("client_id") != c.ClientID || !slices.Equal(in.Scopes(), strings.Fields(allScopes)) {
		t.Errorf("got %v, %v", in, err)
	}
	if in, err := e.p.IntrospectAccessToken(t.Context(), &betterauth.Request{}, tokens.AccessToken, "other"); err != nil || in.Active() {
		t.Errorf("got %v, %v", in, err)
	}
	_, err = e.p.RequireAccessToken(t.Context(), &betterauth.Request{}, "unknown")
	wantCallError(t, err, 401, "invalid_token")
	if in, err := e.p.RequireAccessToken(t.Context(), &betterauth.Request{}, tokens.AccessToken); err != nil || in.Text("sub") != e.userID(t) {
		t.Errorf("got %v, %v", in, err)
	}
}

// TestInactiveIsNotShared changes the answers about inactive tokens, as an application or
// a hook may do. The next answer must not have the change.
func TestInactiveIsNotShared(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{server: func(c *betterauth.Config) {
		c.Hooks.After = func(_ context.Context, r *betterauth.Request) error {
			if info, ok := r.Result().(oauthprovider.Introspection); ok {
				_, again := info["changed again"]
				info["changed again"] = again
			}
			return nil
		}
	}})
	c := e.client(t)
	revoked := e.grant(t, c, nil).AccessToken
	patch[oauthprovider.AccessToken](t, e, db.Patch{"revoked": time.Now()})
	for range 2 {
		for _, token := range []string{revoked, "unknown"} {
			if info := e.introspect(t, c, token); info["active"] != false || info["changed again"] != false {
				t.Errorf("introspection is %v", info)
			}
		}
		info, err := e.p.IntrospectAccessToken(t.Context(), &betterauth.Request{}, revoked, "")
		if err != nil || info.Active() || len(info) != 1 {
			t.Errorf("introspection is %v, %v", info, err)
		}
		info["active"] = true
	}
}
