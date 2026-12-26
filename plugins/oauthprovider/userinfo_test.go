package oauthprovider_test

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const pairwiseSecret = "a-secret-for-pairwise-subjects-32"

func TestSplitName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string][2]string{
		"Ada Lovelace": {"Ada", "Lovelace"}, "Mary Jane Watson": {"Mary Jane", "Watson"}, "  Ada   Lovelace ": {"Ada", "Lovelace"},
		"Prince": {}, "": {}, "   ": {},
	} {
		if given, family := oauthprovider.SplitName(name); given != want[0] || family != want[1] {
			t.Errorf("%q gives %q and %q", name, given, family)
		}
	}
}

func TestUserInfo(t *testing.T) {
	t.Parallel()
	e := start(t, anyResource)
	c := e.client(t)
	userID := e.userID(t)
	profile := map[string]any{"name": "test user", "given_name": "test", "family_name": "user"}
	mail := map[string]any{"email": "test@test.com", "email_verified": false}
	all := map[string]any{"sub": userID}
	maps.Copy(all, profile)
	maps.Copy(all, mail)
	with := func(m map[string]any) map[string]any {
		m = maps.Clone(m)
		m["sub"] = userID
		return m
	}
	for name, tc := range map[string]struct {
		change params
		want   map[string]any
	}{
		"opaque":            {params{"scope": "openid profile email"}, all},
		"JWT":               {params{"scope": "openid profile email", "resource": api}, all},
		"only openid":       {params{"scope": "openid"}, map[string]any{"sub": userID}},
		"profile":           {params{"scope": "openid profile"}, with(profile)},
		"email":             {params{"scope": "openid email"}, with(mail)},
		"requested by name": {params{"scope": "openid", "claims": `{"userinfo":{"name":{"essential":true},"email":null,"phone_number":null}}`}, with(map[string]any{"name": "test user", "email": "test@test.com"})},
		// A JWT does not carry which claims were requested.
		"requested by name, JWT": {params{"scope": "openid", "resource": api, "claims": `{"userinfo":{"name":null}}`}, map[string]any{"sub": userID}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tokens := e.grant(t, c, tc.change)
			r := e.userInfo(t, tokens.AccessToken).Want(t, 200)
			if got := r.Decode[map[string]any](t); !maps.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if r.Header.Get("WWW-Authenticate") != "" || r.Header.Get("Cache-Control") != "no-store" {
				t.Errorf("headers are %v", r.Header)
			}
		})
	}
	t.Run("requested claims after a refresh", func(t *testing.T) {
		t.Parallel()
		c := e.client(t)
		tokens := e.grant(t, c, params{"scope": "openid offline_access", "claims": `{"userinfo":{"email":null}}`})
		for range 2 {
			tokens = decodeTokens(t, e.token(t, c, refresh(tokens.RefreshToken)))
			if got := e.userInfo(t, tokens.AccessToken).Decode[map[string]any](t); got["email"] != "test@test.com" || got["name"] != nil {
				t.Errorf("got %v", got)
			}
		}
	})
	t.Run("POST", func(t *testing.T) {
		t.Parallel()
		token := e.grant(t, c, params{"scope": "openid profile email"}).AccessToken
		for _, r := range []reply{
			e.app.Post(t, "/oauth2/userinfo", nil, backend, withToken(token)), e.app.Post(t, "/oauth2/userinfo", url.Values{"access_token": {token}}, backend),
		} {
			if got := r.Want(t, 200).Decode[map[string]any](t); !maps.Equal(got, all) {
				t.Errorf("got %v", got)
			}
		}
		wantError(t, e.app.Post(t, "/oauth2/userinfo", url.Values{"access_token": {token}}, backend, withToken(token)), 400, "invalid_request", "Multiple access token transport methods are not allowed")
	})
	t.Run("without openid", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.userInfo(t, e.grant(t, c, params{"scope": "profile"}).AccessToken), 403, "insufficient_scope", "access token is missing required scope: openid")
	})
	t.Run("revoked", func(t *testing.T) {
		t.Parallel()
		token := e.grant(t, c, params{"scope": "openid"}).AccessToken
		e.post(t, "/oauth2/revoke", c, form{"token": token}).Want(t, 200)
		wantError(t, e.userInfo(t, token), 401, "invalid_token", "Invalid access token")
	})
	t.Run("from Go", func(t *testing.T) {
		t.Parallel()
		token := e.grant(t, c, params{"scope": "openid"}).AccessToken
		got, err := e.p.API.UserInfo.Call(t.Context(), oauthprovider.UserInfoRequest{}, betterauth.WithHeader(http.Header{"Authorization": {"Bearer " + token}}))
		if err != nil || got["sub"] != userID {
			t.Errorf("got %v, %v", got, err)
		}
	})
	t.Run("user without a name", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil)
		c := e.client(t)
		token := e.grant(t, c, params{"scope": "openid profile"}).AccessToken
		patch[betterauth.User](t, e, db.Patch{"name": ""})
		got := e.userInfo(t, token).Want(t, 200).Decode[map[string]any](t)
		if len(got) != 1 || got["sub"] == nil {
			t.Errorf("got %v", got)
		}
	})
	t.Run("user is gone", func(t *testing.T) {
		t.Parallel()
		e := start(t, anyResource)
		token := e.grant(t, e.client(t), params{"resource": api}).AccessToken
		if err := e.Users.Delete(t.Context(), e.userID(t)); err != nil {
			t.Fatal(err)
		}
		if r := e.userInfo(t, token); r.Status == 200 {
			t.Errorf("got %s", r.Body)
		}
	})
}

func TestUserInfoChallenges(t *testing.T) {
	t.Parallel()
	const algorithms = "EdDSA ES256 ES512 PS256 RS256"
	dpop := func(code, text string) string {
		return `DPoP error="` + code + `", error_description="` + text + `", algs="` + algorithms + `"`
	}
	const invalid = `Bearer error="invalid_token", error_description="Invalid access token"`
	const missing = `Bearer scope="openid", DPoP scope="openid", algs="` + algorithms + `"`
	e := start(t, nil)
	c, key := e.client(t), newProofKey(t)
	at := e.BaseURL + "/oauth2/userinfo"
	free := e.grant(t, c, nil).AccessToken
	token := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, nil)), key.forToken(t, e))).AccessToken
	quoted, err := jose.Sign(key.Key, jose.Header{Type: "JWT", JWK: ptr(newJWK(t, key))}, map[string]any{"jti": "1", "htm": "GET", "htu": at})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		header    map[string]string
		body      url.Values
		code      string
		challenge string
	}{
		"no token":                     {nil, nil, "invalid_request", missing},
		"token without a scheme":       {map[string]string{"Authorization": free}, nil, "invalid_request", missing},
		"other scheme":                 {map[string]string{"Authorization": "Basic " + free}, nil, "invalid_request", missing},
		"unknown token":                {map[string]string{"Authorization": "Bearer unknown"}, nil, "invalid_token", invalid},
		"unknown token, DPoP":          {map[string]string{"Authorization": "DPoP unknown"}, nil, "invalid_token", dpop("invalid_token", "Invalid access token")},
		"bound token as Bearer":        {map[string]string{"Authorization": "Bearer " + token}, nil, "invalid_token", dpop("invalid_token", "DPoP-bound access token requires the DPoP authorization scheme")},
		"bound token in the body":      {nil, url.Values{"access_token": {token}}, "invalid_token", dpop("invalid_token", "DPoP-bound access token requires the DPoP authorization scheme")},
		"free token as DPoP":           {map[string]string{"Authorization": "DPoP " + free}, nil, "invalid_token", dpop("invalid_token", "DPoP authorization requires a DPoP-bound access token")},
		"no proof":                     {map[string]string{"Authorization": "DPoP " + token}, nil, "invalid_dpop_proof", dpop("invalid_dpop_proof", "DPoP proof header is required")},
		"proof is no JWT":              {map[string]string{"Authorization": "DPoP " + token, "DPoP": "not-a-jwt"}, nil, "invalid_dpop_proof", dpop("invalid_dpop_proof", "DPoP proof must be a compact JWT")},
		"proof for another URL":        {map[string]string{"Authorization": "DPoP " + token, "DPoP": key.proof(t, "GET", e.BaseURL+"/oauth2/introspect", token)}, nil, "invalid_dpop_proof", dpop("invalid_dpop_proof", "DPoP proof htu does not match the request URL")},
		"proof for another method":     {map[string]string{"Authorization": "DPoP " + token, "DPoP": key.proof(t, "POST", at, token)}, nil, "invalid_dpop_proof", dpop("invalid_dpop_proof", "DPoP proof htm does not match the request method")},
		"proof of another key":         {map[string]string{"Authorization": "DPoP " + token, "DPoP": newProofKey(t).proof(t, "GET", at, token)}, nil, "invalid_dpop_proof", dpop("invalid_dpop_proof", "DPoP proof key does not match the bound token")},
		"message with quotes":          {map[string]string{"Authorization": "DPoP " + token, "DPoP": quoted}, nil, "invalid_dpop_proof", dpop("invalid_dpop_proof", "DPoP proof typ must be 'dpop+jwt'")},
		"proof without the token hash": {map[string]string{"Authorization": "DPoP " + token, "DPoP": key.proof(t, "GET", at, "")}, nil, "invalid_dpop_proof", ""},
		"proof for another token":      {map[string]string{"Authorization": "DPoP " + token, "DPoP": key.proof(t, "GET", at, free)}, nil, "invalid_dpop_proof", ""},
	} {
		// Not parallel: the proofs are valid for five minutes, and a paused test can
		// wait longer than that when the whole package runs on a slow machine.
		t.Run(name, func(t *testing.T) {
			opts := []betterauthtest.RequestOption{backend}
			for k, v := range tc.header {
				opts = append(opts, betterauthtest.WithHeader(k, v))
			}
			var r reply
			if tc.body != nil {
				r = e.app.Post(t, "/oauth2/userinfo", tc.body, opts...)
			} else {
				r = e.app.Get(t, "/oauth2/userinfo", opts...)
			}
			wantError(t, r, 401, tc.code, "")
			if got := r.Header.Get("WWW-Authenticate"); tc.challenge != "" && got != tc.challenge {
				t.Errorf("challenge is\n%s, want\n%s", got, tc.challenge)
			}
			if got := r.Header.Get("Access-Control-Expose-Headers"); got != "WWW-Authenticate" {
				t.Errorf("exposed headers are %q", got)
			}
		})
	}
	t.Run("proof", func(t *testing.T) {
		t.Parallel()
		token := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, nil)), key.forToken(t, e))).AccessToken
		proof := key.proof(t, "GET", at, token)
		send := func() reply {
			return e.app.Get(t, "/oauth2/userinfo", backend, betterauthtest.WithHeader("Authorization", "DPoP "+token), withProof(proof))
		}
		if got := send().Want(t, 200).Decode[map[string]any](t); got["sub"] != e.userID(t) {
			t.Errorf("got %v", got)
		}
		wantError(t, send(), 401, "invalid_dpop_proof", "")
	})
	t.Run("from Go", func(t *testing.T) {
		t.Parallel()
		for header, want := range map[string]string{"": missing, "DPoP " + token: dpop("invalid_token", "DPoP-bound access token requires an HTTP request context")} {
			h := http.Header{}
			if header != "" {
				h.Set("Authorization", header)
			}
			_, err := e.p.API.UserInfo.Call(t.Context(), oauthprovider.UserInfoRequest{}, betterauth.WithHeader(h))
			if be, ok := err.(*betterauth.Error); !ok || be.Status != 401 || be.Header.Get("WWW-Authenticate") != want {
				t.Errorf("error %+v", err)
			}
		}
	})
}

func newJWK(tb testing.TB, k proofKey) jose.JWK {
	tb.Helper()
	jwk, err := k.PublicJWK()
	if err != nil {
		tb.Fatal(err)
	}
	return jwk
}

func TestUserInfoTrailingSlash(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{server: func(c *betterauth.Config) { c.Advanced.IgnoreTrailingSlash = true }})
	c, key := e.client(t), newProofKey(t)
	token := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, nil)), key.forToken(t, e))).AccessToken
	e.app.Get(t, "/oauth2/userinfo/", backend, betterauthtest.WithHeader("Authorization", "DPoP "+token), withProof(key.proof(t, "GET", e.BaseURL+"/oauth2/userinfo/", token))).Want(t, 200)
}

// TestUserInfoWithoutBaseURL calls the endpoint from Go on a server that learns
// its URL from requests.
func TestUserInfoWithoutBaseURL(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		withScopes("read:posts")(c)
		c.OpaqueTokens = true
	}, options{noUser: true, server: func(c *betterauth.Config) { c.BaseURL = "" }})
	e.user = e.Client()
	e.user.SignIn(t, betterauthtest.TestUser().Email, betterauthtest.TestUser().Password)
	c := e.client(t, machine("read:posts"), func(in *clientInput) { in.AuthMethod = ptr("client_secret_post") })
	tokens, err := e.p.API.Token.Call(t.Context(), oauthprovider.TokenInput{GrantType: "client_credentials", ClientCredentials: oauthprovider.ClientCredentials{ClientID: &c.ClientID, ClientSecret: &c.Secret}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.p.API.UserInfo.Call(t.Context(), oauthprovider.UserInfoRequest{}, betterauth.WithHeader(http.Header{"Authorization": {"Bearer " + tokens.AccessToken}}))
	wantCallError(t, err, 403, "insufficient_scope")
}

// exposing is a plugin whose hook exposes a header.
type exposing struct{}

func (exposing) ID() string { return "exposing" }
func (exposing) Register(reg *betterauth.Registry) error {
	reg.Before(func(*betterauth.Request) bool { return true }, func(_ context.Context, r *betterauth.Request) error {
		r.ExposeHeaders("X-Request-Id")
		return nil
	})
	return nil
}

func TestExposedHeadersOfHooks(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		c.Registration.Enabled = true
		c.Registration.VerifyToken = func(context.Context, oauthprovider.InitialToken) (*oauthprovider.InitialGrant, error) {
			return nil, nil
		}
	}, options{noUser: true, plugins: []betterauth.Plugin{exposing{}}})
	in := object{"redirect_uris": []string{callback}}
	for name, tc := range map[string]struct {
		r         reply
		challenge string
	}{
		"UserInfo":                {e.userInfo(t, "unknown"), `Bearer error="invalid_token", error_description="Invalid access token"`},
		"registration":            {e.register(t, nil, in), "Bearer"},
		"registration with token": {e.register(t, nil, in, withToken("unknown")), `Bearer error="invalid_token"`},
		"token":                   {e.token(t, &oauthprovider.ClientInfo{ClientID: "unknown", Secret: "x"}, refresh("x")), challenge},
	} {
		tc.r.Want(t, 401)
		if got := tc.r.Header.Values("Access-Control-Expose-Headers"); len(got) != 1 || got[0] != "X-Request-Id, WWW-Authenticate" || tc.r.Header.Get("WWW-Authenticate") != tc.challenge {
			t.Errorf("%s: headers are %v", name, tc.r.Header)
		}
	}
}

func TestUserInfoClaims(t *testing.T) {
	t.Parallel()
	var input betterauthtest.Recorder[oauthprovider.UserInfoInput]
	e := start(t, func(c *config) {
		c.UserInfoClaims = func(ctx context.Context, in oauthprovider.UserInfoInput) (map[string]any, error) {
			_ = input.Record(ctx, in)
			return map[string]any{"sub": "evil", "role": "admin", "name": "Other"}, nil
		}
	})
	c := e.client(t)
	token := e.grant(t, c, params{"scope": "openid profile", "claims": `{"userinfo":{"email":null}}`}).AccessToken
	got := e.userInfo(t, token).Want(t, 200).Decode[map[string]any](t)
	if got["sub"] != e.userID(t) || got["role"] != "admin" || got["name"] != "Other" || got["email"] != "test@test.com" {
		t.Errorf("got %v", got)
	}
	if in := input.Last(t); in.Client.ClientID != c.ClientID || in.User.ID != e.userID(t) || in.Token.Text("client_id") != c.ClientID || len(in.Requested) != 1 {
		t.Errorf("the function got %+v", in)
	}
}

func TestPairwiseSubjects(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		withScopes("read")(c)
		anyResource(c)
		c.PairwiseSecret = pairwiseSecret
	})
	pairwise := func(uri string) func(in *clientInput) {
		return func(in *clientInput) { in.SubjectType, in.RedirectURIs = ptr("pairwise"), []string{uri} }
	}
	const other = "https://other.example.com/callback"
	a, b := e.client(t, pairwise(callback)), e.client(t, pairwise(other))
	sameHost, plain := e.client(t, pairwise("https://rp.example.com/second")), e.client(t)
	userID := e.userID(t)
	subject := func(t *testing.T, tokens *tokens) string { return claimsOf(t, tokens.IDToken)["sub"].(string) }
	ofA := subject(t, e.grant(t, a, nil))

	if got := subject(t, e.grant(t, b, params{"redirect_uri": other})); got == ofA || got == userID {
		t.Error("two clients get the same subject")
	}
	if got := subject(t, e.grant(t, a, nil)); got != ofA {
		t.Error("the subject changes")
	}
	if got := subject(t, e.grant(t, sameHost, params{"redirect_uri": "https://rp.example.com/second"})); got != ofA {
		t.Error("clients of one host get different subjects")
	}
	if got := subject(t, e.grant(t, plain, nil)); got != userID {
		t.Errorf("subject of a public one is %s", got)
	}

	// Anybody can listen on a loopback address, so that does not say who a client is.
	const loopback = "http://localhost/callback"
	native := func(in *clientInput) {
		in.SubjectType, in.ApplicationType, in.RedirectURIs = ptr("pairwise"), ptr(oauthprovider.ApplicationNative), []string{loopback}
	}
	first, second := subject(t, e.grant(t, e.client(t, native), params{"redirect_uri": loopback})), subject(t, e.grant(t, e.client(t, native), params{"redirect_uri": loopback}))
	if first == second || first == userID {
		t.Error("two native clients get the same subject")
	}
	// Clients of older versions keep the subjects they know.
	old := e.client(t, pairwise(callback))
	patch[oauthprovider.Client](t, e, db.Patch{"sectorIdentifier": nil}, db.Eq("clientId", old.ClientID))
	if got := subject(t, e.grant(t, old, nil)); got != ofA {
		t.Error("the subject of an older client has changed")
	}

	tokens := e.grant(t, a, params{"scope": "openid offline_access"})
	if got := e.userInfo(t, tokens.AccessToken).Decode[map[string]any](t)["sub"]; got != ofA {
		t.Errorf("UserInfo has %v", got)
	}
	for _, token := range []string{tokens.AccessToken, tokens.RefreshToken} {
		if got := e.introspect(t, a, token)["sub"]; got != ofA {
			t.Errorf("introspection has %v", got)
		}
	}
	if got := subject(t, decodeTokens(t, e.token(t, a, refresh(tokens.RefreshToken)))); got != ofA {
		t.Errorf("a refresh changes the subject to %s", got)
	}
	// Resource servers identify the user, whatever client they come from.
	signed := e.grant(t, a, params{"resource": api}).AccessToken
	if got := claimsOf(t, signed)["sub"]; got != userID {
		t.Errorf("JWT access token has %v", got)
	}
	if got := e.introspect(t, a, signed)["sub"]; got != ofA {
		t.Errorf("introspection has %v", got)
	}

	t.Run("client that acts for itself", func(t *testing.T) {
		t.Parallel()
		// Without a redirect URI there is nothing to derive a subject from.
		m := e.client(t, machine("read"), func(in *clientInput) { in.SubjectType = ptr("pairwise") })
		token := decodeTokens(t, e.token(t, m, form{"grant_type": "client_credentials", "resource": api})).AccessToken
		if got := claimsOf(t, token)["sub"]; got != m.ClientID {
			t.Errorf("sub is %v", got)
		}
		if in := e.introspect(t, m, token); in["active"] != true || in["sub"] != m.ClientID {
			t.Errorf("introspection is %v", in)
		}
	})
}

func TestPairwiseRegistration(t *testing.T) {
	t.Parallel()
	with := start(t, func(c *config) { c.PairwiseSecret, c.Registration.Enabled = pairwiseSecret, true })
	without := start(t, func(c *config) { c.Registration.Enabled = true })
	const custom = "com.example.app://auth/callback"
	for name, tc := range map[string]struct {
		e      *env
		change map[string]any
		ok     bool
	}{
		"not configured":    {without, map[string]any{"subject_type": "pairwise"}, false},
		"configured":        {with, map[string]any{"subject_type": "pairwise"}, true},
		"different hosts":   {with, map[string]any{"subject_type": "pairwise", "redirect_uris": []string{callback, "https://other.example.com/cb"}}, false},
		"one host":          {with, map[string]any{"subject_type": "pairwise", "redirect_uris": []string{callback, "https://rp.example.com/2"}}, true},
		"custom scheme":     {with, map[string]any{"subject_type": "pairwise", "redirect_uris": []string{custom}, "application_type": "native"}, false},
		"custom, no sector": {with, map[string]any{"redirect_uris": []string{custom}, "application_type": "native"}, true},
		"unknown type":      {with, map[string]any{"subject_type": "other"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := map[string]any{"redirect_uris": []string{callback}}
			maps.Copy(in, tc.change)
			r := tc.e.user.Post(t, "/oauth2/register", in)
			if !tc.ok {
				wantError(t, r, 400, "invalid_client_metadata", "")
				return
			}
			c := r.Want(t, 201).Decode[map[string]any](t)
			if c["subject_type"] != tc.change["subject_type"] {
				t.Errorf("subject_type is %v", c["subject_type"])
			}
		})
	}
	t.Run("update", func(t *testing.T) {
		t.Parallel()
		c := with.client(t, func(in *clientInput) {
			in.SubjectType, in.ApplicationType = ptr("pairwise"), ptr(oauthprovider.ApplicationNative)
		})
		_, err := with.p.API.AdminUpdateClient.Call(t.Context(), oauthprovider.AdminUpdateClientInput{
			ClientID: c.ClientID, Update: oauthprovider.AdminClientUpdate{ClientChanges: oauthprovider.ClientChanges{RedirectURIs: []string{custom}}},
		}, as(with.user))
		wantCallError(t, err, 400, "invalid_client_metadata")
	})
}

func TestReservedClaimsAreLogged(t *testing.T) {
	t.Parallel()
	var log logs
	e := start(t, func(c *config) {
		anyResource(c)
		c.Resources[0].Claims = map[string]any{"iss": "evil", "tier": "enterprise", "dept": "ops"}
		c.AccessTokenClaims = func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
			return map[string]any{"jti": "evil", "tier": "free", "region": "eu"}, nil
		}
	}, options{server: log.use})
	claims := claimsOf(t, e.grant(t, e.client(t), params{"resource": api}).AccessToken)
	if claims["tier"] != "enterprise" || claims["region"] != "eu" || claims["dept"] != "ops" || claims["iss"] != e.BaseURL || claims["jti"] == "evil" {
		t.Errorf("access token has %v", claims)
	}
	log.want(t, `dropped custom claims that only the OAuth provider may set" token="access token" claims="[iss jti]"`)
	if strings.Contains(log.String(), "evil") {
		t.Error("values are logged")
	}
}
