package oauthprovider_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// gateway is a plugin with endpoints of its own that use the provider.
type gateway struct {
	p       *oauthprovider.Plugin
	request oauthprovider.ResourceRequest
	proof   oauthprovider.ProofOptions
	staged  int // how often an endpoint got past the check of the nonce
	exposed bool
	hook    func(ctx context.Context, r *betterauth.Request) error // before the token endpoint
}

func (*gateway) ID() string { return "gateway" }

func (g *gateway) Register(reg *betterauth.Registry) error {
	reg.OnInit(func(context.Context) error { g.p, _ = reg.Auth().Plugin[*oauthprovider.Plugin](); return nil })
	reg.Before(func(*betterauth.Request) bool { return g.exposed }, func(_ context.Context, r *betterauth.Request) error {
		r.ExposeHeaders("X-Request-Id")
		return nil
	})
	reg.Before(betterauth.Paths("/oauth2/token"), func(ctx context.Context, r *betterauth.Request) error {
		if g.hook == nil {
			return nil
		}
		return g.hook(ctx, r)
	})
	spec := func(path string) betterauth.Spec {
		return betterauth.Spec{Name: "gateway" + strings.TrimPrefix(path, "/test/"), Methods: []string{"GET", "POST"}, Path: path}
	}
	type input struct {
		_     struct{} `check:"optional"`
		Token string   `json:"token" check:"optional"`
	}
	reg.Endpoint(
		betterauth.NewEndpoint(spec("/test/resource"), func(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (oauthprovider.Introspection, error) {
			return g.p.VerifyRequest(ctx, r, g.request)
		}),
		betterauth.NewEndpoint(spec("/test/token"), func(ctx context.Context, r *betterauth.Request, in *input) (oauthprovider.Introspection, error) {
			return g.p.RequireAccessToken(ctx, r, in.Token)
		}),
		betterauth.NewEndpoint(spec("/test/proof"), func(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (map[string]any, error) {
			proof, err := g.p.VerifyProof(ctx, r, g.proof)
			if proof == nil {
				return map[string]any{"jkt": nil}, err
			}
			return map[string]any{"jkt": proof.Thumbprint}, err
		}),
		betterauth.NewEndpoint(spec("/test/stage"), func(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (map[string]any, error) {
			if err := g.p.ChallengeNonce(r); err != nil {
				return nil, err
			}
			g.staged++
			_, err := g.p.VerifyProof(ctx, r, oauthprovider.ProofOptions{})
			return map[string]any{}, err
		}),
		betterauth.NewEndpoint(spec("/test/nonce"), func(_ context.Context, r *betterauth.Request, _ *betterauth.None) (map[string]any, error) {
			g.p.IssueNonce(r)
			return map[string]any{}, nil
		}),
	)
	return nil
}

func gated(t *testing.T, change func(c *config), opts ...options) (*env, *gateway) {
	t.Helper()
	g := &gateway{request: oauthprovider.ResourceRequest{AnyAudience: true}}
	var o options
	if len(opts) > 0 {
		o = opts[0]
	}
	o.plugins = append(o.plugins, g)
	return start(t, func(c *config) {
		boundResource(c)
		if change != nil {
			change(c)
		}
	}, o), g
}

// shown sends a request with an access token, and with a proof if there is a key.
func (e *env) shown(t *testing.T, path, scheme, token string, key *proofKey, nonce string) reply {
	t.Helper()
	opts := []betterauthtest.RequestOption{backend}
	if token != "" {
		opts = append(opts, betterauthtest.WithHeader("Authorization", strings.TrimSpace(scheme+" "+token)))
	}
	if key != nil {
		opts = append(opts, withProof(key.with(t, oauth.DPoPProofRequest{Method: "GET", URL: e.BaseURL + path, AccessToken: token, Nonce: nonce})))
	}
	return e.app.Get(t, path, opts...)
}

func (k proofKey) with(t *testing.T, r oauth.DPoPProofRequest) string {
	t.Helper()
	proof, err := oauth.NewDPoPProof(k.Key, r)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func wantChallenge(t *testing.T, r reply, status int, code, challenge string) {
	t.Helper()
	wantError(t, r, status, code, "")
	if got := r.Header.Get("WWW-Authenticate"); got != challenge {
		t.Errorf("challenge is\n%s, want\n%s", got, challenge)
	}
	if !strings.Contains(r.Header.Get("Access-Control-Expose-Headers"), "WWW-Authenticate") {
		t.Errorf("exposed headers are %q", r.Header.Get("Access-Control-Expose-Headers"))
	}
}

func TestVerifyRequest(t *testing.T) {
	t.Parallel()
	const (
		algorithms = `algs="EdDSA ES256 ES512 PS256 RS256"`
		metadata   = `resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"`
	)
	e, g := gated(t, nil)
	c, key := e.client(t), newProofKey(t)
	user := e.userID(t)
	opaque := e.grant(t, c, params{"scope": "openid profile"}).AccessToken
	signed := e.grant(t, c, params{"scope": "openid profile", "resource": api}).AccessToken
	boundTo := func(resource string) string {
		return decodeTokens(t, e.token(t, c, exchange(e.code(t, c, params{"resource": resource})), key.forToken(t, e))).AccessToken
	}
	boundSigned, boundOpaque := boundTo(api), boundTo("-")
	at := func(in oauthprovider.ResourceRequest) { in.AnyAudience = in.Audience == ""; g.request = in }

	for name, token := range map[string]string{"opaque": opaque, "JWT": signed} {
		at(oauthprovider.ResourceRequest{Scopes: []string{"openid", "profile"}})
		if got := e.shown(t, "/test/resource", "Bearer", token, nil, "").Want(t, 200).Decode[object](t); got["sub"] != user || got["active"] != true {
			t.Errorf("%s: %v", name, got)
		}
	}
	at(oauthprovider.ResourceRequest{})
	wantChallenge(t, e.shown(t, "/test/resource", "", "", nil, ""), 401, "invalid_request", `Bearer, DPoP `+algorithms)
	wantChallenge(t, e.shown(t, "/test/resource", "Basic", "dXNlcjpwYXNz", nil, ""), 401, "invalid_request", `Bearer, DPoP `+algorithms)
	wantChallenge(t, e.shown(t, "/test/resource", "Bearer", "unknown", nil, ""), 401, "invalid_token", `Bearer error="invalid_token", error_description="Invalid access token"`)
	wantChallenge(t, e.shown(t, "/test/resource", "DPoP", "unknown", nil, ""), 401, "invalid_token", `DPoP error="invalid_token", error_description="Invalid access token", `+algorithms)
	at(oauthprovider.ResourceRequest{Scopes: []string{"read", "write"}, Audience: api})
	wantChallenge(t, e.shown(t, "/test/resource", "", "", nil, ""), 401, "invalid_request",
		`Bearer `+metadata+`, scope="read write", DPoP `+metadata+`, scope="read write", `+algorithms)
	wantChallenge(t, e.shown(t, "/test/resource", "Bearer", signed, nil, ""), 403, "insufficient_scope",
		`Bearer error="insufficient_scope", scope="read write", `+metadata+`, error_description="access token is missing required scope: read write"`)

	// The audience. One that was forgotten, or is an empty setting, must not open the
	// endpoint to the tokens for others.
	g.request = oauthprovider.ResourceRequest{Scopes: []string{"openid"}}
	e.shown(t, "/test/resource", "Bearer", signed, nil, "").Want(t, 500)
	at(oauthprovider.ResourceRequest{Audience: "https://b.example.com"})
	for _, token := range []string{signed, opaque} {
		wantError(t, e.shown(t, "/test/resource", "Bearer", token, nil, ""), 401, "invalid_token", "access token audience mismatch")
	}
	at(oauthprovider.ResourceRequest{Audience: api})
	e.shown(t, "/test/resource", "Bearer", signed, nil, "").Want(t, 200)
	patch[oauthprovider.Resource](t, e, db.Patch{"accessTokenFormat": "opaque"}, db.Eq("identifier", api))
	e.shown(t, "/test/resource", "Bearer", e.grant(t, c, params{"resource": api}).AccessToken, nil, "").Want(t, 200)

	// Tokens that are bound to a key.
	at(oauthprovider.ResourceRequest{Scopes: []string{"openid"}})
	for name, token := range map[string]string{"opaque": boundOpaque, "JWT": boundSigned} {
		e.shown(t, "/test/resource", "DPoP", token, &key, "").Want(t, 200)
		wantChallenge(t, e.shown(t, "/test/resource", "Bearer", token, &key, ""), 401, "invalid_token",
			`DPoP error="invalid_token", error_description="DPoP-bound access token requires the DPoP authorization scheme", `+algorithms)
		wantError(t, e.shown(t, "/test/resource", "DPoP", token, nil, ""), 401, "invalid_dpop_proof", "DPoP proof header is required")
		// Without the request nobody can check the proof.
		r := e.app.Post(t, "/test/token", object{"token": token}, backend)
		wantChallenge(t, r, 401, "invalid_token", `DPoP error="invalid_token", error_description="DPoP-bound access token requires verification of the whole request", `+algorithms)
		_, err := e.p.IntrospectAccessToken(t.Context(), nil, token, "")
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	e.app.Post(t, "/test/token", object{"token": opaque}, backend).Want(t, 200)
	wantChallenge(t, e.app.Post(t, "/test/token", object{"token": "unknown"}, backend), 401, "invalid_token", `Bearer error="invalid_token", error_description="Invalid access token"`)

	proof := betterauthtest.WithHeader("DPoP", key.proof(t, "GET", e.BaseURL+"/test/resource", boundSigned))
	send := func() reply {
		return e.app.Get(t, "/test/resource", backend, betterauthtest.WithHeader("Authorization", "DPoP "+boundSigned), proof)
	}
	send().Want(t, 200)
	wantError(t, send(), 401, "invalid_dpop_proof", "DPoP proof jti has already been used")
	at(oauthprovider.ResourceRequest{Scopes: []string{"write"}})
	wantError(t, e.shown(t, "/test/resource", "DPoP", boundSigned, nil, ""), 401, "invalid_dpop_proof", "") // before the scopes
	wantChallenge(t, e.shown(t, "/test/resource", "DPoP", boundSigned, &key, ""), 403, "insufficient_scope",
		`DPoP error="insufficient_scope", scope="write", error_description="access token is missing required scope: write", `+algorithms)

	e.post(t, "/oauth2/revoke", c, form{"token": opaque}).Want(t, 200)
	wantError(t, e.shown(t, "/test/resource", "Bearer", opaque, nil, ""), 401, "invalid_token", "")
}

// TestNonces has a server that wants a nonce of its own in every proof.
func TestNonces(t *testing.T) {
	t.Parallel()
	const missing, stale = "DPoP proof must include a server-provided nonce", "DPoP proof nonce is invalid or expired"
	begin := func(t *testing.T, change func(c *config)) (*env, *gateway, *oauthprovider.ClientInfo, proofKey) {
		e, g := gated(t, func(c *config) {
			c.DPoP.Nonce.Required = true
			if change != nil {
				change(c)
			}
		})
		return e, g, e.client(t), newProofKey(t)
	}
	atToken := func(t *testing.T, e *env, key proofKey, nonce string) betterauthtest.RequestOption {
		return withProof(key.with(t, oauth.DPoPProofRequest{Method: "POST", URL: e.BaseURL + "/oauth2/token", Nonce: nonce}))
	}
	// carries returns the nonce of an answer.
	carries := func(t *testing.T, r reply, exposed string) string {
		t.Helper()
		nonce := r.Header.Get("DPoP-Nonce")
		if nonce == "" || r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Access-Control-Expose-Headers") != exposed {
			t.Errorf("status %d with %v", r.Status, r.Header)
		}
		return nonce
	}

	t.Run("token endpoint", func(t *testing.T) {
		t.Parallel()
		e, _, c, key := begin(t, nil)
		code := e.code(t, c, params{"scope": offline})
		var nonce string
		for _, bad := range []string{"", "AAAAAAAAAAA.AAAA"} {
			description := missing
			if bad != "" {
				description = stale
			}
			nonce = carries(t, wantError(t, e.token(t, c, exchange(code), atToken(t, e, key, bad)), 400, "use_dpop_nonce", description), "DPoP-Nonce")
		}
		if n := count[oauthprovider.AccessToken](t, e); n != 0 {
			t.Errorf("%d tokens", n)
		}
		r := e.token(t, c, exchange(code), atToken(t, e, key, nonce))
		nonce = carries(t, r, "DPoP-Nonce")
		tokens := decodeTokens(t, r)
		if tokens.TokenType != "DPoP" {
			t.Errorf("got %+v", tokens)
		}
		// The refresh token is not rotated by a request that has to be repeated.
		wantError(t, e.token(t, c, refresh(tokens.RefreshToken), atToken(t, e, key, "")), 400, "use_dpop_nonce", missing)
		if row := only[oauthprovider.RefreshToken](t, e); row.RevokedAt != nil {
			t.Error("the refresh token is used up")
		}
		tokens = decodeTokens(t, e.token(t, c, refresh(tokens.RefreshToken), atToken(t, e, key, nonce)))

		// Also the UserInfo endpoint knows it.
		const at = "/oauth2/userinfo"
		r = e.shown(t, at, "DPoP", tokens.AccessToken, &key, "")
		wantChallenge(t, r, 401, "use_dpop_nonce", `DPoP error="use_dpop_nonce", error_description="`+missing+`", algs="EdDSA ES256 ES512 PS256 RS256"`)
		nonce = carries(t, r, "DPoP-Nonce, WWW-Authenticate")
		carries(t, e.shown(t, at, "DPoP", tokens.AccessToken, &key, nonce).Want(t, 200), "DPoP-Nonce")

		// Without a proof nobody needs a nonce.
		free := e.token(t, c, exchange(e.code(t, c, nil)))
		if token := decodeTokens(t, free); free.Header.Get("DPoP-Nonce") != "" || token.TokenType != "Bearer" || e.userInfo(t, token.AccessToken).Header.Get("DPoP-Nonce") != "" {
			t.Errorf("got %+v with %v", token, free.Header)
		}
	})
	t.Run("lifetime", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e, g, c, key := begin(t, func(c *config) { c.DPoP.Nonce.ExpiresIn = time.Minute })
			code := e.code(t, c, nil)
			nonce := e.token(t, c, exchange(code), atToken(t, e, key, "")).Header.Get("DPoP-Nonce")
			time.Sleep(time.Minute)
			spare := e.code(t, c, nil)
			decodeTokens(t, e.token(t, c, exchange(spare), atToken(t, e, key, nonce)))
			// It may run out while the request is being answered.
			g.hook = func(_ context.Context, r *betterauth.Request) error {
				err := g.p.ChallengeNonce(r)
				time.Sleep(2 * time.Second)
				return err
			}
			decodeTokens(t, e.token(t, c, exchange(code), atToken(t, e, key, nonce)))
			g.hook = nil
			// The same in a call from Go.
			fresh := e.token(t, c, exchange("x"), atToken(t, e, key, "")).Header.Get("DPoP-Nonce")
			call := &betterauth.Request{Header: http.Header{"Dpop": {key.with(t, oauth.DPoPProofRequest{Method: "POST", URL: e.BaseURL + "/oauth2/token", Nonce: fresh})}}}
			for range 2 {
				if err := e.p.ChallengeNonce(call); err != nil {
					t.Error(err)
				}
				time.Sleep(2 * time.Minute)
			}
			// An API in this process accepts them for as long.
			v, err := e.p.AccessTokenVerifier(oauth.AccessTokenConfig{Expect: jose.Expect{Audiences: []string{api}}, PublicURL: api})
			if err != nil {
				t.Fatal(err)
			}
			fresh = e.token(t, c, exchange("x"), atToken(t, e, key, "")).Header.Get("DPoP-Nonce")
			token := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, params{"resource": api})), atToken(t, e, key, fresh))).AccessToken
			for _, ok := range []bool{true, false} {
				_, err := v.VerifyRequest(t.Context(), oauth.ResourceRequest{Authorization: "DPoP " + token, Method: "GET", URL: api + "/x",
					Proof: key.with(t, oauth.DPoPProofRequest{Method: "GET", URL: api + "/x", AccessToken: token, Nonce: fresh})})
				if (err == nil) != ok {
					t.Errorf("the nonce is accepted: %v", err)
				}
				time.Sleep(61 * time.Second)
			}
			wantError(t, e.token(t, c, exchange("x"), atToken(t, e, key, nonce)), 400, "use_dpop_nonce", stale)
		})
	})
	t.Run("one code", func(t *testing.T) {
		t.Parallel()
		e, _, c, key := begin(t, nil)
		code := e.code(t, c, nil)
		won := 0
		for _, r := range parallel(4, func(int) reply {
			r := e.token(t, c, exchange(code), atToken(t, e, key, ""))
			return e.token(t, c, exchange(code), atToken(t, e, key, r.Header.Get("DPoP-Nonce")))
		}) {
			if r.Status == 200 {
				won++
			} else {
				wantError(t, r, 400, "invalid_grant", "")
			}
		}
		if won > 1 {
			t.Errorf("%d requests got tokens", won)
		}
	})
	t.Run("own endpoints", func(t *testing.T) {
		t.Parallel()
		e, g, c, key := begin(t, nil)
		other := newProofKey(t)
		send := func(path string, key proofKey, nonce string) reply {
			return e.app.Post(t, path, nil, backend, withProof(key.with(t, oauth.DPoPProofRequest{Method: "POST", URL: e.BaseURL + path, Nonce: nonce})))
		}
		nonce := carries(t, wantError(t, send("/test/proof", key, ""), 400, "use_dpop_nonce", missing), "DPoP-Nonce")
		r := send("/test/proof", key, nonce).Want(t, 200)
		carries(t, r, "DPoP-Nonce")
		if got := r.Decode[object](t); got["jkt"] != key.thumbprint(t) {
			t.Errorf("got %v", got)
		}
		if got := carries(t, e.app.Post(t, "/test/nonce", nil, backend).Want(t, 200), "DPoP-Nonce"); send("/test/proof", key, got).Status != 200 {
			t.Error("the nonce is not accepted")
		}
		g.proof.Thumbprint = key.thumbprint(t)
		// The key comes first: another nonce would not help.
		wantError(t, send("/test/proof", other, ""), 400, "invalid_dpop_proof", "DPoP proof key does not match the bound token")
		wantError(t, send("/test/proof", key, ""), 400, "use_dpop_nonce", missing)
		send("/test/proof", key, nonce).Want(t, 200)

		wantError(t, send("/test/stage", key, ""), 400, "use_dpop_nonce", missing)
		if g.staged != 0 {
			t.Error("the endpoint went on")
		}
		send("/test/stage", key, nonce).Want(t, 200) // the first check did not use up the proof
		e.app.Post(t, "/test/stage", nil, backend).Want(t, 200)
		if g.staged != 2 {
			t.Errorf("the endpoint went on %d times", g.staged)
		}

		token := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, nil)), atToken(t, e, key, nonce))).AccessToken
		g.request.Scopes = []string{"write"}
		r = wantError(t, e.shown(t, "/test/resource", "DPoP", token, &key, nonce), 403, "insufficient_scope", "")
		carries(t, r, "DPoP-Nonce, WWW-Authenticate") // the proof was right
		g.exposed = true
		carries(t, e.shown(t, "/test/resource", "DPoP", token, &key, ""), "X-Request-Id, DPoP-Nonce, WWW-Authenticate")
		g.request.Scopes = nil
		if r := e.shown(t, "/test/resource", "Bearer", e.grant(t, c, nil).AccessToken, nil, "").Want(t, 200); r.Header.Get("DPoP-Nonce") != "" {
			t.Error("a nonce for a token that is not bound")
		}
	})
	t.Run("from Go", func(t *testing.T) {
		t.Parallel()
		e, _, c, key := begin(t, nil)
		h := http.Header{"DPoP": {key.with(t, oauth.DPoPProofRequest{Method: "POST", URL: e.BaseURL + "/oauth2/token"})}}
		var response http.Header
		in := oauthprovider.TokenInput{GrantType: "authorization_code", ClientCredentials: oauthprovider.ClientCredentials{ClientID: &c.ClientID, ClientSecret: &c.Secret}}
		h["Dpop"] = h["DPoP"]
		_, err := e.p.API.Token.Call(t.Context(), in, betterauth.WithHeader(h), betterauth.WithResponseHeader(&response))
		wantCallError(t, err, 400, "use_dpop_nonce")
		r := &betterauth.Request{}
		if e.p.IssueNonce(r); r.ResponseHeader().Get("DPoP-Nonce") == "" {
			t.Error("no nonce")
		}
	})
	t.Run("endpoint that issues tokens", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { withScopes("read")(c); anyResource(c); c.DPoP.Nonce.Required = true }, options{plugins: []betterauth.Plugin{&issuing{}}})
		c, key := e.client(t, machine("read")), newProofKey(t)
		send := func(nonce string) reply {
			return e.app.Post(t, "/test/issue", object{}, backend, basic(c), withProof(key.with(t, oauth.DPoPProofRequest{Method: "POST", URL: e.BaseURL + "/test/issue", Nonce: nonce})))
		}
		nonce := carries(t, wantError(t, send(""), 400, "use_dpop_nonce", missing), "DPoP-Nonce")
		if got := decodeTokens(t, send(nonce)); got.TokenType != "DPoP" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("API with the nonces of the server", func(t *testing.T) {
		t.Parallel()
		e, _, c, key := begin(t, nil)
		nonce := e.token(t, c, exchange("x"), atToken(t, e, key, "")).Header.Get("DPoP-Nonce")
		token := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, params{"resource": api})), atToken(t, e, key, nonce))).AccessToken
		v, err := e.p.AccessTokenVerifier(oauth.AccessTokenConfig{Expect: jose.Expect{Audiences: []string{api}}, PublicURL: api})
		if err != nil {
			t.Fatal(err)
		}
		verify := func(nonce string) error {
			_, err := v.VerifyRequest(t.Context(), oauth.ResourceRequest{Authorization: "DPoP " + token, Method: "GET", URL: api + "/x",
				Proof: key.with(t, oauth.DPoPProofRequest{Method: "GET", URL: api + "/x", AccessToken: token, Nonce: nonce})})
			return err
		}
		if err := verify(nonce); err != nil {
			t.Error(err)
		}
		if err := verify(""); err == nil || !strings.Contains(err.Error(), missing) {
			t.Errorf("error %v", err)
		}
	})
	for _, d := range []time.Duration{-time.Second, time.Millisecond} {
		wantStartError(t, nil, func(c *config) { c.DPoP.Nonce.ExpiresIn = d }, "DPoP.Nonce.ExpiresIn")
	}
}

// TestProofsWithoutNonces has the default.
func TestProofsWithoutNonces(t *testing.T) {
	t.Parallel()
	e, g := gated(t, nil)
	key := newProofKey(t)
	send := func(path string, opts ...betterauthtest.RequestOption) reply {
		return e.app.Post(t, path, nil, append(opts, backend)...)
	}
	proof := func() betterauthtest.RequestOption {
		return withProof(key.with(t, oauth.DPoPProofRequest{Method: "POST", URL: e.BaseURL + "/test/proof"}))
	}
	used := proof()
	if r := send("/test/proof", used).Want(t, 200); r.Header.Get("DPoP-Nonce") != "" || r.Decode[object](t)["jkt"] != key.thumbprint(t) {
		t.Errorf("answered with %s and %v", r.Body, r.Header)
	}
	wantError(t, send("/test/proof", used), 400, "invalid_dpop_proof", "DPoP proof jti has already been used")
	if got := send("/test/proof").Want(t, 200).Decode[object](t); got["jkt"] != nil {
		t.Errorf("got %v", got)
	}
	g.proof.Required = true
	wantError(t, send("/test/proof"), 400, "invalid_dpop_proof", "DPoP proof header is required")
	if r := send("/test/nonce").Want(t, 200); r.Header.Get("DPoP-Nonce") != "" {
		t.Error("a nonce")
	}
	g.hook = func(_ context.Context, r *betterauth.Request) error { return g.p.ChallengeNonce(r) }
	c := e.client(t)
	decodeTokens(t, e.token(t, c, exchange(e.code(t, c, nil)), key.forToken(t, e)))
	send("/test/stage", withProof(key.with(t, oauth.DPoPProofRequest{Method: "POST", URL: e.BaseURL + "/test/stage"}))).Want(t, 200)

	// A call without a request has no method that the proof could be for.
	g.proof.Required = false
	ctx := t.Context()
	if _, err := e.p.VerifyProof(ctx, &betterauth.Request{Header: http.Header{"Dpop": {"x"}}}, oauthprovider.ProofOptions{}); err == nil || !strings.Contains(err.Error(), "requires an HTTP request context") {
		t.Errorf("error %v", err)
	}
}

// TestIntrospectInProcess checks tokens for an API in this process.
func TestIntrospectInProcess(t *testing.T) {
	t.Parallel()
	const pairwise = "pairwise-secret-0123456789-0123456789"
	e := start(t, func(c *config) {
		withScopes("read")(c)
		anyResource(c)
		c.PairwiseSecret = pairwise
	})
	user := e.userID(t)
	c := e.client(t, func(in *clientInput) { in.SubjectType = ptr("pairwise") })
	m := e.client(t, machine("read"))
	info := func(token string) map[string]any {
		t.Helper()
		in, err := e.p.Introspect(t.Context(), token)
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	signed, opaque := e.grant(t, c, params{"resource": api}), e.grant(t, c, nil)
	if in := info(signed.AccessToken); in["sub"] != user || in["active"] != true || in["client_id"] != c.ClientID {
		t.Errorf("JWT: %v", in)
	}
	if in := info(opaque.AccessToken); in["sub"] != claimsOf(t, opaque.IDToken)["sub"] || in["sub"] == user {
		t.Errorf("opaque token: %v", in)
	}
	for _, resource := range []string{api, "-"} {
		if in := info(decodeTokens(t, e.token(t, m, form{"grant_type": "client_credentials", "resource": resource})).AccessToken); resource == api && in["sub"] != m.ClientID || in["client_id"] != m.ClientID {
			t.Errorf("token of a client: %v", in)
		}
	}
	remove[oauthprovider.Client](t, e, db.Eq("clientId", c.ClientID))
	for _, token := range []string{"unknown", signed.AccessToken, opaque.AccessToken, signed.IDToken} {
		if in := info(token); len(in) != 1 || in["active"] != false {
			t.Errorf("%v", in)
		}
	}

	// It fits the verifier.
	v, err := e.p.AccessTokenVerifier(oauth.AccessTokenConfig{Expect: jose.Expect{Audiences: []string{api}}, Introspect: e.p.Introspect})
	if err != nil {
		t.Fatal(err)
	}
	patch[oauthprovider.Resource](t, e, db.Patch{"accessTokenFormat": "opaque"}, db.Eq("identifier", api))
	token := decodeTokens(t, e.token(t, m, form{"grant_type": "client_credentials", "resource": api})).AccessToken
	if got, err := v.VerifyBearer(t.Context(), token); err != nil || got.ClientID != m.ClientID || !slices.Equal(got.Scopes, []string{"read"}) {
		t.Errorf("got %+v, %v", got, err)
	}
	e.post(t, "/oauth2/revoke", m, form{"token": token}).Want(t, 200)
	if _, err := v.VerifyBearer(t.Context(), token); err == nil || !strings.Contains(err.Error(), "token inactive") {
		t.Errorf("error %v", err)
	}
}
