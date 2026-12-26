package oauthprovider_test

import (
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const reference = "https://reference.example.com" // a resource with opaque tokens

func isJWT(token string) bool { return strings.Count(token, ".") == 2 }

func TestAccessTokenFormat(t *testing.T) {
	t.Parallel()
	resources := func(c *config) {
		withScopes("read")(c)
		c.AnyClientResource = true
		c.Resources = []oauthprovider.ResourceConfig{
			{Identifier: api}, {Identifier: files, AccessTokenFormat: oauthprovider.FormatJWT},
			{Identifier: reference, AccessTokenFormat: oauthprovider.FormatOpaque, Claims: map[string]any{"tier": "gold"}},
		}
	}
	const mixed = "requested resources need different access token formats; request them separately"
	t.Run("by resource", func(t *testing.T) {
		t.Parallel()
		e := start(t, resources)
		c := e.client(t)
		first := e.grant(t, c, params{"scope": offline, "resource": reference})
		for _, tokens := range []*tokens{first, decodeTokens(t, e.token(t, c, refresh(first.RefreshToken)))} {
			in := e.introspect(t, c, tokens.AccessToken)
			if isJWT(tokens.AccessToken) || !same(audience(in), []string{reference, e.BaseURL + "/oauth2/userinfo"}) || in["tier"] != "gold" {
				t.Errorf("%s: %v", tokens.AccessToken, in)
			}
			e.userInfo(t, tokens.AccessToken).Want(t, 200)
		}
		for _, resource := range []string{api, files, api + "|" + files} {
			if token := e.grant(t, c, params{"resource": resource}).AccessToken; !isJWT(token) {
				t.Errorf("%s: %s", resource, token)
			}
		}
		code := e.code(t, c, params{"resource": api})
		if u := e.open(t, e.user, c, params{"resource": api + "|" + reference}); u.Query().Get("error") != "invalid_target" || u.Query().Get("error_description") != mixed {
			t.Errorf("sent to %s", u)
		}
		wantError(t, e.token(t, e.client(t, machine("read")), form{"grant_type": "client_credentials", "resource": reference + "|" + files}), 400, "invalid_target", mixed)
		decodeTokens(t, e.token(t, c, exchange(code)))
		// Deleting the resource ends its tokens, whatever their format.
		remove[oauthprovider.Resource](t, e, db.Eq("identifier", reference))
		inactive(t, e.introspect(t, c, first.AccessToken))
	})
	t.Run("without the jwt plugin", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { resources(c); c.OpaqueTokens = true })
		c := e.client(t)
		for _, resource := range []string{api, files, files + "|" + reference} {
			token := e.grant(t, c, params{"resource": resource}).AccessToken
			if want := append(strings.Split(resource, "|"), e.BaseURL+"/oauth2/userinfo"); isJWT(token) || !same(audience(e.introspect(t, c, token)), want) {
				t.Errorf("%s: %s", resource, token)
			}
		}
	})
	t.Run("default", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { resources(c); c.AccessTokenFormat = oauthprovider.FormatOpaque })
		c := e.client(t)
		if token := e.grant(t, c, params{"resource": api}).AccessToken; isJWT(token) {
			t.Errorf("the token is %s", token)
		}
		if token := e.grant(t, c, params{"resource": files}).AccessToken; !isJWT(token) {
			t.Errorf("the token is %s", token)
		}
		wantStartError(t, nil, func(c *config) { c.AccessTokenFormat = "other" }, `AccessTokenFormat "other" must be jwt or opaque`)
	})
	t.Run("changed at run time", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { c.AnyClientResource = true })
		c := e.client(t)
		got, err := e.createResource(t, api, settings{AccessTokenFormat: opt.Of(oauthprovider.FormatOpaque)})
		if err != nil || *got.AccessTokenFormat != oauthprovider.FormatOpaque {
			t.Fatalf("got %+v, %v", got, err)
		}
		change := func(f opt.Value[oauthprovider.TokenFormat]) error {
			_, err := e.p.API.UpdateResource.Call(t.Context(), oauthprovider.UpdateResourceInput{ResourcePath: path(api), ResourceUpdate: settings{AccessTokenFormat: f}}, as(e.user))
			return err
		}
		for _, tc := range []struct {
			format opt.Value[oauthprovider.TokenFormat]
			jwt    bool
		}{{opt.Of(oauthprovider.FormatOpaque), false}, {opt.Of(oauthprovider.FormatJWT), true}, {opt.Of(oauthprovider.FormatOpaque), false}, {opt.Null[oauthprovider.TokenFormat](), true}} {
			if err := change(tc.format); err != nil {
				t.Fatal(err)
			}
			if token := e.grant(t, c, params{"resource": api}).AccessToken; isJWT(token) != tc.jwt {
				t.Errorf("format %v: the token is %s", tc.format, token)
			}
		}
		if err := change(opt.Of[oauthprovider.TokenFormat]("other")); err == nil {
			t.Error("an unknown format is accepted")
		}
		if _, err := e.createResource(t, files, settings{AccessTokenFormat: opt.Of[oauthprovider.TokenFormat]("other")}); err == nil {
			t.Error("an unknown format is accepted")
		}
	})
	t.Run("unknown in the configuration", func(t *testing.T) {
		t.Parallel()
		var log logs
		e := start(t, func(c *config) {
			c.AnyClientResource = true
			c.Resources = []oauthprovider.ResourceConfig{{Identifier: api, AccessTokenFormat: "other"}, {Identifier: files}}
		}, options{server: log.use})
		if u := e.open(t, e.user, e.client(t), params{"resource": api}); u.Query().Get("error") != "invalid_target" {
			t.Errorf("sent to %s", u)
		}
		log.want(t, `unsupported AccessTokenFormat`)
		if n := count[oauthprovider.Resource](t, e); n != 1 {
			t.Errorf("%d resources", n)
		}
	})
}

// TestUnlimitedScopes is about resources that limit no scopes.
func TestUnlimitedScopes(t *testing.T) {
	t.Parallel()
	const empty = "`allowedScopes` cannot be empty. Omit it (or pass null) to allow every requested scope, or set `disabled: true` to stop issuing tokens for this resource."
	wantStartError(t, nil, func(c *config) {
		c.Resources = []oauthprovider.ResourceConfig{{Identifier: api, AllowedScopes: []string{}}}
	}, "AllowedScopes of "+api+" must not be empty")

	e := start(t, func(c *config) { c.AnyClientResource = true })
	c := e.client(t)
	stored := func(id string) oauthprovider.Strings {
		t.Helper()
		return only[oauthprovider.Resource](t, e, db.Eq("identifier", id)).AllowedScopes
	}
	works := func(id string) {
		t.Helper()
		if got := e.grant(t, c, params{"resource": id, "scope": "openid email"}); got.Scope != "openid email" {
			t.Errorf("the scope is %q", got.Scope)
		}
	}
	update := func(id string, s settings) (oauthprovider.Resource, error) {
		return e.p.API.UpdateResource.Call(t.Context(), oauthprovider.UpdateResourceInput{ResourcePath: path(id), ResourceUpdate: s}, as(e.user))
	}
	for id, s := range map[string]settings{api: {}, files: {AllowedScopes: opt.Null[[]string]()}} {
		got, err := e.createResource(t, id, s)
		if err != nil || got.AllowedScopes != nil {
			t.Errorf("got %+v, %v", got, err)
		}
		if list := stored(id); list == nil || len(list) != 0 {
			t.Errorf("stored %#v", list)
		}
		works(id)
	}
	_, err := e.createResource(t, mail, settings{AllowedScopes: opt.Of([]string{})})
	if err == nil || !strings.Contains(err.Error(), empty) {
		t.Errorf("error %v", err)
	}
	if _, err = update(api, settings{AllowedScopes: opt.Of([]string{})}); err == nil || !strings.Contains(err.Error(), empty) {
		t.Errorf("error %v", err)
	}
	// Other changes keep the limit.
	if got, err := update(api, settings{Name: ptr("Renamed")}); err != nil || got.AllowedScopes != nil {
		t.Errorf("got %+v, %v", got, err)
	}
	if got, err := update(api, settings{AllowedScopes: opt.Of([]string{"openid"})}); err != nil || !slices.Equal(got.AllowedScopes, []string{"openid"}) {
		t.Errorf("got %+v, %v", got, err)
	}
	if got, err := update(api, settings{Name: ptr("Again")}); err != nil || !slices.Equal(got.AllowedScopes, []string{"openid"}) {
		t.Errorf("got %+v, %v", got, err)
	}
	if got, err := update(api, settings{AllowedScopes: opt.Null[[]string]()}); err != nil || got.AllowedScopes != nil {
		t.Errorf("got %+v, %v", got, err)
	}
	if list := stored(api); list == nil || len(list) != 0 {
		t.Errorf("stored %#v", list)
	}
	works(api)
	// Older versions have NULL.
	patch[oauthprovider.Resource](t, e, db.Patch{"allowedScopes": nil}, db.Eq("identifier", api))
	works(api)
	list, err := e.p.API.ListResources.Call(t.Context(), betterauth.None{}, as(e.user))
	if err != nil || len(list) != 2 || list[0].AllowedScopes != nil || list[1].AllowedScopes != nil {
		t.Errorf("got %+v, %v", list, err)
	}
	if got, err := e.p.API.GetResource.Call(t.Context(), path(api), as(e.user)); err != nil || got.AllowedScopes != nil {
		t.Errorf("got %+v, %v", got, err)
	}
}

// TestPairwiseAccessTokens has JWTs that do not show the user.
func TestPairwiseAccessTokens(t *testing.T) {
	t.Parallel()
	wantStartError(t, nil, func(c *config) { c.PairwiseAccessTokens = true }, "PairwiseAccessTokens needs PairwiseSecret")
	g := grants(t, func(c *config) {
		c.PairwiseSecret, c.PairwiseAccessTokens = pairwiseSecret, true
	})
	user := g.issue.User.ID
	pairwise := func(in *clientInput) { in.SubjectType = ptr("pairwise") }
	c := g.client(t, pairwise)
	first := g.grant(t, c, params{"scope": "openid profile offline_access", "resource": api})
	subject := claimsOf(t, first.IDToken)["sub"]
	var sealed []string
	for _, tokens := range []*tokens{first, decodeTokens(t, g.token(t, c, refresh(first.RefreshToken)))} {
		claims := claimsOf(t, tokens.AccessToken)
		hidden, _ := claims["ba_sub"].(string)
		if sealed = append(sealed, hidden); claims["sub"] != subject || subject == user || hidden == "" || strings.Contains(tokens.AccessToken, user) {
			t.Errorf("the token has %v", claims)
		}
		if got := g.userInfo(t, tokens.AccessToken).Want(t, 200).Decode[object](t); got["sub"] != subject || got["name"] == nil {
			t.Errorf("UserInfo is %v", got)
		}
		if in := g.introspect(t, c, tokens.AccessToken); in["active"] != true || in["sub"] != subject || in["ba_sub"] != nil {
			t.Errorf("introspection is %v", in)
		}
		if in, err := g.p.IntrospectAccessToken(t.Context(), nil, tokens.AccessToken, ""); err != nil || in["sub"] != user || in["ba_sub"] != nil {
			t.Errorf("for the server it is %v, %v", in, err)
		}
		if in, err := g.p.Introspect(t.Context(), tokens.AccessToken); err != nil || in["sub"] != subject {
			t.Errorf("for an API it is %v, %v", in, err)
		}
	}
	if sealed[0] == sealed[1] {
		t.Error("the encrypted subject shows that two tokens have the same user")
	}
	if claims := claimsOf(t, g.grant(t, g.c, params{"resource": api}).AccessToken); claims["sub"] != user || claims["ba_sub"] != nil {
		t.Errorf("the token of a client with public subjects has %v", claims)
	}
	m := g.client(t, machine("read"), pairwise)
	if claims := claimsOf(t, decodeTokens(t, g.token(t, m, form{"grant_type": "client_credentials", "resource": api})).AccessToken); claims["sub"] != m.ClientID || claims["ba_sub"] != nil {
		t.Errorf("the token of a client for itself has %v", claims)
	}

	// Everybody in the token is hidden, except for clients.
	g.issue.Resources, g.issue.Actor = []string{api}, &oauthprovider.Actor{Subject: "agent", Kind: oauthprovider.ActorService, Actor: &oauthprovider.Actor{Subject: "human"}}
	g.issue.AccessTokenClaims = map[string]any{"may_act": map[string]any{"sub": "deputy", "client_id": "other"}}
	own := *g.c
	patch[oauthprovider.Client](t, g.env, db.Patch{"subjectType": "pairwise"}, db.Eq("clientId", own.ClientID))
	human, err := g.p.Subject("human", ptr(*only[oauthprovider.Client](t, g.env, db.Eq("clientId", own.ClientID))))
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"jwt", "opaque"} {
		patch[oauthprovider.Resource](t, g.env, db.Patch{"accessTokenFormat": format}, db.Eq("identifier", api))
		token := decodeTokens(t, g.own(t)).AccessToken
		views := map[string]map[string]any{"introspection": g.introspect(t, &own, token)}
		if format == "jwt" {
			views["token"] = claimsOf(t, token)
		}
		for name, claims := range views {
			act, _ := claims["act"].(map[string]any)
			before, _ := act["act"].(map[string]any)
			may, _ := claims["may_act"].(map[string]any)
			if act["sub"] != "agent" || act["sub_profile"] != "service" || before["sub"] != human || may["sub"] == "deputy" || may["sub"] == nil || may["client_id"] != "other" || claims["sub"] == user {
				t.Errorf("%s, %s: %v", format, name, claims)
			}
		}
		in, err := g.p.IntrospectAccessToken(t.Context(), nil, token, "")
		act, _ := in["act"].(map[string]any)
		before, _ := act["act"].(map[string]any)
		if may, _ := in["may_act"].(map[string]any); err != nil || in["sub"] != user || before["sub"] != "human" || may["sub"] != "deputy" {
			t.Errorf("%s: for the server it is %v, %v", format, in, err)
		}
	}
}

// TestForeignSubjects has a token whose encrypted user this server cannot read.
func TestForeignSubjects(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		anyResource(c)
		c.PairwiseSecret, c.PairwiseAccessTokens = pairwiseSecret, true
	})
	c := e.client(t, func(in *clientInput) { in.SubjectType = ptr("pairwise") })
	claims := claimsOf(t, e.grant(t, c, params{"resource": api}).AccessToken)
	j, _ := e.Auth.Plugin[*jwt.Plugin]()
	for name, sealed := range map[string]any{"its own": claims["ba_sub"], "garbage": "garbage", "a number": 5, "another purpose": e.Keys().Encrypt(`{"sub":"x"}`)} {
		claims["ba_sub"] = sealed
		token, err := j.Sign(t.Context(), claims, jwt.SignOptions{Type: "at+jwt"})
		if err != nil {
			t.Fatal(err)
		}
		if name == "its own" {
			if in := e.introspect(t, c, token); in["active"] != true {
				t.Errorf("introspection is %v", in)
			}
			continue
		}
		inactive(t, e.introspect(t, c, token))
		if r := e.userInfo(t, token); r.Status != 401 {
			t.Errorf("%s: answered with %d %s", name, r.Status, r.Body)
		}
	}
}
