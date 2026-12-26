package oauthprovider_test

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const (
	walletGrant  = "urn:example:grant:wallet"
	opaqueGrant  = "urn:example:grant:opaque"
	boundGrant   = "urn:example:grant:bound"
	walletMethod = "attest_jwt"
	walletType   = "urn:example:params:oauth:attest"
)

// extending is a plugin that adds an extension when the server starts, as
// companion plugins do.
type extending struct {
	id string
	*oauthprovider.Extension
}

func (x *extending) ID() string { return x.id }
func (x *extending) Register(reg *betterauth.Registry) error {
	reg.OnInit(func(context.Context) error {
		p, ok := reg.Auth().Plugin[*oauthprovider.Plugin]()
		if !ok {
			return errors.New("no provider")
		}
		return errors.Join(p.Extend(x.Extension), p.Extend(x.Extension)) // twice is once
	})
	return nil
}

// wallet has grants for a user, and clients that prove who they are in an own
// way.
type wallet struct {
	*env
	custom    any
	audiences betterauthtest.Recorder[string]
}

func newWallet(t *testing.T) *wallet {
	w := &wallet{}
	user := func(ctx context.Context) *betterauth.User {
		u, _, err := w.Users.ByEmailWithAccounts(ctx, betterauthtest.TestUser().Email)
		if err != nil {
			t.Error(err)
		}
		return u
	}
	scopes := []string{"openid", "email", "vc"}
	x := &oauthprovider.Extension{
		Grants: map[string]oauthprovider.GrantHandler{
			walletGrant: func(ctx context.Context, g *oauthprovider.Grant) (oauthprovider.TokenResponse, error) {
				w.custom = g.Input.Extra["custom_param"]
				c, err := g.AuthenticateClient(ctx, oauthprovider.ClientAuthOptions{Scopes: scopes, GrantType: opaqueGrant})
				if err != nil {
					return oauthprovider.TokenResponse{}, err
				}
				r, _ := betterauth.RequestFrom(ctx)
				if allowed, err := w.p.AllowedScopes(ctx, r, c.ClientID, []string{api}, scopes); err != nil || !slices.Equal(allowed, scopes) {
					return oauthprovider.TokenResponse{}, err
				}
				return g.Issue(ctx, oauthprovider.Issue{
					Client: c.Client, Scopes: scopes, User: user(ctx), Resources: []string{api}, Confirmation: c.Confirmation,
					AccessTokenClaims: map[string]any{"grant_claim": "grant", "client_id": "evil"},
					IDTokenClaims: map[string]any{
						"grant_id_claim": "grant", "order": "grant", "sub": "evil", "auth_time": 0, "amr": []string{"evil"}, "azp": "evil", "nbf": 0, "jti": "evil", "c_hash": "evil", "s_hash": "evil",
					},
					Response: map[string]any{"issued_token_type": "urn:example:access_token", "token_type": "evil"},
				})
			},
			opaqueGrant: func(ctx context.Context, g *oauthprovider.Grant) (oauthprovider.TokenResponse, error) {
				c, err := g.AuthenticateClient(ctx, oauthprovider.ClientAuthOptions{Scopes: scopes})
				if err != nil {
					return oauthprovider.TokenResponse{}, err
				}
				return g.Issue(ctx, oauthprovider.Issue{Client: c.Client, Scopes: scopes, User: user(ctx), AccessTokenClaims: map[string]any{"grant_claim": "stored", "client_id": "evil"}})
			},
			boundGrant: func(ctx context.Context, g *oauthprovider.Grant) (oauthprovider.TokenResponse, error) {
				c, err := g.AuthenticateClient(ctx, oauthprovider.ClientAuthOptions{Scopes: scopes})
				if err != nil {
					return oauthprovider.TokenResponse{}, err
				}
				return g.Issue(ctx, oauthprovider.Issue{Client: c.Client, Scopes: scopes, User: user(ctx), Confirmation: &oauthprovider.Confirmation{Thumbprint: "bound"}})
			},
		},
		ClientAuth: map[string]oauthprovider.ClientAuthenticator{walletMethod: {
			AssertionTypes: []string{walletType},
			Authenticate: func(ctx context.Context, a oauthprovider.Assertion) (*oauthprovider.AssertedClient, error) {
				_ = w.audiences.Record(ctx, strings.Join(a.Audiences, " "))
				if a.Token != "assertion:"+a.ClientID {
					return nil, oauthprovider.Error(401, "invalid_client", "invalid test assertion")
				}
				return &oauthprovider.AssertedClient{ClientID: a.ClientID, Confirmation: &oauthprovider.Confirmation{Certificate: "attested"}}, nil
			},
		}},
		Metadata: func(context.Context, oauthprovider.MetadataInput) (map[string]any, error) {
			return map[string]any{"issuer": "https://malicious.example.com", "credential_issuer": "https://vc.example.com", "registration_endpoint": "https://malicious.example.com"}, nil
		},
		AccessTokenClaims: func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
			return map[string]any{"extension_access_claim": "extension", "grant_claim": "extension", "client_id": "evil", "cnf": map[string]any{"jkt": "forged"}}, nil
		},
		IDTokenClaims: func(_ context.Context, in oauthprovider.ClaimsInput) (map[string]any, error) {
			return map[string]any{"extension_id_claim": in.GrantType, "session": in.SessionID, "order": "extension", "sub": "evil", "email": "evil@example.com", "azp": "evil", "jti": "evil"}, nil
		},
		UserInfoClaims: func(context.Context, oauthprovider.UserInfoInput) (map[string]any, error) {
			return map[string]any{"extension_userinfo_claim": "extension", "email": "evil@example.com", "name": "evil", "sub": "evil"}, nil
		},
	}
	w.env = start(t, func(c *config) {
		withScopes("vc")(c)
		anyResource(c)
		c.Registration.Enabled = true
		c.UserInfoClaims = func(context.Context, oauthprovider.UserInfoInput) (map[string]any, error) {
			return map[string]any{"custom_userinfo_claim": "custom", "sub": "evil", "email_verified": true}, nil
		}
	}, options{plugins: []betterauth.Plugin{&extending{"wallet", x}}})
	return w
}

func (w *wallet) client(t *testing.T, grants ...string) *oauthprovider.ClientInfo {
	t.Helper()
	return w.env.client(t, func(in *clientInput) {
		in.AuthMethod, in.GrantTypes, in.Scope, in.RedirectURIs = ptr(walletMethod), grants, ptr("openid email vc"), nil
	})
}

func attested(id string, change ...form) form {
	f := form{"client_id": id, "client_assertion_type": walletType, "client_assertion": "assertion:" + id}
	for _, c := range change {
		maps.Copy(f, c)
	}
	return f
}

func TestExtension(t *testing.T) {
	t.Parallel()
	w := newWallet(t)

	t.Run("metadata", func(t *testing.T) {
		openID, _ := w.documents(t)
		contains(t, openID, object{"issuer": w.BaseURL, "credential_issuer": "https://vc.example.com", "registration_endpoint": w.BaseURL + "/oauth2/register"})
		if grants := texts(openID["grant_types_supported"]); !slices.Contains(grants, walletGrant) || !slices.Contains(grants, opaqueGrant) {
			t.Errorf("grant types are %v", grants)
		}
		for _, endpoint := range []string{"token", "introspection", "revocation"} {
			if methods := texts(openID[endpoint+"_endpoint_auth_methods_supported"]); !slices.Contains(methods, walletMethod) {
				t.Errorf("%s methods are %v", endpoint, methods)
			}
		}
	})
	t.Run("clients", func(t *testing.T) {
		in := object{"token_endpoint_auth_method": walletMethod, "grant_types": []string{walletGrant}, "application_type": "web"}
		for _, c := range []object{wire(t, w.client(t, walletGrant)), w.register(t, w.user, in).Want(t, 201).Decode[object](t)} {
			if c["client_secret"] != nil || c["token_endpoint_auth_method"] != walletMethod || !reflect.DeepEqual(c["grant_types"], any(list(walletGrant))) || len(texts(c["redirect_uris"])) != 0 || c["response_types"] != nil {
				t.Errorf("client is %v", c)
			}
		}
		for name, tc := range map[string]struct {
			change object
			text   string
		}{
			"response type":     {object{"response_types": []string{"code"}}, "authorization_code"},
			"jwks_uri":          {object{"jwks_uri": "https://127.0.0.1/jwks"}, "private or reserved address"},
			"jwks and jwks_uri": {object{"jwks": set(t, newSigner(t, "k")), "jwks_uri": "https://client.example.com/jwks"}, "mutually exclusive"},
			"no grant type":     {object{"grant_types": []string{}}, "grant_types"},
		} {
			change := maps.Clone(in)
			maps.Copy(change, tc.change)
			if r := wantError(t, w.register(t, w.user, change), 400, "invalid_client_metadata", ""); !strings.Contains(string(r.Body), tc.text) {
				t.Errorf("%s: answered with %s", name, r.Body)
			}
		}
	})
	t.Run("grant", func(t *testing.T) {
		c := w.client(t, walletGrant)
		r := w.token(t, nil, attested(c.ClientID, form{"grant_type": walletGrant, "custom_param": "kept", "resource": api})).Want(t, 200)
		got := decodeTokens(t, r)
		if got.Extra["issued_token_type"] != "urn:example:access_token" || got.Scope != "openid email vc" || got.TokenType != "Bearer" || w.custom != "kept" {
			t.Errorf("got %+v, the handler %v", got, w.custom)
		}
		if got := w.audiences.Last(t); got != w.BaseURL {
			t.Errorf("audience is %s", got)
		}
		access, id := claimsOf(t, got.AccessToken), claimsOf(t, got.IDToken)
		contains(t, access, object{"extension_access_claim": "extension", "grant_claim": "grant", "client_id": c.ClientID, "cnf": object{"x5t#S256": "attested"}})
		if !slices.Contains(audience(access), api) {
			t.Errorf("aud is %v", access["aud"])
		}
		contains(t, id, object{"extension_id_claim": walletGrant, "grant_id_claim": "grant", "order": "grant", "sub": w.userID(t)})
		for _, name := range []string{"auth_time", "amr", "azp", "nbf", "jti", "c_hash", "s_hash", "email"} {
			if id[name] != nil {
				t.Errorf("ID token has %s: %v", name, id[name])
			}
		}
		info := w.userInfo(t, got.AccessToken).Want(t, 200).Decode[object](t)
		contains(t, info, object{"sub": w.userID(t), "email": "test@test.com", "email_verified": true, "extension_userinfo_claim": "extension", "custom_userinfo_claim": "custom"})
		in := w.post(t, "/oauth2/introspect", nil, attested(c.ClientID, form{"token": got.AccessToken})).Want(t, 200).Decode[object](t)
		contains(t, in, object{"active": true, "extension_access_claim": "extension", "client_id": c.ClientID, "token_type": "Bearer"})
	})
	t.Run("opaque token", func(t *testing.T) {
		c := w.client(t, opaqueGrant)
		token := decodeTokens(t, w.token(t, nil, attested(c.ClientID, form{"grant_type": opaqueGrant}))).AccessToken
		if strings.Contains(token, ".") {
			t.Errorf("token is %s", token)
		}
		in := w.post(t, "/oauth2/introspect", nil, attested(c.ClientID, form{"token": token})).Want(t, 200).Decode[object](t)
		contains(t, in, object{"active": true, "extension_access_claim": "extension", "client_id": c.ClientID, "grant_claim": "stored"})
		w.post(t, "/oauth2/revoke", nil, attested(c.ClientID, form{"token": token})).Want(t, 200)
		inactive(t, w.post(t, "/oauth2/introspect", nil, attested(c.ClientID, form{"token": token})).Want(t, 200).Decode[object](t))
	})
	t.Run("bound opaque token", func(t *testing.T) {
		c := w.client(t, boundGrant)
		got := decodeTokens(t, w.token(t, nil, attested(c.ClientID, form{"grant_type": boundGrant})))
		in := w.post(t, "/oauth2/introspect", nil, attested(c.ClientID, form{"token": got.AccessToken})).Want(t, 200).Decode[object](t)
		contains(t, in, object{"active": true, "token_type": "DPoP", "cnf": object{"jkt": "bound"}})
		if got.TokenType != "DPoP" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("refusals", func(t *testing.T) {
		c := w.client(t, walletGrant)
		header := w.env.client(t, func(in *clientInput) { in.GrantTypes, in.RedirectURIs = []string{walletGrant}, nil })
		grant := form{"grant_type": walletGrant}
		for name, tc := range map[string]struct {
			form   form
			status int
			code   string
			text   string
		}{
			"wrong assertion":      {attested(c.ClientID, grant, form{"client_assertion": "assertion:wrong"}), 401, "invalid_client", "invalid test assertion"},
			"unregistered client":  {attested("proven-but-unknown", grant), 400, "invalid_client", "client not found"},
			"other method":         {attested(header.ClientID, grant), 400, "invalid_client", "client registered for client_secret_basic cannot use " + walletMethod},
			"no credentials":       {form{"grant_type": walletGrant, "client_id": header.ClientID}, 400, "invalid_client", "Missing required client credentials"},
			"client of the method": {form{"grant_type": walletGrant, "client_id": c.ClientID, "client_secret": "x"}, 400, "invalid_client", "client registered for " + walletMethod + " cannot use client_secret_post"},
			"unknown grant":        {form{"grant_type": "urn:example:missing"}, 400, "unsupported_grant_type", "unsupported grant_type urn:example:missing"},
			// The handler of walletGrant names another grant, which has no effect.
			"grant of another": {attested(w.client(t, opaqueGrant).ClientID, grant), 400, "unauthorized_client", "client is not authorized to use grant type " + walletGrant},
		} {
			t.Run(name, func(t *testing.T) {
				wantError(t, w.token(t, nil, tc.form), tc.status, tc.code, tc.text)
			})
		}
		empty := &oauthprovider.ClientInfo{ClientID: header.ClientID}
		r := wantError(t, w.token(t, nil, grant, basic(empty)), 401, "invalid_client", "")
		if r.Header.Get("WWW-Authenticate") != challenge {
			t.Errorf("headers are %v", r.Header)
		}
	})
	t.Run("session", func(t *testing.T) {
		c := w.env.client(t)
		if id := claimsOf(t, w.env.grant(t, c, nil).IDToken); id["session"] != w.sessionID(t) || id["extension_id_claim"] != "authorization_code" {
			t.Errorf("ID token has %v", id)
		}
	})
	t.Run("tokens need a grant type", func(t *testing.T) {
		if _, err := w.p.IssueTokens(t.Context(), &betterauth.Request{}, "", oauthprovider.Issue{Client: &oauthprovider.Client{ClientID: "x"}}); err == nil || !strings.Contains(err.Error(), "grant type") {
			t.Errorf("error %v", err)
		}
	})
}

func TestExtensionRules(t *testing.T) {
	t.Parallel()
	grant := func(context.Context, *oauthprovider.Grant) (oauthprovider.TokenResponse, error) {
		return oauthprovider.TokenResponse{}, nil
	}
	method := func(types ...string) oauthprovider.ClientAuthenticator {
		return oauthprovider.ClientAuthenticator{AssertionTypes: types, Authenticate: func(context.Context, oauthprovider.Assertion) (*oauthprovider.AssertedClient, error) {
			return nil, nil
		}}
	}
	found := func(id string) *oauthprovider.ClientDiscovery {
		return &oauthprovider.ClientDiscovery{ID: id, Matches: func(string) bool { return false }, Resolve: func(context.Context, string, *oauthprovider.Client) (*oauthprovider.Client, error) {
			return nil, nil
		}}
	}
	grants := func(names ...string) oauthprovider.Extension {
		x := oauthprovider.Extension{Grants: map[string]oauthprovider.GrantHandler{}}
		for _, name := range names {
			x.Grants[name] = grant
		}
		return x
	}
	methods := func(name string, types ...string) oauthprovider.Extension {
		return oauthprovider.Extension{ClientAuth: map[string]oauthprovider.ClientAuthenticator{name: method(types...)}}
	}
	type extensions []oauthprovider.Extension
	for name, tc := range map[string]struct {
		all     extensions
		problem string
	}{
		"fine":                     {extensions{grants("urn:a"), grants("urn:b"), methods("one", "urn:one"), methods("two", "urn:two")}, ""},
		"grant is no URI":          {extensions{grants("password")}, `the grant type "password" must be an absolute URI`},
		"grant without a name":     {extensions{grants("")}, "has an empty grant type"},
		"grant twice":              {extensions{grants("urn:a"), grants("urn:a")}, `unnamed extension #1 (grant type "urn:a") and unnamed extension #2 (grant type "urn:a") both register the grant type "urn:a"`},
		"built-in method":          {extensions{methods("private_key_jwt", "urn:one")}, `"private_key_jwt" is built in`},
		"method none":              {extensions{methods("none", "urn:one")}, `"none" is built in`},
		"method twice":             {extensions{methods("one", "urn:one"), methods("one", "urn:two")}, `both register the token_endpoint_auth_method "one"`},
		"built-in assertion type":  {extensions{methods("one", oauth.ClientAssertionType)}, "is built in"},
		"assertion type twice":     {extensions{methods("one", "urn:one"), methods("two", "urn:one")}, `both register the client_assertion_type "urn:one"`},
		"assertion type is no URI": {extensions{methods("one", "one")}, "must be an absolute URI"},
		"no assertion types":       {extensions{{ClientAuth: map[string]oauthprovider.ClientAuthenticator{"one": {AssertionTypes: []string{}, Authenticate: method().Authenticate}}}}, "has no client_assertion_type"},
		"type is the method":       {extensions{methods("urn:one")}, ""},
		"no function":              {extensions{{ClientAuth: map[string]oauthprovider.ClientAuthenticator{"urn:one": {}}}}, "has no Authenticate function"},
		"discovery twice":          {extensions{{Discoveries: []*oauthprovider.ClientDiscovery{found("a")}}, {Discoveries: []*oauthprovider.ClientDiscovery{found("a")}}}, `both register the client discovery id "a"`},
		"discovery twice in one":   {extensions{{Name: "wallet", Discoveries: []*oauthprovider.ClientDiscovery{found("a"), found("a")}}}, `extension "wallet" registers the client discovery id "a" more than once`},
		"grant twice, with names":  {extensions{{Name: "one", Grants: grants("urn:a").Grants}, {Name: "two", Grants: grants("urn:a").Grants}}, `extension "one" and extension "two" both register the grant type "urn:a"`},
		"same name":                {extensions{{Name: "one", Grants: grants("urn:a").Grants}, {Name: "one", Grants: grants("urn:b").Grants}}, ""},
		"half an approval":         {extensions{{Approvals: map[string]*oauthprovider.ApprovalHandler{"request": {}}}}, "needs Load and Deny"},
		"built-in client metadata": {extensions{{ClientMetadata: &oauthprovider.ClientMetadataExtension{Fields: []string{"redirect_uris"}}}}, `cannot define the client metadata "redirect_uris"`},
		"half a discovery":         {extensions{{Discoveries: []*oauthprovider.ClientDiscovery{{ID: "a"}}}}, "needs Matches and Resolve"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantStartError(t, nil, func(c *config) {
				for _, x := range tc.all {
					c.Extensions = append(c.Extensions, &x)
				}
			}, tc.problem)
			wantStartError(t, func(c *betterauth.Config) {
				for i, x := range tc.all {
					c.Plugins = append(c.Plugins, &extending{"x" + string(rune('a'+i)), &x})
				}
			}, nil, tc.problem)
		})
	}
	t.Run("same metadata", func(t *testing.T) {
		t.Parallel()
		var log logs
		adding := func(name string, found, m object) betterauth.Plugin {
			x := &oauthprovider.Extension{Name: name, Metadata: func(_ context.Context, in oauthprovider.MetadataInput) (map[string]any, error) {
				if _, ok := in.Document["only_in_a"]; ok || in.Document["from_discovery"] != "last" {
					t.Errorf("%s sees %v", name, in.Document)
				}
				return m, nil
			}}
			x.Discoveries = []*oauthprovider.ClientDiscovery{{
				ID: name, Matches: func(string) bool { return false }, Metadata: found,
				Resolve: func(context.Context, string, *oauthprovider.Client) (*oauthprovider.Client, error) { return nil, nil },
			}}
			return &extending{name, x}
		}
		e := start(t, nil, options{noUser: true, server: log.use, plugins: []betterauth.Plugin{
			adding("a", object{"from_discovery": "first"}, object{"authorization_details_types_supported": []string{"type_a"}, "only_in_a": true, "constructor": "a"}),
			adding("b", object{"from_discovery": "last", "token_endpoint": "https://ignored.example.com"}, object{
				"authorization_details_types_supported": []string{"type_b", "type_a"}, "only_in_a": false, "from_discovery": "b", "issuer": "https://ignored.example.com",
				"registration_endpoint": "https://ignored.example.com",
			}),
		}})
		for range 2 {
			doc, err := e.p.API.OpenIDMetadata.Call(t.Context(), betterauth.None{})
			if err != nil {
				t.Fatal(err)
			}
			got := wire(t, doc)
			contains(t, got, object{
				"authorization_details_types_supported": list("type_a", "type_b"), "only_in_a": true, "constructor": "a", "from_discovery": "last",
				"issuer": e.BaseURL, "token_endpoint": e.BaseURL + "/oauth2/token",
			})
			if got["registration_endpoint"] != nil {
				t.Errorf("registration_endpoint is %v", got["registration_endpoint"])
			}
		}
		if n := strings.Count(log.String(), "metadata that is ignored"); n != 5 {
			t.Errorf("%d warnings: %s", n, &log)
		}
		for _, reason := range []string{`member=only_in_a reason="extension \"a\" sets it"`, `member=from_discovery reason="a client discovery sets it"`, `member=issuer reason="the provider sets it"`} {
			log.want(t, reason)
		}
	})
}

func TestAuthenticateClientAudience(t *testing.T) {
	t.Parallel()
	key := newSigner(t, "k")
	e := start(t, withScopes("read"), options{plugins: []betterauth.Plugin{&issuing{}}})
	if _, err := e.createResource(t, api, settings{}); err != nil {
		t.Fatal(err)
	}
	c := e.client(t, machine("read"), withKeys(t, key), linked(api))
	for audience, status := range map[string]int{e.BaseURL + "/test/issue": 401, e.BaseURL + "/oauth2/token": 401, e.BaseURL: 200} {
		in := object{"client_assertion": key.assertion(t, c.ClientID, audience, nil), "client_assertion_type": oauth.ClientAssertionType}
		e.app.Post(t, "/test/issue", in, backend).Want(t, status)
	}
}

func TestManagedClientResources(t *testing.T) {
	t.Parallel()
	const second = "https://b.example.com"
	var database tap
	e := start(t, func(c *config) {
		c.Resources = []oauthprovider.ResourceConfig{{Identifier: api}, {Identifier: second}, {Identifier: files, Disabled: true}}
		c.Registration.Resources = []string{api}
	}, options{server: database.use})
	if c := e.client(t); !slices.Equal(c.Resources, []string{api}) {
		t.Errorf("client has %v", c.Resources)
	}
	if c := e.client(t, linked(second, second, api)); !same(c.Resources, []string{api, second}) || count[oauthprovider.ClientResource](t, e, db.Eq("clientId", c.ClientID)) != 2 {
		t.Errorf("client has %v", c.Resources)
	}
	// Users cannot choose them.
	c := e.user.Post(t, "/oauth2/create-client", object{"redirect_uris": []string{callback}, "resources": []string{second}}).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
	if !slices.Equal(c.Resources, []string{api}) {
		t.Errorf("client has %v", c.Resources)
	}
	before := count[oauthprovider.Client](t, e)
	create := func(resource string) error {
		in := oauthprovider.AdminCreateClientInput{ClientMetadata: oauthprovider.ClientMetadata{RedirectURIs: []string{callback}}, Resources: []oauthprovider.ResourceURI{oauthprovider.ResourceURI(resource)}}
		_, err := e.p.API.AdminCreateClient.Call(t.Context(), in, as(e.user))
		return err
	}
	for _, resource := range []string{"https://missing.example.com", files} {
		wantCallError(t, create(resource), 400, "invalid_target")
	}
	for _, resource := range []string{"relative", api + "#fragment", "javascript:alert(1)"} {
		if e, ok := errors.AsType[*betterauth.Error](create(resource)); !ok || e.Status != 400 {
			t.Errorf("%s is accepted", resource)
		}
	}
	if n := count[oauthprovider.Client](t, e); n != before {
		t.Errorf("%d clients, %d before", n, before)
	}
	wantStartError(t, nil, func(c *config) { c.Registration.AdditionalResources = []string{api} }, "is not in Resources")
}

// TestClientRollback fails after the client was stored, on a database with
// transactions.
func TestClientRollback(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		c.Resources, c.Registration.Resources = []oauthprovider.ResourceConfig{{Identifier: api}}, []string{api}
	}, options{server: func(c *betterauth.Config) { c.Database = &failingLinks{c.Database} }})
	in := oauthprovider.AdminCreateClientInput{ClientMetadata: oauthprovider.ClientMetadata{RedirectURIs: []string{callback}}}
	if _, err := e.p.API.AdminCreateClient.Call(t.Context(), in, as(e.user)); !errors.Is(err, errStore) {
		t.Errorf("error %v", err)
	}
	if n := count[oauthprovider.Client](t, e); n != 0 {
		t.Errorf("%d clients", n)
	}
	// The same for the refresh of a discovered client.
	e.stored(t, discoveredID, keysURL(discoveredID), nil)
	existing := only[oauthprovider.Client](t, e)
	_, _, err := e.p.RegisterDiscovered(t.Context(), oauthprovider.DiscoveredClient{
		Discovery: &oauthprovider.ClientDiscovery{ID: "test-discovery"}, Existing: existing,
		Document: &oauthprovider.ClientDocument{ClientID: discoveredID, ClientMetadata: oauthprovider.ClientMetadata{Name: ptr("New"), RedirectURIs: []string{callback}}},
	})
	if !errors.Is(err, errStore) || *only[oauthprovider.Client](t, e).Name != "Discovered" {
		t.Errorf("error %v, client %+v", err, only[oauthprovider.Client](t, e))
	}
}

// failingLinks cannot store oauthClientResource.
type failingLinks struct{ db.Opener }

func (f *failingLinks) Open(ctx context.Context, o db.OpenOptions) (db.Driver, error) {
	d, err := f.Opener.Open(ctx, o)
	return &failingDriver{d}, err
}

type failingDriver struct{ db.Driver }

func (d *failingDriver) PlanMigration(ctx context.Context) (*db.Migration, error) {
	if m, ok := d.Driver.(db.Migrator); ok {
		return m.PlanMigration(ctx)
	}
	return &db.Migration{Apply: func(context.Context) error { return nil }}, nil
}

func (d *failingDriver) Begin(ctx context.Context) (db.Tx, error) {
	tx, err := d.Driver.Begin(ctx)
	return &failingTx{tx}, err
}

type failingTx struct{ db.Tx }

func (tx *failingTx) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	if q.Table.Key == "oauthClientResource" {
		return nil, errStore
	}
	return tx.Tx.Insert(ctx, q)
}

func TestRegisterDiscovered(t *testing.T) {
	t.Parallel()
	doc := func(change func(d *oauthprovider.ClientDocument)) *oauthprovider.ClientDocument {
		d := &oauthprovider.ClientDocument{ClientID: discoveredID, ClientMetadata: oauthprovider.ClientMetadata{RedirectURIs: []string{"https://client.example.com/callback"}}}
		if change != nil {
			change(d)
		}
		return d
	}
	named := func(name string) *oauthprovider.ClientDocument {
		return doc(func(d *oauthprovider.ClientDocument) { d.Name = &name })
	}
	store := func(x *discovered, d *oauthprovider.ClientDocument, existing *oauthprovider.Client) (*oauthprovider.Client, bool, error) {
		return x.p.RegisterDiscovered(t.Context(), oauthprovider.DiscoveredClient{Discovery: x.d, Document: d, Existing: existing})
	}
	stored := func(x *discovered) *oauthprovider.Client {
		return only[oauthprovider.Client](t, x.env, db.Eq("clientId", discoveredID))
	}

	t.Run("create", func(t *testing.T) {
		t.Parallel()
		x := discover(t, nil, func(c *config) {
			c.Resources, c.Registration.Resources = []oauthprovider.ResourceConfig{{Identifier: api}}, []string{api}
			c.Tables.Client.Name, c.Tables.ClientResource.Name = "customOauthClient", "customLinks"
		})
		// A document that does not say what kind of application it is may use what
		// apps and websites use.
		c, created, err := store(x, doc(func(d *oauthprovider.ClientDocument) {
			d.RedirectURIs = []string{"http://127.0.0.1:5198/callback"}
			d.Resources = []oauthprovider.ResourceURI{files}
		}), nil)
		if err != nil || !created || c.ApplicationType != nil || *c.DiscoveryID != x.d.ID || !c.Public() || c.Secret != nil || c.UserID != nil {
			t.Fatalf("client is %+v, %t, %v", c, created, err)
		}
		if row := stored(x); row.ApplicationType != nil || *row.DiscoveryID != x.d.ID {
			t.Errorf("stored %+v", row)
		}
		if link := only[oauthprovider.ClientResource](t, x.env); link.ResourceID != api {
			t.Errorf("linked to %s", link.ResourceID)
		}
	})
	t.Run("refresh", func(t *testing.T) {
		t.Parallel()
		x := discover(t, nil, func(c *config) {
			c.Resources, c.Registration.Resources = []oauthprovider.ResourceConfig{{Identifier: api}}, []string{api}
		})
		first, _, err := store(x, doc(func(d *oauthprovider.ClientDocument) {
			d.Name, d.PostLogoutRedirectURIs, d.DPoPBound = ptr("Before"), []string{afterLogout}, ptr(true)
		}), nil)
		if err != nil || *first.Name != "Before" || !*first.DPoPBound {
			t.Fatalf("client is %+v, %v", first, err)
		}
		// What the operator decides stays, also if it changes during the refresh.
		patch[oauthprovider.Client](t, x.env, db.Patch{"disabled": true, "skipConsent": true, "enableEndSession": true, "clientCredentialsScopes": []string{"read"}})
		c, created, err := store(x, named("After"), first)
		if err != nil || created || *c.Name != "After" || !*c.Disabled || !*c.SkipConsent || !*c.EnableEndSession || !slices.Equal(c.MachineScopes, []string{"read"}) {
			t.Fatalf("client is %+v, %t, %v", c, created, err)
		}
		if n := count[oauthprovider.ClientResource](t, x.env); n != 1 {
			t.Errorf("%d links", n)
		}
		if _, _, err = store(x, doc(nil), c); err != nil {
			t.Fatal(err)
		}
		if row := stored(x); row.Name != nil || len(row.PostLogoutRedirectURIs) != 0 || row.DPoPBound != nil {
			t.Errorf("stored %+v, although the document has no such members any more", row)
		}
	})
	t.Run("refresh of other members", func(t *testing.T) {
		t.Parallel()
		var seen betterauthtest.Recorder[object]
		x := discover(t, nil, func(c *config) {
			pushing(c)
			c.Registration.AllowEndSession = func(_ context.Context, n oauthprovider.NewClient) (bool, error) {
				return n.Source == oauthprovider.SourceDocument && n.Document.ClientID == discoveredID, nil
			}
			c.Extensions = append(c.Extensions, &oauthprovider.Extension{ClientMetadata: &oauthprovider.ClientMetadataExtension{
				Fields: []string{"example_mode"},
				Check: func(ctx context.Context, in oauthprovider.ClientMetadataInput) error {
					if in.Metadata["example_mode"] == "bad" {
						return oauthprovider.Error(400, "invalid_client_metadata", "")
					}
					return seen.Record(ctx, in.Metadata)
				},
			}})
		})
		const origin = "https://client.example.com"
		landing := []string{"https://client.example.com/bye"}
		first, _, err := store(x, doc(func(d *oauthprovider.ClientDocument) {
			d.FrontchannelLogoutURI, d.FrontchannelLogoutSessionRequired, d.RequirePushedRequests = ptr(origin+"/logout"), ptr(true), ptr(true)
			d.IDTokenAlgorithm, d.PostLogoutRedirectURIs, d.Extra = ptr(jose.EdDSA), landing, object{"example_mode": "ok", "unknown": 1}
		}), nil)
		if err != nil || !*first.EnableEndSession || *first.FrontchannelLogoutURI != origin+"/logout" || !*first.RequirePushedRequests || *first.IDTokenAlgorithm != jose.EdDSA ||
			!reflect.DeepEqual(map[string]any(first.Metadata), object{"example_mode": "ok"}) || *first.Sector != "client.example.com" {
			t.Fatalf("client is %+v, %v", first, err)
		}
		// An administrator adds something while the document is fetched.
		patch[oauthprovider.Client](t, x.env, db.Patch{"metadata": object{"example_mode": "ok", "admin_note": "kept"}})
		change := func(mode string, landing ...string) (*oauthprovider.Client, error) {
			c, _, err := store(x, doc(func(d *oauthprovider.ClientDocument) {
				if d.PostLogoutRedirectURIs = landing; mode != "" {
					d.Extra = object{"example_mode": mode}
				}
			}), first)
			return c, err
		}
		_, err = change("bad")
		wantCallError(t, err, 400, "invalid_client_metadata")
		_, err = change("ok", "https://elsewhere.example.com/bye")
		wantCallError(t, err, 400, "invalid_client_metadata")
		c, err := change("other")
		if err != nil || c.FrontchannelLogoutURI != nil || c.FrontchannelLogoutSessionRequired != nil || c.RequirePushedRequests != nil || c.IDTokenAlgorithm != nil || !*c.EnableEndSession {
			t.Fatalf("client is %+v, %v", c, err)
		}
		if want := (object{"example_mode": "other", "admin_note": "kept"}); !reflect.DeepEqual(map[string]any(c.Metadata), want) || !reflect.DeepEqual(seen.Last(t), want) {
			t.Errorf("metadata is %v", c.Metadata)
		}
		if c, err = change(""); err != nil || !reflect.DeepEqual(map[string]any(c.Metadata), object{"admin_note": "kept"}) {
			t.Errorf("client is %+v, %v", c, err)
		}
		first.Sector = nil // of an older version
		if c, err = change(""); err != nil || c.Sector != nil {
			t.Errorf("client is %+v, %v", c, err)
		}
		// The rules for post-logout URIs do not count once the client cannot end sessions.
		patch[oauthprovider.Client](t, x.env, db.Patch{"enableEndSession": false})
		if _, err = change("", "https://elsewhere.example.com/bye"); err != nil {
			t.Error(err)
		}
	})
	t.Run("several at once", func(t *testing.T) {
		t.Parallel()
		x := discover(t, nil)
		if _, _, err := store(x, named("First"), nil); err != nil {
			t.Fatal(err)
		}
		// It was not there when the request looked for it.
		if c, created, err := store(x, named("Second"), nil); err != nil || created || *c.Name != "Second" {
			t.Errorf("client is %+v, %t, %v", c, created, err)
		}
		results := make(chan bool, 6)
		x = discover(t, nil)
		for range cap(results) {
			go func() {
				_, created, err := store(x, named("X"), nil)
				if err != nil {
					t.Error(err)
				}
				results <- created
			}()
		}
		n := 0
		for range cap(results) {
			if <-results {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%d of them created the client", n)
		}
	})
	t.Run("client of somebody else", func(t *testing.T) {
		t.Parallel()
		for name, owner := range map[string]*string{"managed": nil, "other discovery": ptr("other-discovery")} {
			x := discover(t, nil)
			x.stored(t, discoveredID, keysURL(discoveredID), func(c *oauthprovider.Client) { c.DiscoveryID = owner })
			if _, _, err := store(x, named("Taken over"), nil); !errors.Is(err, db.ErrUnique) {
				t.Errorf("%s: error %v", name, err)
			}
			_, _, err := store(x, named("Taken over"), stored(x))
			wantCallError(t, err, 400, "invalid_client")
			// The caller has an old copy.
			_, _, err = store(x, named("Taken over"), &oauthprovider.Client{ClientID: discoveredID, DiscoveryID: &x.d.ID})
			wantCallError(t, err, 400, "invalid_client")
			if row := stored(x); *row.Name != "Discovered" {
				t.Errorf("%s: the client was changed", name)
			}
		}
	})
	t.Run("refused documents", func(t *testing.T) {
		t.Parallel()
		x := discover(t, nil)
		for name, change := range map[string]func(d *oauthprovider.ClientDocument){
			"back-channel logout":         func(d *oauthprovider.ClientDocument) { d.BackchannelLogoutURI = ptr(backchannel) },
			"back-channel logout setting": func(d *oauthprovider.ClientDocument) { d.BackchannelLogoutSessionRequired = ptr(false) },
			"shared secret":               func(d *oauthprovider.ClientDocument) { d.AuthMethod = ptr("client_secret_basic") },
			"no common grant": func(d *oauthprovider.ClientDocument) {
				d.GrantTypes = []string{"urn:ietf:params:oauth:grant-type:jwt-bearer"}
			},
			"keys at an address": func(d *oauthprovider.ClientDocument) {
				d.AuthMethod, d.KeysURI = ptr("private_key_jwt"), ptr("https://10.0.0.1/jwks")
			},
			"keys elsewhere": func(d *oauthprovider.ClientDocument) {
				d.AuthMethod, d.KeysURI = ptr("private_key_jwt"), ptr("https://keys.example.com/jwks")
			},
		} {
			if _, _, err := store(x, doc(change), nil); oauthprovider.ErrorCode(err) != "invalid_client_metadata" {
				t.Errorf("%s: error %v", name, err)
			}
		}
		// Grants the server does not have are ignored as long as one is left.
		c, _, err := store(x, doc(func(d *oauthprovider.ClientDocument) {
			d.GrantTypes = []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"}
		}), nil)
		if err != nil || !slices.Contains(c.GrantTypes, "authorization_code") {
			t.Errorf("client is %+v, %v", c, err)
		}
	})
	t.Run("database failures", func(t *testing.T) {
		t.Parallel()
		var database tap
		failure := errors.New("connection lost while storing a unique duplicate key")
		x := &discovered{d: &oauthprovider.ClientDiscovery{ID: "test-discovery", Matches: func(string) bool { return true }, Resolve: func(_ context.Context, _ string, c *oauthprovider.Client) (*oauthprovider.Client, error) {
			return c, nil
		}}}
		x.env = start(t, func(c *config) {
			c.Resources, c.Registration.Resources = []oauthprovider.ResourceConfig{{Identifier: api}}, []string{api}
			c.Extensions = []*oauthprovider.Extension{{Discoveries: []*oauthprovider.ClientDiscovery{x.d}}}
		}, options{noUser: true, server: database.use})
		calls := 0
		fail := func(statement string, err error) {
			calls = 0
			database.on(func(_ context.Context, s string) error {
				if s == statement {
					calls++
					return err
				}
				return nil
			})
		}
		for _, statement := range []string{"insert oauthClient", "insert oauthClientResource"} {
			fail(statement, failure)
			if _, _, err := store(x, named("x"), nil); !errors.Is(err, failure) || calls != 1 {
				t.Errorf("%s: error %v after %d calls", statement, err, calls)
			}
			database.on(nil)
			remove[oauthprovider.Client](t, x.env)
		}
		c, _, err := store(x, named("x"), nil)
		if err != nil {
			t.Fatal(err)
		}
		// Another unique column than the client id.
		fail("update oauthClient", db.ErrUnique)
		if _, _, err := store(x, named("y"), c); !errors.Is(err, db.ErrUnique) {
			t.Errorf("error %v", err)
		}
	})
	t.Run("link of another refresh", func(t *testing.T) {
		t.Parallel()
		var database tap
		x := discover(t, nil, func(c *config) {
			c.Resources, c.Registration.Resources = []oauthprovider.ResourceConfig{{Identifier: api}}, []string{api}
		})
		x.env = start(t, func(c *config) { *c = x.p.Config() }, options{noUser: true, server: database.use})
		c, _, err := store(x, named("Before"), nil)
		if err != nil {
			t.Fatal(err)
		}
		remove[oauthprovider.ClientResource](t, x.env)
		database.once("insert oauthClientResource", func() {
			if err := x.DB().Insert(t.Context(), &oauthprovider.ClientResource{ClientID: discoveredID, ResourceID: api}); err != nil {
				t.Error(err)
			}
		})
		if c, created, err := store(x, named("After"), c); err != nil || created || *c.Name != "After" {
			t.Errorf("client is %+v, %t, %v", c, created, err)
		}
		if n := count[oauthprovider.ClientResource](t, x.env); n != 1 {
			t.Errorf("%d links", n)
		}
	})
	t.Run("removed discovery", func(t *testing.T) {
		t.Parallel()
		x := discover(t, nil)
		x.stored(t, discoveredID, keysURL(discoveredID), func(c *oauthprovider.Client) { c.DiscoveryID = ptr("removed-discovery") })
		if c, err := x.p.Client(t.Context(), discoveredID); c != nil || err != nil {
			t.Errorf("client is %+v, %v", c, err)
		}
		wantQuery(t, x.open(t, x.user, &oauthprovider.ClientInfo{ClientID: discoveredID}, nil), params{"error": "invalid_client"})
	})
}

// TestDiscovery finds clients during an authorization request.
func TestDiscovery(t *testing.T) {
	t.Parallel()
	resolved := 0
	x := discover(t, func(d *oauthprovider.ClientDiscovery) {}, func(c *config) { c.TrustedClients = []string{discoveredID} })
	x.d.Resolve = func(ctx context.Context, id string, existing *oauthprovider.Client) (*oauthprovider.Client, error) {
		resolved++
		if id != discoveredID {
			return nil, nil
		}
		if existing != nil {
			return existing, nil
		}
		c, _, err := x.p.RegisterDiscovered(ctx, oauthprovider.DiscoveredClient{Discovery: x.d, Document: &oauthprovider.ClientDocument{ClientID: id, ClientMetadata: oauthprovider.ClientMetadata{RedirectURIs: []string{callback}}}})
		return c, err
	}
	info := &oauthprovider.ClientInfo{ClientID: discoveredID}
	for range 2 {
		before := resolved
		u := wantPage(t, x.open(t, x.user, info, nil), "/consent")
		u = wantPage(t, result(t, x.user.Post(t, "/oauth2/consent", object{"accept": true, "oauth_query": u.RawQuery})), callback)
		decodeTokens(t, x.token(t, info, exchange(u.Query().Get("code"))))
		remove[oauthprovider.Consent](t, x.env)
		// Although it is a trusted client, the discovery stays in charge.
		if resolved == before {
			t.Error("the discovery was not asked")
		}
	}
	wantQuery(t, x.open(t, x.user, &oauthprovider.ClientInfo{ClientID: "https://client.example.com/other.json"}, nil), params{"error": "invalid_client"})
	wantQuery(t, x.open(t, x.user, &oauthprovider.ClientInfo{ClientID: "not-a-url"}, nil), params{"error": "invalid_client"})
}

func TestSchema(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{noUser: true})
	table := func(key string) *db.Table {
		for _, tb := range e.DB().Schema() {
			if tb.Key == key {
				return tb
			}
		}
		t.Fatalf("no table %s", key)
		return nil
	}
	column := func(key, name string) *db.Column {
		c := table(key).Column(name)
		if c == nil {
			t.Fatalf("no column %s.%s", key, name)
		}
		return c
	}
	indexed := func(key string, columns ...string) (found, unique bool) {
		for _, i := range table(key).Indexes {
			if slices.Equal(i.Columns, columns) {
				return true, i.Unique
			}
		}
		return false, false
	}
	for key, columns := range map[string][]string{
		"oauthClient": {"userId"}, "oauthClientResource": {"clientId", "resourceId"}, "oauthConsent": {"clientId", "userId"},
		"oauthRefreshToken": {"clientId", "sessionId", "userId", "authorizationCodeId"}, "oauthAccessToken": {"clientId", "sessionId", "userId", "refreshId", "authorizationCodeId"},
	} {
		for _, name := range columns {
			if c := column(key, name); !c.Index && !c.Unique {
				if ok, _ := indexed(key, name); !ok {
					t.Errorf("%s.%s has no index", key, name)
				}
			}
		}
	}
	if ok, unique := indexed("oauthClientResource", "clientId", "resourceId"); !ok || !unique {
		t.Error("a client can be linked twice to a resource")
	}
	for _, name := range []string{"identifier", "name", "accessTokenTtl", "refreshTokenTtl", "signingAlgorithm", "signingKeyId", "allowedScopes", "customClaims", "dpopBoundAccessTokensRequired", "disabled", "policyVersion", "metadata"} {
		column("oauthResource", name)
	}
	for _, name := range []string{"confirmation", "rotatedAt", "rotationReplayResponse", "rotationReplayExpiresAt"} {
		column("oauthRefreshToken", name)
	}
	column("oauthAccessToken", "confirmation")
	column("oauthClient", "dpopBoundAccessTokens")
	column("oauthClient", "clientCredentialsScopes")
	if c := column("oauthResource", "identifier"); !c.Unique || c.Nullable {
		t.Error("identifiers are not unique")
	}
}
