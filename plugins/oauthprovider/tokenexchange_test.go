package oauthprovider_test

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const (
	tools    = "https://tools.example.com" // the API that gets the token of the user
	archive  = "https://archive.example.com"
	provenBy = "example_attest" // an authentication method that proves a confirmation
)

// traders is a server with token exchange. The agent signs the user in, and the clients
// of APIs exchange its tokens.
type traders struct {
	*env
	agent  *oauthprovider.ClientInfo
	proven *oauthprovider.Confirmation // by clients with the method provenBy
	asked  betterauthtest.Recorder[oauthprovider.Exchange]
}

type exchangeConfig = oauthprovider.TokenExchangeConfig

func trade(t *testing.T, x exchangeConfig, change func(c *config), opts ...options) *traders {
	t.Helper()
	w := &traders{}
	var o options
	if len(opts) > 0 {
		o = opts[0]
	}
	if x.Allow == nil {
		x.Allow = func(ctx context.Context, e oauthprovider.Exchange) (bool, error) { return true, w.asked.Record(ctx, e) }
	}
	o.plugins = append(o.plugins, oauthprovider.NewTokenExchange(x))
	w.env = start(t, func(c *config) {
		withScopes("read", "write")(c)
		c.Resources = []oauthprovider.ResourceConfig{{Identifier: tools, AccessTokenExpiresIn: time.Minute}, {Identifier: api}, {Identifier: archive}}
		c.Extensions = append(c.Extensions, &oauthprovider.Extension{
			ClientAuth: map[string]oauthprovider.ClientAuthenticator{provenBy: {
				AssertionTypes: []string{"urn:example:attest"},
				Authenticate: func(_ context.Context, a oauthprovider.Assertion) (*oauthprovider.AssertedClient, error) {
					return &oauthprovider.AssertedClient{ClientID: a.ClientID, Confirmation: w.proven}, nil
				},
			}},
			// A token of the client itself that is bound to what it has proven.
			Grants: map[string]oauthprovider.GrantHandler{ownGrant: func(ctx context.Context, g *oauthprovider.Grant) (oauthprovider.TokenResponse, error) {
				c, err := g.AuthenticateClient(ctx, oauthprovider.ClientAuthOptions{})
				if err != nil {
					return oauthprovider.TokenResponse{}, err
				}
				return g.Issue(ctx, oauthprovider.Issue{Client: c.Client, Scopes: []string{"read"}, Resources: []string{api}, Confirmation: c.Confirmation})
			}},
		})
		if change != nil {
			change(c)
		}
	}, o)
	w.agent = w.client(t, linked(tools))
	return w
}

// server is the client of an API, which can also get tokens for itself.
func server(resources ...string) func(in *clientInput) {
	return func(in *clientInput) {
		in.GrantTypes = []string{oauthprovider.GrantTokenExchange, oauth.GrantClientCredentials}
		in.RedirectURIs, in.Scope, in.MachineScopes = nil, ptr("read write"), []string{"read"}
		linked(resources...)(in)
	}
}

// app signs users in and exchanges its own tokens.
func app(resources ...string) func(in *clientInput) {
	return func(in *clientInput) {
		in.GrantTypes, in.Scope = []string{oauth.GrantAuthorizationCode, oauthprovider.GrantTokenExchange, ownGrant}, ptr("openid read write")
		linked(resources...)(in)
	}
}

// userToken signs a user in to a client. The token is for tools unless change has another
// resource, or none.
func (w *traders) userToken(t *testing.T, c *oauthprovider.ClientInfo, b browser, change params, opts ...betterauthtest.RequestOption) *tokens {
	t.Helper()
	q := params{"scope": "openid read", "resource": tools}
	maps.Copy(q, change)
	f := exchange(target(t, b.Open(t, authorizePath(c, q))).Query().Get("code"))
	if v, ok := change["redirect_uri"]; ok {
		f["redirect_uri"] = v
	}
	maps.Copy(f, attestedBy(c))
	return decodeTokens(t, w.token(t, credentialsOf(c), f, opts...))
}

func (w *traders) subject(t *testing.T) string {
	t.Helper()
	return w.userToken(t, w.agent, w.user, nil).AccessToken
}

func attestedBy(c *oauthprovider.ClientInfo) form {
	if text(c.AuthMethod) != provenBy {
		return nil
	}
	return form{"client_id": c.ClientID, "client_assertion_type": "urn:example:attest", "client_assertion": "x"}
}

func credentialsOf(c *oauthprovider.ClientInfo) *oauthprovider.ClientInfo {
	if attestedBy(c) != nil {
		return nil
	}
	return c
}

func (w *traders) swap(t *testing.T, c *oauthprovider.ClientInfo, token string, change form, opts ...betterauthtest.RequestOption) reply {
	t.Helper()
	f := form{
		"grant_type": oauthprovider.GrantTokenExchange, "subject_token": token, "subject_token_type": oauthprovider.TokenTypeAccessToken, "resource": api,
	}
	maps.Copy(f, attestedBy(c))
	maps.Copy(f, change)
	return w.token(t, credentialsOf(c), f, opts...)
}

// actor returns the parameters for a token of the client itself.
func (w *traders) actor(t *testing.T, c *oauthprovider.ClientInfo, opts ...betterauthtest.RequestOption) form {
	t.Helper()
	f := form{"grant_type": oauth.GrantClientCredentials, "scope": "read", "resource": api}
	return actorToken(decodeTokens(t, w.token(t, c, f, opts...)).AccessToken)
}

func actorToken(token string) form {
	return form{"actor_token": token, "actor_token_type": oauthprovider.TokenTypeAccessToken}
}

func with(forms ...form) form {
	out := form{}
	for _, f := range forms {
		maps.Copy(out, f)
	}
	return out
}

func TestTokenExchange(t *testing.T) {
	t.Parallel()
	w := trade(t, exchangeConfig{}, nil)
	c := w.client(t, server(tools, api))
	inBody := w.client(t, server(tools, api), inForm)
	subject := w.subject(t)

	t.Run("token for another API", func(t *testing.T) {
		got := decodeTokens(t, w.swap(t, c, subject, nil))
		if got.Extra["issued_token_type"] != oauthprovider.TokenTypeAccessToken || got.TokenType != "Bearer" || got.Scope != "read" || got.RefreshToken != "" || got.IDToken != "" {
			t.Errorf("got %+v", got)
		}
		before, after := claimsOf(t, subject), claimsOf(t, got.AccessToken)
		contains(t, after, object{"sub": before["sub"], "sid": before["sid"], "aud": api, "client_id": c.ClientID})
		if _, ok := after["act"]; ok || after["sid"] == nil || after["exp"].(float64) > before["exp"].(float64) {
			t.Errorf("exchanged %v for %v", before, after)
		}
		e := w.asked.Last(t)
		if e.Client.ClientID != c.ClientID || e.User.ID != before["sub"] || !e.Subject.Active() || !same(audience(e.Subject), []string{tools, w.BaseURL + "/oauth2/userinfo"}) ||
			!same(e.Resources, []string{api}) || !same(e.Scopes, []string{"read"}) || e.Actor != nil || e.Act != nil || e.ReferenceID != "" {
			t.Errorf("asked about %+v", e)
		}
	})
	t.Run("discovery", func(t *testing.T) {
		if _, doc := w.documents(t); !slices.Contains(texts(doc["grant_types_supported"]), oauthprovider.GrantTokenExchange) {
			t.Errorf("grant types are %v", doc["grant_types_supported"])
		}
	})
	t.Run("scopes", func(t *testing.T) {
		both := w.userToken(t, w.agent, w.user, params{"scope": "openid read write offline_access"}).AccessToken
		reader := w.client(t, server(tools, api), func(in *clientInput) { in.Scope, in.MachineScopes = ptr("read"), nil })
		for name, tc := range map[string]struct {
			c           *oauthprovider.ClientInfo
			token       string
			scope, want string
		}{
			"all":                  {c, both, "-", "read write"},
			"those of the client":  {reader, both, "-", "read"},
			"repeated":             {c, subject, "read read", "read"},
			"blank counts as none": {c, subject, " ", "read"},
		} {
			got := decodeTokens(t, w.swap(t, tc.c, tc.token, form{"scope": tc.scope}))
			if got.Scope != tc.want || claimsOf(t, got.AccessToken)["scope"] != tc.want {
				t.Errorf("%s: got %+v", name, got)
			}
		}
		wantError(t, w.swap(t, reader, both, form{"scope": "read write"}), 400, "invalid_scope", "client does not allow scope write")
	})
	t.Run("targets", func(t *testing.T) {
		all := w.client(t, server(tools, api, archive))
		for name, tc := range map[string]struct {
			f    form
			want []string
		}{
			"several resources":     {form{"resource": api + "|" + archive}, []string{api, archive}},
			"audience":              {form{"resource": "-", "audience": api}, []string{api}},
			"resource and audience": {form{"audience": archive + "|" + api}, []string{api, archive}},
		} {
			if got := claimsOf(t, decodeTokens(t, w.swap(t, all, subject, tc.f)).AccessToken); !slices.Equal(audience(got), tc.want) {
				t.Errorf("%s: aud is %v", name, got["aud"])
			}
		}
	})
	t.Run("values that only Go can send", func(t *testing.T) {
		call := func(audience any) error {
			_, err := w.p.API.Token.Call(t.Context(), oauthprovider.TokenInput{
				GrantType: oauthprovider.GrantTokenExchange, ClientCredentials: oauthprovider.ClientCredentials{ClientID: &inBody.ClientID, ClientSecret: &inBody.Secret},
				Extra: map[string]any{"subject_token": subject, "subject_token_type": oauthprovider.TokenTypeAccessToken, "audience": audience},
			})
			return err
		}
		for _, audience := range []any{"", []any{""}, []any{map[string]any{}}, 5.0} {
			wantCallError(t, call(audience), 400, "invalid_target")
		}
		for _, audience := range []any{nil, []any{}, []any{nil}} {
			wantCallError(t, call(audience), 400, "invalid_request")
		}
		if err := call([]any{api, nil}); err != nil {
			t.Error(err)
		}
	})

	w.asked.Reset()
	stranger, unregistered := w.client(t, server(api)), w.client(t, server(tools, api), func(in *clientInput) { in.GrantTypes = in.GrantTypes[1:] })
	careful := w.client(t, server(tools, api), needsConsent)
	machineToken := w.actor(t, w.client(t, machine("read"), linked(tools, api)), nil...)["actor_token"]
	wrongSecret := *c
	wrongSecret.Secret = "wrong"
	parts := strings.Split(subject, ".")
	key := newSigner(t, "foreign")
	foreign := key.signed(t, headerOf(t, subject), c.ClientID, tools, claimsOf(t, subject))
	userInfo := form{"audience": w.BaseURL + "/oauth2/userinfo"}
	const invalid = "subject_token is invalid"
	for name, tc := range map[string]struct {
		c                 *oauthprovider.ClientInfo
		change            form
		code, description string
	}{
		"no token":                        {c, form{"subject_token": "-"}, "invalid_request", "subject_token is required"},
		"unknown kind":                    {c, form{"subject_token_type": "urn:ietf:params:oauth:token-type:id_token"}, "invalid_request", "subject_token_type must be " + oauthprovider.TokenTypeAccessToken},
		"kind of actor without an actor":  {c, form{"actor_token_type": oauthprovider.TokenTypeAccessToken}, "invalid_request", "actor_token and actor_token_type must be sent together"},
		"asks for another kind":           {c, form{"requested_token_type": "urn:ietf:params:oauth:token-type:jwt"}, "invalid_request", "requested_token_type is not supported"},
		"no target":                       {c, form{"resource": "-"}, "invalid_request", "resource or audience is required"},
		"UserInfo endpoint":               {c, userInfo, "invalid_target", "each resource or audience must be a registered resource"},
		"wrong secret goes before":        {&wrongSecret, userInfo, "invalid_client", ""},
		"unknown audience":                {c, form{"audience": "https://unknown.example.com"}, "invalid_target", ""},
		"unknown resource":                {c, form{"resource": "https://unknown.example.com"}, "invalid_target", ""},
		"resource of others":              {c, form{"resource": archive}, "invalid_target", ""},
		"client without the grant":        {unregistered, nil, "unauthorized_client", ""},
		"client that never got the token": {stranger, nil, "invalid_request", invalid},
		"wider scope":                     {c, form{"scope": "write"}, "invalid_scope", "scope write is not available through token exchange"},
		"scope of a sign-in":              {c, form{"scope": "openid"}, "invalid_scope", "scope openid is not available through token exchange"},
		"no consent":                      {careful, nil, "invalid_request", "the user has not consented to this client for this exchange"},
		"signature of nobody":             {c, form{"subject_token": parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2]))}, "invalid_request", invalid},
		"signature of somebody else":      {c, form{"subject_token": foreign}, "invalid_request", invalid},
		"garbage":                         {c, form{"subject_token": "garbage"}, "invalid_request", invalid},
		"token without a user":            {c, form{"subject_token": machineToken}, "invalid_request", "subject_token does not represent a user"},
	} {
		t.Run(name, func(t *testing.T) {
			status := 400
			if tc.code == "invalid_client" {
				status = 401
			}
			wantError(t, w.swap(t, tc.c, subject, tc.change), status, tc.code, tc.description)
		})
	}
	if n := w.asked.Len(); n > 0 {
		t.Errorf("Allow was called %d times for requests that are wrong", n)
	}
}

// TestExchangeOwnToken has an app that exchanges its own token for no resource, which is
// opaque. The databases store its parts in different ways.
func TestExchangeOwnToken(t *testing.T) {
	t.Parallel()
	for _, on := range []betterauthtest.Database{betterauthtest.Memory, betterauthtest.SQLite, betterauthtest.Postgres, betterauthtest.MySQL, betterauthtest.MongoDB} {
		t.Run(string(on), func(t *testing.T) {
			t.Parallel()
			w := trade(t, exchangeConfig{}, referring(ptr("team")), options{on: on})
			c := w.client(t, app(api))
			subject := w.userToken(t, c, w.user, params{"resource": "-"}).AccessToken
			if isJWT(subject) {
				t.Fatal("the token is a JWT")
			}
			token := decodeTokens(t, w.swap(t, c, subject, nil)).AccessToken
			contains(t, w.introspect(t, c, token), object{"active": true, "client_id": c.ClientID, "aud": api, "scope": "read", "reference_id": "team", "team": "team"})

			// An empty reference is none.
			patch[oauthprovider.AccessToken](t, w.env, db.Patch{"referenceId": ""}, db.Eq("clientId", c.ClientID))
			if claims := claimsOf(t, decodeTokens(t, w.swap(t, c, subject, nil)).AccessToken); claims["reference_id"] != nil || w.asked.Last(t).ReferenceID != "" {
				t.Errorf("exchanged for %v", claims)
			}
			w.post(t, "/oauth2/revoke", c, form{"token": subject}).Want(t, 200)
			wantError(t, w.swap(t, c, subject, nil), 400, "invalid_request", "subject_token is invalid")
		})
	}
}

// referring gives all consents and tokens the reference, which no claim can replace.
func referring(reference *string) func(c *config) {
	return func(c *config) {
		c.PostLogin.Reference = func(context.Context, oauthprovider.Interaction) (string, error) { return *reference, nil }
		c.AccessTokenClaims = func(_ context.Context, in oauthprovider.ClaimsInput) (map[string]any, error) {
			if in.ReferenceID == "" {
				return map[string]any{"reference_id": "forged"}, nil
			}
			return map[string]any{"team": in.ReferenceID, "reference_id": "forged"}, nil
		}
	}
}

// TestExchangeWithoutJWT has opaque tokens on both sides.
func TestExchangeWithoutJWT(t *testing.T) {
	t.Parallel()
	w := trade(t, exchangeConfig{}, func(c *config) { c.OpaqueTokens = true })
	c := w.client(t, server(tools, api))
	subject := w.subject(t)
	got := decodeTokens(t, w.swap(t, c, subject, nil))
	if isJWT(subject) || isJWT(got.AccessToken) || got.TokenType != "Bearer" || got.Scope != "read" {
		t.Errorf("exchanged %s for %+v", subject, got)
	}
	before, after := w.introspect(t, w.agent, subject), w.introspect(t, c, got.AccessToken)
	contains(t, after, object{"active": true, "sub": before["sub"], "client_id": c.ClientID, "aud": api})
	if after["exp"].(float64) > before["exp"].(float64) {
		t.Errorf("%v ends after %v", after["exp"], before["exp"])
	}
}

func TestExchangeEnds(t *testing.T) {
	t.Parallel()
	t.Run("with the session", func(t *testing.T) {
		t.Parallel()
		w := trade(t, exchangeConfig{}, nil)
		c := w.client(t, server(tools, api))
		subject := w.subject(t)
		token := decodeTokens(t, w.swap(t, c, subject, nil)).AccessToken
		w.user.Post(t, "/sign-out", nil).Want(t, 200)
		inactive(t, w.introspect(t, c, token))
		wantError(t, w.swap(t, c, subject, nil), 400, "invalid_request", "subject_token is invalid")
	})
	t.Run("while the application thinks", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			w := trade(t, exchangeConfig{Allow: func(context.Context, oauthprovider.Exchange) (bool, error) {
				time.Sleep(time.Minute + time.Second)
				return true, nil
			}}, nil)
			wantError(t, w.swap(t, w.client(t, server(tools, api)), w.subject(t), nil), 400, "invalid_request", "the token this grant derives from has expired")
		})
	})
	t.Run("with the actor", func(t *testing.T) {
		t.Parallel()
		w := trade(t, exchangeConfig{}, func(c *config) { c.Lifetimes.MachineToken = 20 * time.Second })
		c := w.client(t, server(tools, api))
		if got := decodeTokens(t, w.swap(t, c, w.subject(t), w.actor(t, c))); got.ExpiresIn > 20 {
			t.Errorf("the token lives for %d seconds", got.ExpiresIn)
		}
	})
}

// brokenKeys is a store of keys that can fail.
type brokenKeys struct {
	keys []jwt.Key
	err  error
}

func (s *brokenKeys) Keys(context.Context) ([]jwt.Key, error) { return s.keys, s.err }

func (s *brokenKeys) CreateKey(_ context.Context, k *jwt.Key) error {
	k.ID = "key"
	s.keys = append(s.keys, *k)
	return nil
}

// TestExchangeFailure checks that a client does not throw away a token which the server
// could not check.
func TestExchangeFailure(t *testing.T) {
	t.Parallel()
	database, keys := &tap{}, &brokenKeys{}
	w := trade(t, exchangeConfig{}, nil, options{server: database.use, jwt: jwt.Config{Keys: jwt.Keys{Store: keys}}})
	c := w.client(t, server(tools, api))
	subject := w.subject(t)
	decodeTokens(t, w.swap(t, c, subject, nil))
	fails := func() {
		t.Helper()
		if r := w.swap(t, c, subject, nil).Want(t, 500); strings.Contains(string(r.Body), errStore.Error()) {
			t.Errorf("answered with %s", r.Body)
		}
	}
	keys.err = errStore
	fails()
	keys.err = nil
	database.on(func(_ context.Context, statement string) error {
		if statement == "select oauthClientResource" {
			return errStore
		}
		return nil
	})
	fails()
}

func TestExchangeDetails(t *testing.T) {
	t.Parallel()
	w := trade(t, exchangeConfig{}, func(c *config) {
		c.AccessTokenClaims = func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
			return map[string]any{"authorization_details": []any{map[string]any{"type": "payment"}}}, nil
		}
	})
	wantError(t, w.swap(t, w.client(t, server(tools, api)), w.subject(t), nil), 400, "invalid_request", "subject_token must not carry authorization_details")
}

// TestExchangeConsent covers clients that need the consent of the user.
func TestExchangeConsent(t *testing.T) {
	t.Parallel()
	const refused = "the user has not consented to this client for this exchange"
	for _, on := range []betterauthtest.Database{betterauthtest.Memory, betterauthtest.SQLite, betterauthtest.Postgres, betterauthtest.MySQL, betterauthtest.MongoDB} {
		t.Run(string(on), func(t *testing.T) {
			t.Parallel()
			reference := ""
			w := trade(t, exchangeConfig{}, referring(&reference), options{on: on})
			c := w.client(t, server(tools, api), needsConsent)
			grant := func(reference *string, resources ...string) {
				t.Helper()
				if err := w.DB().Insert(t.Context(), &oauthprovider.Consent{
					ClientID: c.ClientID, UserID: ptr(w.userID(t)), ReferenceID: reference, Scopes: []string{"read"}, Resources: resources, CreatedAt: time.Now(), UpdatedAt: time.Now(),
				}); err != nil {
					t.Fatal(err)
				}
			}
			plain := w.subject(t)
			reference = "one"
			subject := w.subject(t)
			reference = "two" // what the user has chosen since then

			grant(ptr("two"), tools, api)
			wantError(t, w.swap(t, c, subject, nil), 400, "invalid_request", refused)
			wantError(t, w.swap(t, c, plain, nil), 400, "invalid_request", refused)
			grant(ptr("one"), tools)
			wantError(t, w.swap(t, c, subject, nil), 400, "invalid_request", refused) // not for the target
			grant(ptr("one"), api)
			contains(t, claimsOf(t, decodeTokens(t, w.swap(t, c, subject, nil)).AccessToken), object{"reference_id": "one", "team": "one"})
			if got := w.asked.Last(t).ReferenceID; got != "one" {
				t.Errorf("asked about %q", got)
			}
			wantError(t, w.swap(t, c, plain, nil), 400, "invalid_request", refused)
			grant(ptr(""), api)
			if claims := claimsOf(t, decodeTokens(t, w.swap(t, c, plain, nil)).AccessToken); claims["reference_id"] != nil {
				t.Errorf("exchanged for %v", claims)
			}
		})
	}
	t.Run("withdrawn meanwhile", func(t *testing.T) {
		t.Parallel()
		database := &tap{}
		w := trade(t, exchangeConfig{}, func(c *config) { c.OpaqueTokens = true }, options{server: database.use})
		c := w.client(t, server(tools, api), needsConsent)
		consent := &oauthprovider.Consent{ClientID: c.ClientID, UserID: ptr(w.userID(t)), Scopes: []string{"read"}, Resources: []string{api}, CreatedAt: time.Now(), UpdatedAt: time.Now()}
		if err := w.DB().Insert(t.Context(), consent); err != nil {
			t.Fatal(err)
		}
		subject := w.subject(t)
		database.once("insert oauthAccessToken", func() {
			w.user.Post(t, "/oauth2/delete-consent", map[string]any{"id": consent.ID}).Want(t, 200)
		})
		wantError(t, w.swap(t, c, subject, nil), 400, "invalid_request", refused)
		if n := count[oauthprovider.AccessToken](t, w.env, db.Eq("clientId", c.ClientID)); n != 0 {
			t.Errorf("%d tokens are left", n)
		}
	})
}

func TestExchangePolicy(t *testing.T) {
	t.Parallel()
	var problem error
	w := trade(t, exchangeConfig{Allow: func(_ context.Context, e oauthprovider.Exchange) (bool, error) {
		return e.Actor != nil, problem // only with an actor
	}}, nil)
	c := w.client(t, server(tools, api))
	subject := w.subject(t)
	wantError(t, w.swap(t, c, subject, nil), 400, "invalid_request", "token exchange denied by policy")
	decodeTokens(t, w.swap(t, c, subject, w.actor(t, c)))
	problem = oauthprovider.Error(http.StatusForbidden, "access_denied", "not today")
	wantError(t, w.swap(t, c, subject, nil), 403, "access_denied", "not today")
	problem = errStore
	w.swap(t, c, subject, nil).Want(t, 500)
}

// TestExchangeActors covers who acts for the user.
func TestExchangeActors(t *testing.T) {
	t.Parallel()
	for _, opaque := range []bool{false, true} {
		t.Run(map[bool]string{false: "JWT", true: "opaque"}[opaque], func(t *testing.T) {
			t.Parallel()
			forged := false
			w := trade(t, exchangeConfig{MaxActors: 2, ActorClaims: func(_ context.Context, e oauthprovider.Exchange) (map[string]any, error) {
				if !forged {
					return nil, nil
				}
				// Neither have the changes any effect, nor the names that the server owns.
				e.Act.Subject, e.Act.Extra = "forged", map[string]any{"x": "y"}
				if e.Act.Actor != nil {
					e.Act.Actor.Subject = "forged"
				}
				e.Scopes[0], e.User.ID, e.Actor.Subject, e.Actor.Token["exp"] = "write", "forged", "forged", 9e9
				return map[string]any{"sub": "forged", "iss": "https://evil.example.com", "act": map[string]any{"sub": "forged"}, "sub_profile": "user", "level": "high"}, nil
			}}, func(c *config) {
				c.OpaqueTokens = opaque
				c.AccessTokenClaims = func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
					return map[string]any{"act": map[string]any{"sub": "forged"}}, nil
				}
			})
			first, second, third := w.client(t, server(tools, api)), w.client(t, server(api, archive)), w.client(t, server(api, archive, tools))
			actorOf := func(c *oauthprovider.ClientInfo, token string) string {
				t.Helper()
				in := w.introspect(t, c, token)
				if !opaque {
					if act := claimsOf(t, token)["act"]; fmt.Sprint(act) != fmt.Sprint(in["act"]) {
						t.Errorf("the token has the actor %v, and introspection %v", act, in["act"])
					}
				}
				if in["act"] == nil {
					return ""
				}
				return fmt.Sprint(in["act"])
			}
			service := func(c *oauthprovider.ClientInfo, more string) string {
				return fmt.Sprintf("map[%ssub:%s sub_profile:service]", more, c.ClientID)
			}
			subject := w.subject(t)
			if got := actorOf(w.agent, subject) + actorOf(first, decodeTokens(t, w.swap(t, first, subject, nil)).AccessToken); got != "" {
				t.Errorf("actor %s from nowhere", got)
			}
			one := decodeTokens(t, w.swap(t, first, subject, w.actor(t, first))).AccessToken
			if got := actorOf(first, one); got != service(first, "") {
				t.Errorf("actor is %s", got)
			}
			e := w.asked.Last(t)
			if e.Actor.Subject != first.ClientID || e.Actor.User != nil || e.Actor.Token.Text("client_id") != first.ClientID || e.Act.Subject != first.ClientID || e.Act.Kind != oauthprovider.ActorService {
				t.Errorf("asked about %+v, acting %+v", e.Actor, e.Act)
			}
			two := decodeTokens(t, w.swap(t, second, one, with(w.actor(t, second), form{"resource": archive}))).AccessToken
			if got := actorOf(second, two); got != service(second, "act:"+service(first, "")+" ") {
				t.Errorf("actor is %s", got)
			}
			// Without a new one the actor stays.
			kept := decodeTokens(t, w.swap(t, second, one, form{"resource": archive})).AccessToken
			if got := actorOf(second, kept); got != service(first, "") {
				t.Errorf("actor is %s", got)
			}
			wantError(t, w.swap(t, third, two, w.actor(t, third)), 400, "invalid_request", "delegation exceeds the maximum depth")
			wantError(t, w.swap(t, first, subject, actorToken(one)), 400, "invalid_request", "actor_token must not be a delegated token")

			forged = true
			token := decodeTokens(t, w.swap(t, second, one, with(w.actor(t, second), form{"resource": archive}))).AccessToken
			if got := actorOf(second, token); got != fmt.Sprintf("map[act:%s level:high sub:%s sub_profile:service]", service(first, ""), second.ClientID) {
				t.Errorf("actor is %s", got)
			}
			contains(t, w.introspect(t, second, token), object{"scope": "read", "sub": w.userID(t)})
			if e := w.asked.Last(t); e.User.ID != w.userID(t) || e.Scopes[0] != "read" {
				t.Errorf("asked about %+v", e)
			}
		})
	}
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		w := trade(t, exchangeConfig{}, nil)
		c, other, service := w.client(t, server(tools, api)), w.client(t, server(tools, api)), w.client(t, app(tools, api))
		subject, own := w.subject(t), w.actor(t, c)
		for name, tc := range map[string]struct {
			c           *oauthprovider.ClientInfo
			f           form
			description string
		}{
			"token without its kind":  {c, form{"actor_token": own["actor_token"]}, "actor_token and actor_token_type must be sent together"},
			"another kind":            {c, with(own, form{"actor_token_type": "urn:ietf:params:oauth:token-type:id_token"}), "actor_token_type must be " + oauthprovider.TokenTypeAccessToken},
			"token of another client": {c, w.actor(t, other), "actor_token is invalid"},
			"garbage":                 {c, actorToken("garbage"), "actor_token is invalid"},
			"the user himself":        {service, actorToken(w.userToken(t, service, w.user, nil).AccessToken), "actor_token must not represent the subject token's user"},
		} {
			t.Run(name, func(t *testing.T) {
				wantError(t, w.swap(t, tc.c, subject, tc.f), 400, "invalid_request", tc.description)
			})
		}
	})
	t.Run("none allowed", func(t *testing.T) {
		t.Parallel()
		w := trade(t, exchangeConfig{MaxActors: -1}, nil)
		c := w.client(t, server(tools, api))
		wantError(t, w.swap(t, c, w.subject(t), w.actor(t, c)), 400, "invalid_request", "delegation exceeds the maximum depth")
		decodeTokens(t, w.swap(t, c, w.subject(t), nil))
	})
	t.Run("client with the id of a user", func(t *testing.T) {
		t.Parallel()
		id := ""
		w := trade(t, exchangeConfig{}, func(c *config) {
			c.GenerateClientID = func(context.Context) (string, error) { return id, nil }
		})
		id = w.userID(t)
		c := w.client(t, server(tools, api))
		id = ""
		wantError(t, w.swap(t, c, w.subject(t), w.actor(t, c)), 400, "invalid_request", "actor_token is invalid")
	})
	t.Run("ids are numbers", func(t *testing.T) {
		t.Parallel()
		w := trade(t, exchangeConfig{}, nil, options{on: betterauthtest.SQLite, server: func(c *betterauth.Config) { c.Advanced.IDs = db.SerialIDs }})
		c := w.client(t, server(tools, api))
		claims := claimsOf(t, decodeTokens(t, w.swap(t, c, w.subject(t), w.actor(t, c))).AccessToken)
		if act, _ := claims["act"].(object); act["sub"] != c.ClientID || claims["sub"] != w.userID(t) {
			t.Errorf("exchanged for %v", claims)
		}
	})
}

// TestExchangeMayAct covers the claim may_act of the subject token.
func TestExchangeMayAct(t *testing.T) {
	t.Parallel()
	var allowed any
	const issuer = "https://id.example.com"
	w := trade(t, exchangeConfig{}, func(c *config) {
		c.AccessTokenClaims = func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
			if allowed == nil {
				return nil, nil
			}
			return map[string]any{"may_act": allowed}, nil
		}
	}, options{jwt: jwt.Config{Issuer: issuer + "/"}})
	c, another := w.client(t, server(tools, api)), w.client(t, server(tools, api))
	own, theirs := w.actor(t, c), w.actor(t, another)
	const denied, nobody = "the actor is not permitted by the subject token's may_act", "the subject token's may_act names no actor"
	for name, tc := range map[string]struct {
		allowed any
		want    string
	}{
		"every member matches":         {object{"sub": c.ClientID, "sub_profile": "service", "client_id": c.ClientID, "iss": issuer}, ""},
		"issuer as it is configured":   {object{"client_id": c.ClientID, "iss": issuer + "/"}, ""},
		"somebody else":                {object{"sub": "someone-else"}, denied},
		"another issuer":               {object{"sub": c.ClientID, "iss": "https://other.example.com"}, denied},
		"a member that nobody knows":   {object{"sub": c.ClientID, "email": "ada@example.com"}, denied},
		"a user":                       {object{"sub": c.ClientID, "sub_profile": "user"}, denied},
		"no object":                    {c.ClientID, denied},
		"a member of the wrong type":   {object{"sub": c.ClientID, "client_id": 5}, denied},
		"empty":                        {object{}, nobody},
		"only a kind":                  {object{"sub_profile": "service"}, nobody},
		"only an issuer":               {object{"iss": issuer}, nobody},
		"nothing where a subject goes": {object{"sub": nil, "sub_profile": "service"}, nobody},
	} {
		allowed = tc.allowed
		r := w.swap(t, c, w.subject(t), own)
		if tc.want != "" {
			wantError(t, r, 400, "invalid_request", tc.want)
			continue
		}
		claims := claimsOf(t, decodeTokens(t, r).AccessToken)
		if act, _ := claims["act"].(object); act["sub"] != c.ClientID || claims["iss"] != issuer {
			t.Errorf("%s: exchanged for %v", name, claims)
		}
	}
	allowed = object{"client_id": c.ClientID, "sub_profile": "service"}
	subject := w.subject(t)
	decodeTokens(t, w.swap(t, c, subject, own))
	wantError(t, w.swap(t, another, subject, theirs), 400, "invalid_request", denied)
	wantError(t, w.swap(t, c, subject, nil), 400, "invalid_request", denied)
}

// TestExchangeProof covers tokens that are bound to a DPoP key.
func TestExchangeProof(t *testing.T) {
	t.Parallel()
	const missing, wrong = "DPoP proof header is required", "DPoP proof key does not match the bound token"
	w := trade(t, exchangeConfig{}, nil)
	c, own := w.client(t, server(tools, api)), w.client(t, app(tools, api))
	key, another := newProofKey(t), newProofKey(t)

	confirmed(t, decodeTokens(t, w.swap(t, c, w.subject(t), nil, key.forToken(t, w.env))), key)

	// The key of a token that was sent to an API belongs to somebody else.
	theirs := w.userToken(t, w.agent, w.user, nil, key.forToken(t, w.env)).AccessToken
	if got := decodeTokens(t, w.swap(t, c, theirs, nil)); got.TokenType != "Bearer" || claimsOf(t, got.AccessToken)["cnf"] != nil {
		t.Errorf("got %+v", got)
	}
	confirmed(t, decodeTokens(t, w.swap(t, c, theirs, nil, another.forToken(t, w.env))), another)

	for name, resource := range map[string]string{"JWT": tools, "opaque": "-"} {
		t.Run(name, func(t *testing.T) {
			subject := w.userToken(t, own, w.user, params{"resource": resource}, key.forToken(t, w.env)).AccessToken
			w.asked.Reset()
			wantError(t, w.swap(t, own, subject, nil), 400, "invalid_dpop_proof", missing)
			wantError(t, w.swap(t, own, subject, nil, another.forToken(t, w.env)), 400, "invalid_dpop_proof", wrong)
			if w.asked.Len() > 0 {
				t.Error("the application was asked")
			}
			proof := key.forToken(t, w.env)
			got := decodeTokens(t, w.swap(t, own, subject, nil, proof))
			confirmed(t, got, key)
			contains(t, w.introspect(t, own, got.AccessToken), object{"active": true, "aud": api, "cnf": object{"jkt": key.thumbprint(t)}})
			wantError(t, w.swap(t, own, subject, nil, proof), 400, "invalid_dpop_proof", "DPoP proof jti has already been used")
			// The application sees whose token it is.
			if e := w.asked.Last(t); e.Subject["cnf"] == nil || e.Subject.Text("client_id") != e.Client.ClientID {
				t.Errorf("asked about %+v", e.Subject)
			}
		})
	}
	t.Run("actor", func(t *testing.T) {
		actor, subject := w.actor(t, c, key.forToken(t, w.env)), w.subject(t)
		wantError(t, w.swap(t, c, subject, actor), 400, "invalid_dpop_proof", missing)
		wantError(t, w.swap(t, c, subject, actor, another.forToken(t, w.env)), 400, "invalid_dpop_proof", wrong)
		got := decodeTokens(t, w.swap(t, c, subject, actor, key.forToken(t, w.env)))
		confirmed(t, got, key)
		if act, _ := claimsOf(t, got.AccessToken)["act"].(object); act["sub"] != c.ClientID {
			t.Errorf("actor is %v", act)
		}
	})
	t.Run("two keys", func(t *testing.T) {
		b := w.signUpAnother(t, "actor@example.com")
		actor := actorToken(w.userToken(t, own, b, nil, another.forToken(t, w.env)).AccessToken)
		subject := w.userToken(t, own, w.user, nil, key.forToken(t, w.env)).AccessToken
		wantError(t, w.swap(t, own, subject, actor, key.forToken(t, w.env)), 400, "invalid_dpop_proof", "subject_token and actor_token are bound to different keys")
	})
}

// TestExchangeConfirmation covers clients that prove a key when they authenticate.
func TestExchangeConfirmation(t *testing.T) {
	t.Parallel()
	const (
		noSubject = "client authentication does not match the subject_token binding"
		noActor   = "actor_token is bound to a key the request does not prove"
		noKey     = "Client authentication confirmation does not match the bound token"
	)
	certificate, other := &oauthprovider.Confirmation{Certificate: "a"}, &oauthprovider.Confirmation{Certificate: "b"}
	for _, opaque := range []bool{false, true} {
		t.Run(map[bool]string{false: "JWT", true: "opaque"}[opaque], func(t *testing.T) {
			t.Parallel()
			w := trade(t, exchangeConfig{}, func(c *config) { c.OpaqueTokens = opaque })
			c := w.client(t, app(tools, api), func(in *clientInput) { in.AuthMethod = ptr(provenBy) })
			binding := func(token string) string {
				return fmt.Sprint(w.post(t, "/oauth2/introspect", nil, with(attestedBy(c), form{"token": token})).Want(t, 200).Decode[object](t)["cnf"])
			}

			// Exchanging once binds the token to the certificate.
			plain := w.userToken(t, c, w.user, nil).AccessToken
			w.proven = certificate
			subject := decodeTokens(t, w.swap(t, c, plain, nil)).AccessToken
			got := decodeTokens(t, w.swap(t, c, subject, nil))
			if got.TokenType != "Bearer" || binding(subject) != "map[x5t#S256:a]" || binding(got.AccessToken) != "map[x5t#S256:a]" {
				t.Errorf("%s was exchanged for %+v", binding(subject), got)
			}
			w.asked.Reset()
			for _, w.proven = range []*oauthprovider.Confirmation{other, nil} {
				wantError(t, w.swap(t, c, subject, nil), 400, "invalid_request", noSubject)
			}
			wantError(t, w.swap(t, c, subject, nil, newProofKey(t).forToken(t, w.env)), 400, "invalid_request", noSubject)

			// The same for the token of an actor.
			bound := func(by *oauthprovider.Confirmation) form {
				w.proven = by
				return actorToken(decodeTokens(t, w.token(t, nil, with(attestedBy(c), form{"grant_type": ownGrant}))).AccessToken)
			}
			theirs, actor := w.subject(t), bound(certificate)
			for _, w.proven = range []*oauthprovider.Confirmation{other, nil} {
				wantError(t, w.swap(t, c, theirs, actor), 400, "invalid_request", noActor)
			}
			if w.asked.Len() > 0 {
				t.Error("the application was asked")
			}
			w.proven = certificate
			token := decodeTokens(t, w.swap(t, c, theirs, actor)).AccessToken
			if binding(token) != "map[x5t#S256:a]" {
				t.Errorf("bound to %s", binding(token))
			}
			actor = bound(&oauthprovider.Confirmation{Thumbprint: "key"})
			if got := decodeTokens(t, w.swap(t, c, theirs, actor)); got.TokenType != "DPoP" || binding(got.AccessToken) != "map[jkt:key]" {
				t.Errorf("got %+v", got)
			}

			// And for a DPoP key, which the authentication can prove as well.
			key := newProofKey(t)
			w.proven = nil
			subject = w.userToken(t, c, w.user, nil, key.forToken(t, w.env)).AccessToken
			for _, w.proven = range []*oauthprovider.Confirmation{{Thumbprint: "another"}, certificate} {
				wantError(t, w.swap(t, c, subject, nil), 400, "invalid_dpop_proof", noKey)
			}
			w.proven = &oauthprovider.Confirmation{Thumbprint: key.thumbprint(t)}
			if got := decodeTokens(t, w.swap(t, c, subject, nil)); got.TokenType != "DPoP" || binding(got.AccessToken) != "map[jkt:"+key.thumbprint(t)+"]" {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestExchangePublicClient(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{false, true} {
		t.Run(map[bool]string{false: "off", true: "on"}[on], func(t *testing.T) {
			t.Parallel()
			w := trade(t, exchangeConfig{PublicClients: on}, nil)
			c, api := w.client(t, app(tools, api), public), w.client(t, server(tools, api))
			key := newProofKey(t)
			subject := w.userToken(t, c, w.user, nil, key.forToken(t, w.env)).AccessToken
			r := w.swap(t, c, subject, nil, key.forToken(t, w.env))
			if !on {
				wantError(t, r, 400, "invalid_client", "Missing required client credentials")
				return
			}
			got := decodeTokens(t, r)
			confirmed(t, got, key)
			if in := w.introspect(t, api, got.AccessToken); in["active"] != true || got.RefreshToken != "" {
				t.Errorf("got %+v, which is %v", got, in)
			}
			w.asked.Reset()
			bearer := w.userToken(t, c, w.user, nil).AccessToken
			theirs := w.userToken(t, w.agent, w.user, nil, key.forToken(t, w.env)).AccessToken
			wantError(t, w.swap(t, c, subject, nil), 400, "invalid_dpop_proof", "DPoP proof header is required")
			for name, tc := range map[string]struct {
				token             string
				key               proofKey
				f                 form
				code, description string
			}{
				"another key":              {subject, newProofKey(t), nil, "invalid_dpop_proof", "DPoP proof key does not match the bound token"},
				"token of another client":  {theirs, key, nil, "invalid_request", "subject_token is invalid"},
				"token that is not bound":  {bearer, key, nil, "invalid_request", "a public client may only exchange a DPoP-bound subject_token"},
				"actor":                    {subject, key, actorToken(subject), "invalid_request", "a public client cannot send actor_token"},
				"actor of an unknown kind": {subject, key, form{"actor_token": subject}, "invalid_request", "actor_token and actor_token_type must be sent together"},
			} {
				t.Run(name, func(t *testing.T) {
					wantError(t, w.swap(t, c, tc.token, tc.f, tc.key.forToken(t, w.env)), 400, tc.code, tc.description)
				})
			}
			if w.asked.Len() > 0 {
				t.Error("the application was asked")
			}
			// A client with a secret still has to send it.
			wantError(t, w.swap(t, &oauthprovider.ClientInfo{ClientID: api.ClientID}, theirs, nil), 400, "invalid_client", "client registered for client_secret_basic cannot use none")
		})
	}
}

// TestExchangePairwise has clients that know users by different ids. The server itself
// works with the real ones.
func TestExchangePairwise(t *testing.T) {
	t.Parallel()
	pairwise := func(in *clientInput) { in.SubjectType = ptr("pairwise") }
	for name, tc := range map[string]struct{ opaque, hidden bool }{
		"JWT with hidden users": {false, true}, "JWT with user ids": {false, false}, "opaque": {true, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var allowed object
			w := trade(t, exchangeConfig{MaxActors: 2}, func(c *config) {
				c.OpaqueTokens, c.PairwiseSecret, c.PairwiseAccessTokens = tc.opaque, "0123456789abcdef0123456789abcdef", tc.hidden
				c.AccessTokenClaims = func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
					if allowed == nil {
						return nil, nil
					}
					return map[string]any{"may_act": allowed}, nil
				}
			})
			const redirect = "https://downstream.example.com/callback"
			service, plain := w.client(t, app(tools, api), pairwise), w.client(t, server(tools, api))
			downstream := w.client(t, app(api, archive), pairwise, func(in *clientInput) {
				in.RedirectURIs = []string{redirect}
				in.GrantTypes, in.MachineScopes = append(in.GrantTypes, oauth.GrantClientCredentials), []string{"read"}
			})
			b := w.signUpAnother(t, "actor@example.com")
			actorID, userID := b.Get(t, "/get-session").Decode[betterauth.SessionUser](t).User.ID, w.userID(t)
			theirs := w.userToken(t, service, b, nil).AccessToken
			seen := func(c *oauthprovider.ClientInfo, change params) string {
				t.Helper()
				sub, _ := w.introspect(t, c, w.userToken(t, c, b, change).AccessToken)["sub"].(string)
				if sub == actorID || sub == "" {
					t.Fatalf("the client knows the user as %q", sub)
				}
				return sub
			}
			here, there := seen(service, nil), seen(downstream, params{"resource": api, "redirect_uri": redirect})
			if here == there {
				t.Fatal("two sectors know the same id")
			}
			// check compares the claim as the client sees it.
			check := func(c *oauthprovider.ClientInfo, token, claim, want string) {
				t.Helper()
				if got := fmt.Sprint(w.introspect(t, c, token)[claim]); got != want {
					t.Errorf("%s is %s, want %s", claim, got, want)
				}
				if tc.opaque {
					return
				}
				claims := claimsOf(t, token)
				shown := fmt.Sprint(claims)
				if tc.hidden && (fmt.Sprint(claims[claim]) != want || strings.Contains(shown, actorID)) || !tc.hidden && !strings.Contains(shown, actorID) {
					t.Errorf("the token is %s", shown)
				}
			}

			// The user behind the id that the first client knows.
			if tc.hidden {
				subject := w.userToken(t, service, w.user, nil).AccessToken
				if claimsOf(t, subject)["sub"] == userID {
					t.Error("the token shows the user")
				}
				contains(t, claimsOf(t, decodeTokens(t, w.swap(t, plain, subject, nil)).AccessToken), object{"sub": userID})
			}

			first := decodeTokens(t, w.swap(t, service, w.subject(t), actorToken(theirs))).AccessToken
			check(service, first, "act", "map[sub:"+here+" sub_profile:user]")
			if e := w.asked.Last(t); e.Act.Subject != actorID || e.Act.Kind != oauthprovider.ActorUser || e.Actor.User.ID != actorID || e.Actor.Subject != actorID {
				t.Errorf("asked about %+v, acting %+v", e.Actor, e.Act)
			}
			second := decodeTokens(t, w.swap(t, downstream, first, with(w.actor(t, downstream), form{"resource": archive}))).AccessToken
			check(downstream, second, "act", "map[act:map[sub:"+there+" sub_profile:user] sub:"+downstream.ClientID+" sub_profile:service]")

			// A client that happens to have the id of the user does not change that.
			if err := w.DB().Insert(t.Context(), &oauthprovider.Client{ClientID: actorID, RedirectURIs: []string{callback}}); err != nil {
				t.Fatal(err)
			}
			check(service, decodeTokens(t, w.swap(t, service, w.subject(t), actorToken(theirs))).AccessToken, "act", "map[sub:"+here+" sub_profile:user]")

			// may_act names real ids, and the client sees its own.
			allowed = object{"sub": actorID}
			subject := w.userToken(t, service, w.user, nil).AccessToken
			check(service, subject, "may_act", "map[sub:"+here+"]")
			decodeTokens(t, w.swap(t, service, subject, actorToken(theirs)))
			allowed = object{"sub": actorID, "sub_profile": "user"}
			decodeTokens(t, w.swap(t, service, w.subject(t), actorToken(theirs)))
			for _, allowed = range []object{{"sub": here}, {"sub": actorID, "sub_profile": "service"}} {
				wantError(t, w.swap(t, service, w.subject(t), actorToken(theirs)), 400, "invalid_request", "the actor is not permitted by the subject token's may_act")
			}
			allowed = object{"sub": service.ClientID, "sub_profile": "service"}
			if got := fmt.Sprint(w.introspect(t, service, w.userToken(t, service, w.user, nil).AccessToken)["may_act"]); got != "map[sub:"+service.ClientID+" sub_profile:service]" {
				t.Errorf("may_act is %s", got)
			}

			// An API in this process sees what the token carries, or the ids of users.
			if tc.hidden {
				allowed = object{"sub": actorID}
				subject := w.userToken(t, service, w.user, nil).AccessToken
				token := decodeTokens(t, w.swap(t, service, subject, actorToken(theirs))).AccessToken
				carried := claimsOf(t, token)
				got, err := w.p.Introspect(t.Context(), token)
				if err != nil || got["sub"] != carried["sub"] || fmt.Sprint(got["act"]) != fmt.Sprint(carried["act"]) {
					t.Errorf("introspected %v, %v, want %v", got, err, carried)
				}
				real, err := w.p.IntrospectAccessToken(t.Context(), nil, token, "")
				if act, _ := real["act"].(object); err != nil || real["sub"] != userID || act["sub"] != actorID {
					t.Errorf("introspected %v, %v", real, err)
				}
				got, err = w.p.Introspect(t.Context(), subject)
				if _, ok := got["act"]; err != nil || ok || fmt.Sprint(got["may_act"]) != "map[sub:"+here+"]" {
					t.Errorf("introspected %v, %v", got, err)
				}
			}
		})
	}
	t.Run("deleted client", func(t *testing.T) {
		t.Parallel()
		w := trade(t, exchangeConfig{MaxActors: 2}, func(c *config) { c.PairwiseSecret = "0123456789abcdef0123456789abcdef" })
		first, second := w.client(t, server(tools, api)), w.client(t, server(api, archive), pairwise, func(in *clientInput) { in.RedirectURIs = []string{callback} })
		token := decodeTokens(t, w.swap(t, first, w.subject(t), w.actor(t, first))).AccessToken
		token = decodeTokens(t, w.swap(t, second, token, with(w.actor(t, second), form{"resource": archive}))).AccessToken
		remove[oauthprovider.ClientResource](t, w.env, db.Eq("clientId", first.ClientID))
		remove[oauthprovider.Client](t, w.env, db.Eq("clientId", first.ClientID))
		want := fmt.Sprintf("map[act:map[sub:%s sub_profile:service] sub:%s sub_profile:service]", first.ClientID, second.ClientID)
		if got := fmt.Sprint(w.introspect(t, second, token)["act"]); got != want {
			t.Errorf("actor is %s, want %s", got, want)
		}
	})
}

func TestExchangeNeedsProvider(t *testing.T) {
	t.Parallel()
	_, err := betterauth.New(t.Context(), betterauth.Config{Secret: betterauthtest.Secret, BaseURL: "https://example.com", Plugins: []betterauth.Plugin{oauthprovider.NewTokenExchange(exchangeConfig{})}})
	if err == nil || !strings.Contains(err.Error(), "oauthprovider or the mcp plugin") {
		t.Errorf("error %v", err)
	}
}
