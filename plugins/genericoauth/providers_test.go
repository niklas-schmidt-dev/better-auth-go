package genericoauth_test

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/genericoauth"
)

func exchangeNothing(context.Context, oauth.CodeExchange) (*oauth.Tokens, error) {
	return nil, errors.New("not used")
}

const (
	tenant    = "12345678-1234-1234-1234-123456789012"
	authority = "https://login.microsoftonline.com/" + tenant
)

func TestProviderConfigs(t *testing.T) {
	t.Parallel()
	base := genericoauth.ProviderConfig{ClientID: "id", ClientSecret: "secret"}
	openID := []string{"openid", "profile", "email"}
	for name, test := range map[string]struct {
		build func(genericoauth.ProviderConfig) genericoauth.ProviderConfig
		want  genericoauth.ProviderConfig
	}{
		"okta": {func(c genericoauth.ProviderConfig) genericoauth.ProviderConfig {
			return genericoauth.Okta("https://dev-1.okta.com/oauth2/default", c)
		}, genericoauth.ProviderConfig{ID: "okta", DiscoveryURL: "https://dev-1.okta.com/oauth2/default/.well-known/openid-configuration", Scopes: openID}},
		"okta, trailing slash": {func(c genericoauth.ProviderConfig) genericoauth.ProviderConfig {
			return genericoauth.Okta("https://dev-1.okta.com/", c)
		}, genericoauth.ProviderConfig{ID: "okta", DiscoveryURL: "https://dev-1.okta.com/.well-known/openid-configuration", Scopes: openID}},
		"auth0": {func(c genericoauth.ProviderConfig) genericoauth.ProviderConfig {
			return genericoauth.Auth0("dev-1.eu.auth0.com", c)
		}, genericoauth.ProviderConfig{ID: "auth0", DiscoveryURL: "https://dev-1.eu.auth0.com/.well-known/openid-configuration", Scopes: openID}},
		"auth0, https URL": {func(c genericoauth.ProviderConfig) genericoauth.ProviderConfig {
			return genericoauth.Auth0("https://dev-1.eu.auth0.com/path/", c)
		}, genericoauth.ProviderConfig{ID: "auth0", DiscoveryURL: "https://dev-1.eu.auth0.com/.well-known/openid-configuration", Scopes: openID}},
		"auth0, http URL": {func(c genericoauth.ProviderConfig) genericoauth.ProviderConfig {
			return genericoauth.Auth0("http://dev-1.eu.auth0.com", c)
		}, genericoauth.ProviderConfig{ID: "auth0", DiscoveryURL: "https://dev-1.eu.auth0.com/.well-known/openid-configuration", Scopes: openID}},
		"keycloak": {func(c genericoauth.ProviderConfig) genericoauth.ProviderConfig {
			return genericoauth.Keycloak("https://id.test/realms/main", c)
		}, genericoauth.ProviderConfig{ID: "keycloak", DiscoveryURL: "https://id.test/realms/main/.well-known/openid-configuration", Scopes: openID}},
		"keycloak, trailing slash": {func(c genericoauth.ProviderConfig) genericoauth.ProviderConfig {
			return genericoauth.Keycloak("https://id.test/realms/main/", c)
		}, genericoauth.ProviderConfig{ID: "keycloak", DiscoveryURL: "https://id.test/realms/main/.well-known/openid-configuration", Scopes: openID}},
		"slack":   {genericoauth.Slack, genericoauth.ProviderConfig{ID: "slack", AuthorizationURL: "https://slack.com/openid/connect/authorize", TokenURL: "https://slack.com/api/openid.connect.token", UserInfoURL: "https://slack.com/api/openid.connect.userInfo", Scopes: openID}},
		"yandex":  {genericoauth.Yandex, genericoauth.ProviderConfig{ID: "yandex", AuthorizationURL: "https://oauth.yandex.com/authorize", TokenURL: "https://oauth.yandex.com/token", Scopes: []string{"login:info", "login:email", "login:avatar"}}},
		"gumroad": {genericoauth.Gumroad, genericoauth.ProviderConfig{ID: "gumroad", AuthorizationURL: "https://gumroad.com/oauth/authorize", TokenURL: "https://api.gumroad.com/oauth/token", Scopes: []string{"view_profile"}}},
		"hubspot": {genericoauth.HubSpot, genericoauth.ProviderConfig{ID: "hubspot", AuthorizationURL: "https://app.hubspot.com/oauth/authorize", TokenURL: "https://api.hubapi.com/oauth/v1/token", Scopes: []string{"oauth"}}},
		"patreon": {genericoauth.Patreon, genericoauth.ProviderConfig{ID: "patreon", AuthorizationURL: "https://www.patreon.com/oauth2/authorize", TokenURL: "https://www.patreon.com/api/oauth2/token", Scopes: []string{"identity[email]"}}},
		"line":    {genericoauth.LINE, genericoauth.ProviderConfig{ID: "line", AuthorizationURL: "https://access.line.me/oauth2/v2.1/authorize", TokenURL: "https://api.line.me/oauth2/v2.1/token", UserInfoURL: "https://api.line.me/oauth2/v2.1/userinfo", Scopes: openID}},
		"entra": {func(c genericoauth.ProviderConfig) genericoauth.ProviderConfig {
			return genericoauth.MicrosoftEntraID(tenant, c)
		}, genericoauth.ProviderConfig{ID: "microsoft-entra-id", DiscoveryURL: authority + "/v2.0/.well-known/openid-configuration", AuthorizationURL: authority + "/oauth2/v2.0/authorize", TokenURL: authority + "/oauth2/v2.0/token", UserInfoURL: "https://graph.microsoft.com/oidc/userinfo", RequireVerifiedIDToken: true, Scopes: openID}},
		"entra, upper case tenant": {func(c genericoauth.ProviderConfig) genericoauth.ProviderConfig {
			return genericoauth.MicrosoftEntraID("ABCDEF78-1234-1234-1234-123456789012", c)
		}, genericoauth.ProviderConfig{ID: "microsoft-entra-id", DiscoveryURL: "https://login.microsoftonline.com/abcdef78-1234-1234-1234-123456789012/v2.0/.well-known/openid-configuration", AuthorizationURL: "https://login.microsoftonline.com/abcdef78-1234-1234-1234-123456789012/oauth2/v2.0/authorize", TokenURL: "https://login.microsoftonline.com/abcdef78-1234-1234-1234-123456789012/oauth2/v2.0/token", UserInfoURL: "https://graph.microsoft.com/oidc/userinfo", RequireVerifiedIDToken: true, Scopes: openID}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			same := func(got, want genericoauth.ProviderConfig) {
				t.Helper()
				if got.ID != want.ID || got.ClientID != "id" || got.ClientSecret != "secret" || got.DiscoveryURL != want.DiscoveryURL ||
					got.AuthorizationURL != want.AuthorizationURL || got.TokenURL != want.TokenURL || got.UserInfoURL != want.UserInfoURL ||
					got.RequireVerifiedIDToken != want.RequireVerifiedIDToken || !slices.Equal(got.Scopes, want.Scopes) {
					t.Errorf("got %+v, want %+v", got, want)
				}
			}
			same(test.build(base), test.want)

			custom := base
			custom.ID, custom.Scopes, custom.DisablePKCE, custom.DisableImplicitSignUp = "mine", []string{"other"}, true, true
			custom.RedirectURI, custom.UpdateUserInfo = "https://app.test/back", true
			want := test.want
			want.ID, want.Scopes = custom.ID, custom.Scopes
			got := test.build(custom)
			same(got, want)
			if !got.DisablePKCE || !got.DisableImplicitSignUp || !got.UpdateUserInfo || got.RedirectURI != custom.RedirectURI {
				t.Errorf("settings are lost: %+v", got)
			}
		})
	}
}

// api answers requests of a provider that is no OpenID provider.
func api(reply any, seen *http.Header) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen != nil {
			*seen = r.Header.Clone()
			seen.Set("Path", r.URL.EscapedPath()+"?"+r.URL.RawQuery)
		}
		_ = json.MarshalWrite(w, reply)
	})
}

type object = map[string]any

func TestReadyMadeProviders(t *testing.T) {
	t.Parallel()
	const refused = "/failed?error=unable_to_get_user_info"
	for name, test := range map[string]struct {
		config     genericoauth.ProviderConfig
		host, path string // of the profile
		reply      any
		token      string // access token, if not the default
		asks       string // path and query of the request
		header     string // authorization of the request
		account    string // empty if the sign-in is refused
		user       string // name, address, verified, image
	}{
		"gumroad":              {genericoauth.Gumroad(genericoauth.ProviderConfig{}), "api.gumroad.com", "/v2/user", object{"success": true, "user": object{"user_id": "g-1", "name": "Ada", "email": "ada@example.com", "profile_url": "https://images.test/a"}}, "", "/v2/user?", "Bearer token", "g-1", "Ada ada@example.com false https://images.test/a"},
		"gumroad, no success":  {genericoauth.Gumroad(genericoauth.ProviderConfig{}), "api.gumroad.com", "/v2/user", object{"success": false, "user": object{"user_id": "g-1"}}, "", "/v2/user?", "Bearer token", "", ""},
		"hubspot":              {genericoauth.HubSpot(genericoauth.ProviderConfig{}), "api.hubapi.com", "/oauth/v1/access-tokens/to/ken+%", object{"user": "ada@example.com", "user_id": 77}, "to/ken+%", "/oauth/v1/access-tokens/to%2Fken%2B%25?", "", "77", "ada@example.com ada@example.com false "},
		"hubspot, signed id":   {genericoauth.HubSpot(genericoauth.ProviderConfig{}), "api.hubapi.com", "/oauth/v1/access-tokens/token", object{"user": "ada@example.com", "signed_access_token": object{"userId": "88"}}, "", "/oauth/v1/access-tokens/token?", "", "88", "ada@example.com ada@example.com false "},
		"hubspot, no id":       {genericoauth.HubSpot(genericoauth.ProviderConfig{}), "api.hubapi.com", "/oauth/v1/access-tokens/token", object{"user": "ada@example.com"}, "", "/oauth/v1/access-tokens/token?", "", "", ""},
		"hubspot, no token":    {genericoauth.HubSpot(genericoauth.ProviderConfig{}), "api.hubapi.com", "/oauth/v1/access-tokens/", object{"user": "ada@example.com", "user_id": 77}, "none", "", "", "", ""},
		"patreon":              {genericoauth.Patreon(genericoauth.ProviderConfig{}), "www.patreon.com", "/api/oauth2/v2/identity", object{"data": object{"id": "p-1", "attributes": object{"full_name": "Ada", "email": "ada@example.com", "image_url": "https://images.test/a", "is_email_verified": true}}}, "", "/api/oauth2/v2/identity?fields[user]=email,full_name,image_url,is_email_verified", "Bearer token", "p-1", "Ada ada@example.com true https://images.test/a"},
		"patreon, empty":       {genericoauth.Patreon(genericoauth.ProviderConfig{}), "www.patreon.com", "/api/oauth2/v2/identity", object{}, "", "/api/oauth2/v2/identity?fields[user]=email,full_name,image_url,is_email_verified", "Bearer token", "", ""},
		"slack":                {genericoauth.Slack(genericoauth.ProviderConfig{}), "slack.com", "/api/openid.connect.userInfo", object{"ok": true, "sub": "U1", "id": "other", "name": "Ada", "email": "ada@example.com", "email_verified": true, "https://slack.com/user_image_512": "https://images.test/512"}, "", "/api/openid.connect.userInfo?", "Bearer token", "U1", "Ada ada@example.com true https://images.test/512"},
		"slack, no success":    {genericoauth.Slack(genericoauth.ProviderConfig{}), "slack.com", "/api/openid.connect.userInfo", object{"ok": false, "error": "invalid_auth", "sub": "U1", "email": "ada@example.com"}, "", "/api/openid.connect.userInfo?", "Bearer token", "", ""},
		"gumroad, no name":     {genericoauth.Gumroad(genericoauth.ProviderConfig{}), "api.gumroad.com", "/v2/user", object{"success": true, "user": object{"user_id": "g-1", "name": nil, "email": "ada@example.com", "profile_url": "https://images.test/a"}}, "", "/v2/user?", "Bearer token", "g-1", " ada@example.com false https://images.test/a"},
		"patreon, no name":     {genericoauth.Patreon(genericoauth.ProviderConfig{}), "www.patreon.com", "/api/oauth2/v2/identity", object{"data": object{"id": "p-1", "attributes": object{"full_name": nil, "email": "ada@example.com", "image_url": "https://images.test/a", "is_email_verified": false}}}, "", "/api/oauth2/v2/identity?fields[user]=email,full_name,image_url,is_email_verified", "Bearer token", "p-1", " ada@example.com false https://images.test/a"},
		"patreon, no image":    {genericoauth.Patreon(genericoauth.ProviderConfig{}), "www.patreon.com", "/api/oauth2/v2/identity", object{"data": object{"id": "p-1", "attributes": object{"full_name": "Ada", "email": "ada@example.com", "image_url": nil, "is_email_verified": false}}}, "", "/api/oauth2/v2/identity?fields[user]=email,full_name,image_url,is_email_verified", "Bearer token", "p-1", "Ada ada@example.com false "},
		"line":                 {genericoauth.LINE(genericoauth.ProviderConfig{ID: "line-jp"}), "api.line.me", "/oauth2/v2.1/userinfo", object{"sub": "L1", "name": "Ada", "email": "ada@example.com", "picture": "https://images.test/a"}, "", "/oauth2/v2.1/userinfo?", "Bearer token", "L1", "Ada ada@example.com false https://images.test/a"},
		"yandex":               {genericoauth.Yandex(genericoauth.ProviderConfig{}), "login.yandex.ru", "/info", object{"id": "y-1", "login": "ada", "real_name": "Ada L", "emails": []string{"ada@example.com"}, "default_avatar_id": "pic", "is_avatar_empty": false}, "", "/info?format=json", "OAuth token", "y-1", "Ada L ada@example.com false https://avatars.yandex.net/get-yapic/pic/islands-200"},
		"yandex, empty avatar": {genericoauth.Yandex(genericoauth.ProviderConfig{}), "login.yandex.ru", "/info", object{"id": "y-1", "login": "ada", "default_email": "ada@example.com", "default_avatar_id": "0/0-0", "is_avatar_empty": true}, "", "/info?format=json", "OAuth token", "y-1", "ada ada@example.com false "},
		"yandex, no address":   {genericoauth.Yandex(genericoauth.ProviderConfig{}), "login.yandex.ru", "/info", object{"id": "y-1", "login": "ada"}, "", "/info?format=json", "OAuth token", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := test.config
			c.ClientID, c.ClientSecret = "client", "secret"
			idp := newIDP()
			idp.Endpoints = oauth.Endpoints{AuthorizationURL: c.AuthorizationURL, TokenURL: c.TokenURL}
			idp.EditTokens = func(res map[string]any) {
				delete(res, "id_token")
				if res["access_token"] = "token"; test.token != "" {
					res["access_token"] = test.token
				}
				if test.token == "none" {
					delete(res, "access_token")
				}
			}
			var seen http.Header
			idp.Handle(test.path, api(test.reply, &seen))
			srv := start(t, idp, one(c), func(cfg *betterauth.Config) { network(cfg).Handle(test.host, idp) })
			browser := srv.Client()
			to := signIn(t, browser, c.ID, nil)
			if seen.Get("Path") != test.asks || seen.Get("Authorization") != test.header {
				t.Errorf("asked %q with %q, want %q with %q", seen.Get("Path"), seen.Get("Authorization"), test.asks, test.header)
			}
			if test.account == "" {
				if to != refused {
					t.Errorf("sent to %s", to)
				}
				return
			}
			if got := accountIDs(t, srv, c.ID); to != "/new" || got != test.account {
				t.Fatalf("sent to %s with the account %q", to, got)
			}
			if got := describe(session(t, browser).User); got != test.user {
				t.Errorf("user %q, want %q", got, test.user)
			}
		})
	}
	t.Run("line, ID token", func(t *testing.T) {
		t.Parallel()
		c := genericoauth.LINE(genericoauth.ProviderConfig{ClientID: "client", ClientSecret: "secret"})
		idp := newIDP()
		idp.Endpoints = oauth.Endpoints{AuthorizationURL: c.AuthorizationURL, TokenURL: c.TokenURL, UserInfoURL: c.UserInfoURL}
		srv := start(t, idp, one(c))
		if to := signIn(t, srv.Client(), "line", nil); to != "/new" || accountIDs(t, srv, "line") != "idp-1" {
			t.Errorf("sent to %s", to)
		}
		for _, r := range srv.Network.Requests("api.line.me") {
			if strings.HasSuffix(r.URL.Path, "/userinfo") {
				t.Error("the user info endpoint was asked")
			}
		}
	})
}

// Slack answers only a POST request.
func TestSlackMethod(t *testing.T) {
	t.Parallel()
	c := genericoauth.Slack(genericoauth.ProviderConfig{ClientID: "client", ClientSecret: "secret"})
	idp := newIDP()
	idp.Endpoints = oauth.Endpoints{AuthorizationURL: c.AuthorizationURL, TokenURL: c.TokenURL}
	idp.Handle("/api/openid.connect.userInfo", api(object{"ok": true, "sub": "U1", "https://slack.com/user_id": "U1"}, nil))
	c.MapProfile = func(_ context.Context, p *oauth.Profile) error {
		if p.EmailVerified || p.Email != "" || p.Raw["sub"] != "U1" {
			t.Errorf("profile %+v", p)
		}
		p.Email = "u1@example.com"
		return nil
	}
	srv := start(t, idp, one(c), func(cfg *betterauth.Config) { network(cfg).Handle("slack.com", idp) })
	if to := signIn(t, srv.Client(), "slack", nil); to != "/new" {
		t.Errorf("sent to %s", to)
	}
	for _, r := range srv.Network.Requests("slack.com") {
		if strings.HasSuffix(r.URL.Path, "userInfo") && r.Method != http.MethodPost {
			t.Errorf("a %s request", r.Method)
		}
	}
}

// Some providers document no audience for client assertions but their token
// endpoint.
func TestAssertionAudience(t *testing.T) {
	t.Parallel()
	key, err := jose.GenerateKey(jose.RS256)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := oauth.SignedAssertion(key, oauth.AssertionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c := genericoauth.ProviderConfig{ClientID: "id", Auth: auth}
	const known, endpoint = "https://dev-1.okta.com/oauth2/default", "https://dev-1.okta.com/oauth2/default/v1/token"
	for name, test := range map[string]struct {
		config    genericoauth.ProviderConfig
		want, typ string
	}{
		"okta":     {genericoauth.Okta(known, c), endpoint, "JWT"},
		"entra":    {genericoauth.MicrosoftEntraID(tenant, c), endpoint, "JWT"},
		"keycloak": {genericoauth.Keycloak(known, c), known, "client-authentication+jwt"},
	} {
		assertion, err := test.config.Auth.(oauth.PrivateKeyJWT)(t.Context(), oauth.AssertionRequest{
			ClientID: "id", TokenURL: endpoint, GrantType: oauth.GrantAuthorizationCode, Issuer: known,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := jose.Verify[jose.Claims](t.Context(), assertion, key, jose.Expect{Audiences: []string{test.want}, Type: test.typ}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, auth := range []oauth.ClientAuth{nil, oauth.AuthBasic} {
		if got := genericoauth.Okta(known, genericoauth.ProviderConfig{Auth: auth}).Auth; got != auth {
			t.Errorf("%v became %v", auth, got)
		}
	}
}

// TestNoObject answers the request for the profile, or fills the ID token, with JSON
// that is no object.
func TestNoObject(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		config     genericoauth.ProviderConfig
		host, path string // "" for the ID token
	}{
		"gumroad":        {genericoauth.Gumroad(genericoauth.ProviderConfig{}), "api.gumroad.com", "/v2/user"},
		"hubspot":        {genericoauth.HubSpot(genericoauth.ProviderConfig{}), "api.hubapi.com", "/oauth/v1/access-tokens/token"},
		"patreon":        {genericoauth.Patreon(genericoauth.ProviderConfig{}), "www.patreon.com", "/api/oauth2/v2/identity"},
		"slack":          {genericoauth.Slack(genericoauth.ProviderConfig{}), "slack.com", "/api/openid.connect.userInfo"},
		"line":           {genericoauth.LINE(genericoauth.ProviderConfig{}), "api.line.me", "/oauth2/v2.1/userinfo"},
		"line, ID token": {genericoauth.LINE(genericoauth.ProviderConfig{}), "api.line.me", ""},
		"yandex":         {genericoauth.Yandex(genericoauth.ProviderConfig{}), "login.yandex.ru", "/info"},
		"custom": {genericoauth.ProviderConfig{ID: "custom", AuthorizationURL: "https://id.test/authorize", TokenURL: "https://id.test/token", UserInfoURL: "https://id.test/me"},
			"id.test", "/me"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := test.config
			c.ClientID, c.ClientSecret = "client", "secret"
			idp := newIDP()
			idp.Endpoints = oauth.Endpoints{AuthorizationURL: c.AuthorizationURL, TokenURL: c.TokenURL}
			var reply string
			idp.EditTokens = func(res map[string]any) {
				delete(res, "id_token")
				res["access_token"] = "token"
				if test.path == "" {
					delete(res, "access_token")
					res["id_token"] = "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(reply)) + ".c2ln"
				}
			}
			if test.path != "" {
				idp.Handle(test.path, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, reply) }))
			}
			srv := start(t, idp, one(c), func(cfg *betterauth.Config) { network(cfg).Handle(test.host, idp) })
			for _, reply = range []string{`null`, `[]`, `"text"`, `1`, `true`} {
				if to := signIn(t, srv.Client(), c.ID, nil); to != "/failed?error=unable_to_get_user_info" {
					t.Errorf("%s: sent to %s", reply, to)
				}
			}
		})
	}
}

func describe(u betterauth.User) string {
	image, verified := "", "false"
	if u.Image != nil {
		image = *u.Image
	}
	if u.EmailVerified {
		verified = "true"
	}
	return u.Name + " " + u.Email + " " + verified + " " + image
}

func TestEntraID(t *testing.T) {
	t.Parallel()
	const placeholder = "oid-1@microsoft-entra-id.placeholder.invalid"
	for name, test := range map[string]struct {
		token  object // claims of the ID token
		graph  object // nil if Graph fails
		noAuth bool   // no access token
		want   string // empty if the sign-in is refused
	}{
		"token wins over Graph":         {object{"oid": "oid-1", "name": "Token", "email": "token@example.com"}, object{"name": "Graph", "email": "graph@example.com", "picture": "https://images.test/g"}, false, "Token token@example.com false https://images.test/g"},
		"Graph completes":               {object{"oid": "oid-1"}, object{"name": "Graph", "email": "graph@example.com", "email_verified": true}, false, "Graph graph@example.com true "},
		"Graph names another subject":   {object{"oid": "oid-1", "name": "Token"}, object{"sub": "other", "name": "Graph", "email": "graph@example.com"}, false, "Token " + placeholder + " false "},
		"Graph names no subject":        {object{"oid": "oid-1", "name": "Token"}, object{"sub": nil, "name": "Graph", "email": "graph@example.com"}, false, "Token " + placeholder + " false "},
		"null address":                  {object{"oid": "oid-1"}, object{"name": "Graph", "email": nil, "email_verified": true}, false, "Graph " + placeholder + " false "},
		"personal account":              {object{"oid": "oid-1", "givenname": "Personal", "familyname": "Account"}, object{}, false, "Personal Account " + placeholder + " false "},
		"Graph fails":                   {object{"oid": "oid-1", "name": "Token", "email": "token@example.com", "picture": "https://images.test/t"}, nil, false, "Token token@example.com false https://images.test/t"},
		"no access token":               {object{"oid": "oid-1", "name": "Token", "email": "token@example.com", "email_verified": true}, object{"name": "Graph"}, true, "Token token@example.com true "},
		"no oid":                        {object{"name": "Token", "email": "token@example.com"}, object{}, false, ""},
		"oid is a number":               {object{"oid": 123, "name": "Token", "email": "token@example.com"}, object{}, false, ""},
		"blank oid":                     {object{"oid": " \t", "name": "Token", "email": "token@example.com"}, object{}, false, ""},
		"oid that fits into no address": {object{"oid": "a b", "name": "Token"}, object{}, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := betterauthtest.NewIdentityProvider(authority + "/v2.0")
			idp.Endpoints = oauth.Endpoints{
				AuthorizationURL: authority + "/oauth2/v2.0/authorize", TokenURL: authority + "/oauth2/v2.0/token",
				UserInfoURL: "https://graph.microsoft.com/oidc/userinfo", KeysURL: authority + "/discovery/v2.0/keys",
			}
			idp.SetUser(object{"sub": "pairwise-1"})
			idp.EditIDToken = func(claims map[string]any) {
				for k, v := range test.token {
					claims[k] = v
				}
			}
			idp.EditUserInfo = func(claims map[string]any) {
				for k, v := range test.graph {
					claims[k] = v
				}
				if claims["sub"] == nil {
					delete(claims, "sub")
				}
			}
			if test.graph == nil {
				idp.Handle("/oidc/userinfo", http.NotFoundHandler())
			}
			if test.noAuth {
				idp.EditTokens = func(res map[string]any) { delete(res, "access_token") }
			}
			srv := start(t, idp, one(genericoauth.MicrosoftEntraID(tenant, genericoauth.ProviderConfig{ClientID: "id", ClientSecret: "secret"})))
			browser := srv.Client()
			to := signIn(t, browser, "microsoft-entra-id", nil)
			calls := len(srv.Network.Requests("graph.microsoft.com"))
			if test.want == "" {
				if to != "/failed?error=unable_to_get_user_info" {
					t.Errorf("sent to %s", to)
				}
				if name != "oid that fits into no address" && calls > 0 {
					t.Error("Graph was asked")
				}
				return
			}
			if got := accountIDs(t, srv, "microsoft-entra-id"); to != "/new" || got != "oid-1" {
				t.Fatalf("sent to %s with the account %q", to, got)
			}
			if got := describe(session(t, browser).User); got != test.want {
				t.Errorf("user %q, want %q", got, test.want)
			}
			if (calls == 0) != test.noAuth {
				t.Errorf("%d requests to Graph", calls)
			}
		})
	}
	t.Run("no discovery", func(t *testing.T) {
		t.Parallel()
		srv := start(t, nil, one(genericoauth.MicrosoftEntraID(tenant, genericoauth.ProviderConfig{ClientID: "id", ClientSecret: "secret"})))
		if _, ok := srv.Provider("microsoft-entra-id"); ok {
			t.Error("the provider works without verified ID tokens")
		}
	})
}
