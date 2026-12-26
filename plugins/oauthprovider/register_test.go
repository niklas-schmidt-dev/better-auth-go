package oauthprovider_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

type object = map[string]any

// register sends a registration. Without a browser it is that of a backend.
func (e *env) register(tb testing.TB, b browser, in object, opts ...betterauthtest.RequestOption) reply {
	tb.Helper()
	if b == nil {
		b, opts = e.app, append([]betterauthtest.RequestOption{backend}, opts...)
	}
	return b.Post(tb, "/oauth2/register", in, opts...)
}

func opened(c *config) { c.Registration.Enabled, c.Registration.Anonymous = true, true }

func texts(v any) []string {
	list, _ := v.([]any)
	out := []string{}
	for _, v := range list {
		out = append(out, v.(string))
	}
	return out
}

func TestRegister(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		c.Registration.Enabled = true
		withScopes("create:test", "delete:test")(c)
	})
	everything := append(oauthprovider.DefaultScopes(), "create:test", "delete:test")

	t.Run("least", func(t *testing.T) {
		t.Parallel()
		r := e.register(t, e.user, object{"redirect_uris": []string{callback}}).Want(t, 201)
		if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Pragma") != "no-cache" {
			t.Errorf("headers are %v", r.Header)
		}
		c := r.Decode[object](t)
		if c["client_id"] == nil || c["client_secret"] == nil || c["user_id"] != e.userID(t) || c["client_secret_expires_at"] != 0.0 ||
			c["token_endpoint_auth_method"] != "client_secret_basic" || c["application_type"] != "web" || c["client_id_issued_at"] == nil {
			t.Errorf("client is %v", c)
		}
	})
	t.Run("everything", func(t *testing.T) {
		t.Parallel()
		sent := object{
			"client_id": "bad-actor", "client_secret": "bad-actor", "client_secret_expires_at": 0, "scope": "create:test delete:test", "user_id": "bad-actor",
			"client_id_issued_at": 1, "client_name": "accept name", "client_uri": "https://example.com/ok", "logo_uri": "https://example.com/logo.png",
			"contacts": []any{"test@example.com"}, "tos_uri": "https://example.com/terms", "policy_uri": "https://example.com/policy",
			"software_id": "id", "software_version": "v1", "software_statement": "statement", "redirect_uris": []any{"https://example.com/callback"},
			"token_endpoint_auth_method": "client_secret_post", "grant_types": []any{"authorization_code", "client_credentials", "refresh_token"},
			"response_types": []any{"code"}, "application_type": "web", "disabled": true, "backchannel_logout_uri": backchannel, "backchannel_logout_session_required": true,
			"public": true, "type": "native", "reference_id": "bad-actor", "enable_end_session": true, "require_pkce": false, "client_credentials_scopes": []any{"create:test"},
			"post_logout_redirect_uris": []any{afterLogout},
		}
		c := e.register(t, e.user, sent).Want(t, 201).Decode[object](t)
		for _, name := range []string{"client_id", "client_secret", "user_id", "client_id_issued_at", "disabled", "reference_id", "enable_end_session", "require_pkce"} {
			if reflect.DeepEqual(c[name], sent[name]) {
				t.Errorf("the client chose %s", name)
			}
		}
		for _, name := range []string{
			"client_name", "client_uri", "logo_uri", "contacts", "tos_uri", "policy_uri", "software_id", "software_version", "software_statement", "redirect_uris",
			"token_endpoint_auth_method", "grant_types", "response_types", "application_type", "backchannel_logout_uri", "backchannel_logout_session_required", "post_logout_redirect_uris",
		} {
			if !reflect.DeepEqual(c[name], sent[name]) {
				t.Errorf("%s is %v", name, c[name])
			}
		}
		for _, name := range []string{"public", "type", "client_credentials_scopes", "jwks", "jwks_uri"} {
			if _, ok := c[name]; ok {
				t.Errorf("%s is returned", name)
			}
		}
		// What it may do is the decision of the operator.
		if got := strings.Fields(c["scope"].(string)); !slices.Equal(got, everything) {
			t.Errorf("scope is %v", got)
		}
		row := only[oauthprovider.Client](t, e, db.Eq("clientId", c["client_id"]))
		if !slices.Equal(row.Scopes, everything) || len(row.MachineScopes) != 0 || row.Metadata != nil {
			t.Errorf("stored %+v", row)
		}
	})
	t.Run("name with spaces", func(t *testing.T) {
		t.Parallel()
		const name = "  Deliberately Spaced Client  "
		c := e.register(t, e.user, object{"redirect_uris": []string{callback}, "client_name": name}).Want(t, 201).Decode[object](t)
		if row := only[oauthprovider.Client](t, e, db.Eq("clientId", c["client_id"])); c["client_name"] != name || *row.Name != name {
			t.Errorf("name is %q, stored %q", c["client_name"], *row.Name)
		}
	})
	t.Run("public client", func(t *testing.T) {
		t.Parallel()
		c := e.register(t, e.user, object{"redirect_uris": []string{callback}, "token_endpoint_auth_method": "none"}).Want(t, 201).Decode[object](t)
		if c["client_secret"] != nil || c["client_secret_expires_at"] != nil || c["application_type"] != "web" {
			t.Errorf("client is %v", c)
		}
		if row := only[oauthprovider.Client](t, e, db.Eq("clientId", c["client_id"])); row.Secret != nil || *row.AuthMethod != "none" {
			t.Errorf("stored %+v", row)
		}
	})
	t.Run("secrets are stored as hashes", func(t *testing.T) {
		t.Parallel()
		c := e.register(t, e.user, object{"redirect_uris": []string{callback}}).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
		if row := only[oauthprovider.Client](t, e, db.Eq("clientId", c.ClientID)); strings.Contains(*row.Secret, c.Secret) {
			t.Error("the secret is stored in the clear")
		}
	})

	key := newSigner(t, "k")
	good := set(t, key)
	changed := func(name string, v any) object {
		k := maps.Clone(good["keys"].([]any)[0].(object))
		k[name] = v
		return object{"keys": []any{k}}
	}
	const metadata, uri = "invalid_client_metadata", "invalid_redirect_uri"
	for name, tc := range map[string]struct {
		change object
		code   string
		text   string // part of the description
	}{
		"response type":             {object{"response_types": []string{"token"}}, metadata, "response_types"},
		"code without the type":     {object{"response_types": []string{}}, metadata, "'code' response type must be included"},
		"type without the grant":    {object{"grant_types": []string{"client_credentials"}, "response_types": []string{"code"}}, metadata, "'authorization_code' grant type must be included"},
		"no redirect URI":           {object{"redirect_uris": nil, "grant_types": []string{"authorization_code"}}, uri, ""},
		"malformed resource":        {object{"resources": []string{"not-a-uri"}}, "invalid_target", ""},
		"unknown resource":          {object{"resources": []string{api}}, "invalid_target", "is not allowed for client registration"},
		"unknown scope":             {object{"scope": "admin"}, "invalid_scope", "cannot request scope admin"},
		"unknown auth method":       {object{"token_endpoint_auth_method": "tls"}, metadata, "unsupported token_endpoint_auth_method tls"},
		"skip_consent":              {object{"skip_consent": true}, metadata, "skip_consent"},
		"empty name":                {object{"client_name": "  "}, metadata, "client_name cannot be empty"},
		"bare keys":                 {object{"jwks": good["keys"], "token_endpoint_auth_method": "private_key_jwt"}, metadata, "jwks"},
		"no keys":                   {object{"jwks": object{"keys": []any{}}, "token_endpoint_auth_method": "private_key_jwt"}, metadata, "jwks"},
		"private key":               {object{"jwks": changed("d", "x"), "token_endpoint_auth_method": "private_key_jwt"}, metadata, "jwks must contain only public asymmetric keys"},
		"symmetric key":             {object{"jwks": object{"keys": []any{object{"kty": "oct", "k": "x"}}}, "token_endpoint_auth_method": "private_key_jwt"}, metadata, "jwks must contain only public asymmetric keys"},
		"malformed key":             {object{"jwks": changed("x", nil), "token_endpoint_auth_method": "private_key_jwt"}, metadata, "required key parameters"},
		"keys and jwks_uri":         {object{"jwks": good, "jwks_uri": "https://rp.example.com/jwks", "token_endpoint_auth_method": "private_key_jwt"}, metadata, "jwks and jwks_uri are mutually exclusive"},
		"neither":                   {object{"token_endpoint_auth_method": "private_key_jwt"}, metadata, "private_key_jwt requires either jwks or jwks_uri"},
		"jwks_uri http":             {object{"jwks_uri": "http://rp.example.com/jwks", "token_endpoint_auth_method": "private_key_jwt"}, metadata, "HTTPS"},
		"jwks_uri untrusted":        {object{"jwks_uri": "https://rp.example.com/jwks", "token_endpoint_auth_method": "private_key_jwt"}, metadata, "trusted origin"},
		"jwks_uri with credentials": {object{"jwks_uri": "https://user:password@example.com/jwks.json"}, metadata, "credentials"},
		"jwks_uri with fragment":    {object{"jwks_uri": "https://example.com/jwks.json#keys"}, metadata, "fragment"},
		"logout fragment":           {object{"backchannel_logout_uri": backchannel + "#section"}, metadata, "fragment"},
		"logout empty fragment":     {object{"backchannel_logout_uri": backchannel + "#"}, metadata, "fragment"},
		"logout http":               {object{"backchannel_logout_uri": "http://rp.example.com/logout"}, metadata, "HTTPS"},
		"logout http, public":       {object{"backchannel_logout_uri": "http://localhost:5000/logout", "token_endpoint_auth_method": "none"}, metadata, "https"},
		"logout credentials":        {object{"backchannel_logout_uri": "https://user:password@rp.example.com/logout"}, metadata, "credentials"},
		"logout 10.0.0.1":           {object{"backchannel_logout_uri": "https://10.0.0.1/logout"}, metadata, "private or reserved"},
		"logout 127.0.0.1":          {object{"backchannel_logout_uri": "https://127.0.0.1/logout"}, metadata, "private or reserved"},
		"logout link-local":         {object{"backchannel_logout_uri": "https://169.254.169.254/logout"}, metadata, "private or reserved"},
		"logout mapped":             {object{"backchannel_logout_uri": "https://[::ffff:169.254.169.254]/logout"}, metadata, "private or reserved"},
		"logout NAT64":              {object{"backchannel_logout_uri": "https://[64:ff9b::a9fe:a9fe]/logout"}, metadata, "private or reserved"},
		"logout shared":             {object{"backchannel_logout_uri": "https://100.64.0.1/logout"}, metadata, "private or reserved"},
		"logout metadata server":    {object{"backchannel_logout_uri": "https://metadata.google.internal/logout"}, metadata, "private or reserved"},
		"after logout, http":        {object{"post_logout_redirect_uris": []string{"http://rp.example.com/x"}}, uri, ""},
		"after logout, credentials": {object{"post_logout_redirect_uris": []string{"https://user:pw@rp.example.com/x"}}, uri, ""},
	} {
		t.Run("refuses/"+name, func(t *testing.T) {
			t.Parallel()
			in := object{"redirect_uris": []string{callback}}
			maps.Copy(in, tc.change)
			maps.DeleteFunc(in, func(_ string, v any) bool { return v == nil })
			r := wantError(t, e.register(t, e.user, in), 400, tc.code, "")
			if !strings.Contains(string(r.Body), tc.text) {
				t.Errorf("%q is not in %s", tc.text, r.Body)
			}
		})
	}
	t.Run("without a body", func(t *testing.T) {
		t.Parallel()
		if r := e.user.Post(t, "/oauth2/register", nil); r.Status != 400 {
			t.Errorf("answered with %d %s", r.Status, r.Body)
		}
	})
	t.Run("without authentication", func(t *testing.T) {
		t.Parallel()
		for _, in := range []object{{"redirect_uris": []string{callback}}, {"redirect_uris": []string{callback}, "token_endpoint_auth_method": "tls"}} {
			r := e.register(t, nil, in).Want(t, 401)
			if got := r.Decode[object](t); got["error"] != nil || r.Header.Get("WWW-Authenticate") != "Bearer" || r.Header.Get("Cache-Control") != "no-store" {
				t.Errorf("answered with %s and %v", r.Body, r.Header)
			}
		}
	})
	t.Run("keys of a client with a secret", func(t *testing.T) {
		t.Parallel()
		c := e.register(t, e.user, object{"redirect_uris": []string{callback}, "jwks": good}).Want(t, 201).Decode[object](t)
		if !reflect.DeepEqual(c["jwks"], any(good)) || c["client_secret"] == nil {
			t.Errorf("client is %v", c)
		}
	})
}

func TestRegistrationIsOff(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	for _, in := range []object{{"redirect_uris": []string{callback}}, {}, {"redirect_uris": []string{callback}, "token_endpoint_auth_method": "tls"}} {
		r := e.register(t, e.user, in)
		if r.Status == 201 || strings.Contains(string(r.Body), "private_key_jwt") {
			t.Errorf("answered with %d %s", r.Status, r.Body)
		}
		if in["redirect_uris"] != nil {
			wantError(t, r, 403, "access_denied", "Client registration is disabled")
		}
	}
}

func TestRegistrationScopes(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		opened(c)
		c.Scopes = []string{"openid", "read", "write", "admin"}
		c.Registration.Scopes, c.Registration.AdditionalScopes = []string{"openid", "read", "read"}, []string{"write", "read"}
	})
	in := func(scope string) object {
		return object{"redirect_uris": []string{callback}, "token_endpoint_auth_method": "none", "scope": scope}
	}
	if c := e.register(t, nil, in("read")).Want(t, 201).Decode[object](t); c["scope"] != "openid read write" {
		t.Errorf("client is %v", c)
	}
	wantError(t, e.register(t, nil, in("admin")), 400, "invalid_scope", "cannot request scope admin")
}

func TestRegistrationSecretLifetime(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) { opened(c); c.Registration.SecretExpiresIn = 30 * 24 * time.Hour })
	c := e.register(t, nil, object{"redirect_uris": []string{callback}}).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
	if got := time.Unix(*c.SecretExpiresAt, 0); !within(time.Until(got), 30*24*time.Hour, 5*time.Second) {
		t.Errorf("the secret expires at %s", got)
	}
	if c := e.client(t); *c.SecretExpiresAt != 0 {
		t.Errorf("a client of the operator expires at %d", *c.SecretExpiresAt)
	}
}

func TestRegistrationResources(t *testing.T) {
	t.Parallel()
	const more = "https://more.example.com"
	e := start(t, func(c *config) {
		opened(c)
		c.Resources = []oauthprovider.ResourceConfig{{Identifier: api}, {Identifier: more}, {Identifier: "https://private.example.com"}}
		c.Registration.Resources, c.Registration.AdditionalResources = []string{api}, []string{more}
	})
	register := func(t *testing.T, resources ...string) reply {
		return e.register(t, nil, object{"redirect_uris": []string{callback}, "resources": resources})
	}
	c := register(t, more, more, api).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
	if !same(c.Resources, []string{api, more}) || count[oauthprovider.ClientResource](t, e, db.Eq("clientId", c.ClientID)) != 2 {
		t.Errorf("client has %v", c.Resources)
	}
	wantError(t, register(t, "https://private.example.com"), 400, "invalid_target", "requested resource https://private.example.com is not allowed for client registration")
	if c := register(t).Want(t, 201).Decode[oauthprovider.ClientInfo](t); !slices.Equal(c.Resources, []string{api}) {
		t.Errorf("client has %v", c.Resources)
	}
	patch[oauthprovider.Resource](t, e, db.Patch{"disabled": true}, db.Eq("identifier", api))
	wantError(t, register(t), 400, "invalid_target", "requested resource "+api+" is disabled")
}

func TestRegistrationGrants(t *testing.T) {
	t.Parallel()
	const assertion = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	e := start(t, func(c *config) {
		opened(c)
		c.GrantTypes = []string{oauth.GrantAuthorizationCode, oauth.GrantRefreshToken}
	})
	for name, tc := range map[string]struct{ sent, want []string }{
		"unknown one":        {[]string{"authorization_code", "refresh_token", assertion}, []string{"authorization_code", "refresh_token"}},
		"client_credentials": {[]string{"authorization_code", "client_credentials"}, []string{"authorization_code"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := e.register(t, nil, object{"redirect_uris": []string{callback}, "token_endpoint_auth_method": "none", "grant_types": tc.sent}).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
			if !slices.Equal(c.GrantTypes, tc.want) || !slices.Equal(c.ResponseTypes, []string{"code"}) {
				t.Errorf("client has %v and %v", c.GrantTypes, c.ResponseTypes)
			}
		})
	}
	t.Run("nothing in common", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.register(t, nil, object{"redirect_uris": []string{callback}, "token_endpoint_auth_method": "none", "grant_types": []string{assertion}}), 400,
			"invalid_client_metadata", "no mutually supported grant_type among "+assertion)
	})
	t.Run("operators have to know", func(t *testing.T) {
		t.Parallel()
		_, err := e.p.API.AdminCreateClient.Call(t.Context(), oauthprovider.AdminCreateClientInput{ClientMetadata: oauthprovider.ClientMetadata{
			RedirectURIs: []string{callback}, GrantTypes: []string{"authorization_code", assertion},
		}}, as(e.user))
		if wantCallError(t, err, 400, "invalid_client_metadata"); !strings.Contains(err.Error(), "unsupported grant_type "+assertion) {
			t.Errorf("error %v", err)
		}
	})
	t.Run("without authorization_code", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { opened(c); c.GrantTypes = []string{oauth.GrantClientCredentials} })
		for _, types := range []any{nil, []string{"code"}} {
			in := object{"grant_types": []string{"authorization_code", "client_credentials"}}
			if types != nil {
				in["response_types"] = types
			}
			c := e.register(t, e.user, in).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
			if !slices.Equal(c.GrantTypes, []string{"client_credentials"}) || len(c.ResponseTypes) != 0 {
				t.Errorf("client has %v and %v", c.GrantTypes, c.ResponseTypes)
			}
		}
	})
}

func TestAnonymousRegistration(t *testing.T) {
	t.Parallel()
	e := start(t, opened)
	for name, tc := range map[string]struct {
		change object
		check  func(c object) bool
	}{
		"public": {object{"token_endpoint_auth_method": "none"}, func(c object) bool { return c["client_secret"] == nil }},
		"default method": {object{}, func(c object) bool {
			return c["token_endpoint_auth_method"] == "client_secret_basic" && c["client_secret"] != nil
		}},
		"client_secret_post": {object{"token_endpoint_auth_method": "client_secret_post", "application_type": "web"}, func(c object) bool {
			return c["token_endpoint_auth_method"] == "client_secret_post" && c["client_secret"] != nil && c["application_type"] == "web"
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := object{"redirect_uris": []string{callback}}
			maps.Copy(in, tc.change)
			c := e.register(t, nil, in).Want(t, 201).Decode[object](t)
			if !tc.check(c) || c["user_id"] != nil || c["public"] != nil {
				t.Errorf("client is %v", c)
			}
		})
	}
	t.Run("client_credentials", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.register(t, nil, object{"grant_types": []string{"client_credentials"}}), 400, "invalid_client_metadata", "client_credentials grant requires authenticated registration")
	})
	t.Run("whole flow", func(t *testing.T) {
		t.Parallel()
		c := e.register(t, nil, object{"redirect_uris": []string{callback}, "token_endpoint_auth_method": "client_secret_post"}).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
		u := wantPage(t, e.open(t, e.user, &c, nil), "/consent")
		u = wantPage(t, result(t, e.user.Post(t, "/oauth2/consent", object{"accept": true, "oauth_query": u.RawQuery})), callback)
		got := decodeTokens(t, e.token(t, nil, exchange(u.Query().Get("code"), form{"client_id": c.ClientID, "client_secret": c.Secret})))
		if got.TokenType != "Bearer" || got.Scope != "openid" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("without jwt", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { opened(c); c.OpaqueTokens = true }, options{noUser: true})
		wantError(t, e.register(t, nil, object{"redirect_uris": []string{callback}, "backchannel_logout_uri": backchannel}), 400, "invalid_client_metadata", "")
	})
}

func TestRegistrationOwner(t *testing.T) {
	t.Parallel()
	org := organization.New(organization.Config{})
	e := start(t, func(c *config) {
		c.Registration.Enabled = true
		c.ClientOwner = func(_ context.Context, s *betterauth.SessionUser) (string, error) {
			return organization.ActiveOrganizationID(&s.Session), nil
		}
	}, options{plugins: []betterauth.Plugin{org}})
	in := object{"redirect_uris": []string{callback}}
	if c := e.register(t, e.user, in).Want(t, 201).Decode[object](t); c["user_id"] != e.userID(t) || c["reference_id"] != nil {
		t.Errorf("client is %v", c)
	}
	id := e.user.Post(t, "/organization/create", object{"name": "my-org", "slug": "my-org"}).Want(t, 200).Decode[object](t)["id"]
	e.user.Post(t, "/organization/set-active", object{"organizationId": id}).Want(t, 200)
	if c := e.register(t, e.user, in).Want(t, 201).Decode[object](t); c["user_id"] != nil || c["reference_id"] != id {
		t.Errorf("client is %v", c)
	}
}

func TestInitialAccessToken(t *testing.T) {
	t.Parallel()
	var asked betterauthtest.Recorder[oauthprovider.InitialToken]
	e := start(t, func(c *config) {
		c.Registration.Enabled = true
		c.Registration.VerifyToken = func(ctx context.Context, in oauthprovider.InitialToken) (*oauthprovider.InitialGrant, error) {
			_ = asked.Record(ctx, in)
			switch in.Token {
			case "valid":
				return &oauthprovider.InitialGrant{ReferenceID: "infra-provisioner"}, nil
			case "unowned":
				return &oauthprovider.InitialGrant{}, nil
			case "failing":
				return nil, errStore
			case "suspended":
				return nil, oauthprovider.Error(403, "access_denied", "tenant suspended")
			}
			return nil, nil
		}
	}, options{plugins: []betterauth.Plugin{bearer.New(bearer.Config{})}})
	machine := object{
		"client_name": "Machine Client", "grant_types": []string{"client_credentials"}, "client_credentials_scopes": []string{"admin"}, "clientCredentialsScopes": []string{"admin"},
	}

	r := e.register(t, nil, machine, withToken("valid")).Want(t, 201)
	c := r.Decode[object](t)
	if c["reference_id"] != "infra-provisioner" || c["user_id"] != nil || !slices.Equal(texts(c["grant_types"]), []string{"client_credentials"}) ||
		c["token_endpoint_auth_method"] != "client_secret_basic" || c["client_credentials_scopes"] != nil || c["clientCredentialsScopes"] != nil || r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("client is %v", c)
	}
	if got := asked.Last(t); *got.Metadata.Name != "Machine Client" || !slices.Equal(got.Metadata.GrantTypes, []string{"client_credentials"}) {
		t.Errorf("asked about %+v", got.Metadata)
	}
	// Nobody has given it scopes yet.
	if row := only[oauthprovider.Client](t, e, db.Eq("clientId", c["client_id"])); row.MachineScopes == nil || len(row.MachineScopes) != 0 {
		t.Errorf("stored %v", row.MachineScopes)
	}
	info := &oauthprovider.ClientInfo{ClientID: c["client_id"].(string), Secret: c["client_secret"].(string)}
	wantError(t, e.token(t, info, form{"grant_type": "client_credentials"}), 400, "unauthorized_client", "")

	if c := e.register(t, nil, machine, withToken("unowned")).Want(t, 201).Decode[object](t); c["reference_id"] != nil || c["user_id"] != nil {
		t.Errorf("client is %v", c)
	}
	for name, tc := range map[string]struct {
		header    string
		status    int
		code      string
		challenge string
	}{
		"invalid":   {"Bearer wrong", 401, "invalid_token", `Bearer error="invalid_token"`},
		"malformed": {"Bearer valid extra", 400, "invalid_request", `Bearer error="invalid_request"`},
		"failure":   {"Bearer failing", 500, "server_error", ""},
		"suspended": {"Bearer suspended", 403, "access_denied", ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := wantError(t, e.register(t, nil, machine, betterauthtest.WithHeader("Authorization", tc.header)), tc.status, tc.code, "")
			if r.Header.Get("WWW-Authenticate") != tc.challenge || r.Header.Get("Cache-Control") != "no-store" || strings.Contains(string(r.Body), errStore.Error()) {
				t.Errorf("answered with %s and %v", r.Body, r.Header)
			}
		})
	}
	t.Run("without a redirect URI", func(t *testing.T) {
		wantError(t, e.register(t, nil, object{"grant_types": []string{"authorization_code"}}, withToken("valid")), 400, "invalid_redirect_uri", "")
	})
	t.Run("sessions come first", func(t *testing.T) {
		asked.Reset()
		if c := e.register(t, e.user, object{"redirect_uris": []string{callback}}).Want(t, 201).Decode[object](t); c["user_id"] != e.userID(t) || c["reference_id"] != nil {
			t.Errorf("client is %v", c)
		}
		token := e.Client().Post(t, "/sign-in/email", object{"email": betterauthtest.TestUser().Email, "password": betterauthtest.TestUser().Password}).Header.Get("Set-Auth-Token")
		if c := e.register(t, nil, object{"redirect_uris": []string{callback}}, withToken(token)).Want(t, 201).Decode[object](t); c["user_id"] != e.userID(t) {
			t.Errorf("client is %v", c)
		}
		if asked.Len() != 0 {
			t.Error("the token of a session was taken for an initial access token")
		}
	})
	t.Run("not configured", func(t *testing.T) {
		e := start(t, opened, options{noUser: true})
		r := wantError(t, e.register(t, nil, object{"redirect_uris": []string{callback}}, withToken("any")), 401, "invalid_token", "")
		if r.Header.Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
			t.Errorf("headers are %v", r.Header)
		}
	})
}

func TestRedirectURIRules(t *testing.T) {
	t.Parallel()
	type accepted map[string]bool // by application type
	native, both, none := accepted{"native": true}, accepted{"web": true, "native": true}, accepted{}
	e := start(t, opened)
	inferring := start(t, func(c *config) { opened(c); c.Registration.ApplicationType = "infer" })
	for uri, want := range map[string]accepted{
		"https://rp.example.com/callback":              both,
		"http://localhost:54921/callback":              native,
		"http://127.0.0.1:54921/callback":              native,
		"http://[::1]:61234/callback":                  native,
		"com.example.app:/callback":                    native,
		"com.example.app://host/callback":              native,
		"cursor://anysphere.cursor-mcp/oauth/callback": native,
		"file:///callback":                             none,
		"ftp://example.com/callback":                   none,
		"mailto:oauth@example.com":                     none,
		"ws://host/callback":                           none,
		"wss://host/callback":                          none,
		"myapp:/callback":                              none,
		"com.example.app:callback":                     none,
		"com.example.app:///callback":                  none,
		"com..example.app:/callback":                   none,
		"com.example..app:/callback":                   none,
		"com.example.-app:/callback":                   none,
		"com.example.app-:/callback":                   none,
		"https://localhost/callback":                   none,
		"https://localhost:3005/callback":              none,
		"https://localhost./callback":                  none,
		"https://localhost../callback":                 none,
		"http://localhost./callback":                   none,
		"http://localhost../callback":                  none,
		"https://127.0.0.1/callback":                   none,
		"http://127.1/callback":                        none,
		"http://example.com/callback":                  none,
		"http://192.168.1.2/callback":                  none,
		"http://tenant.localhost/callback":             none,
		"http://127.42.7.9:49152/callback":             none,
		"https://user:password@example.com/callback":   none,
		"https://example.com/callback#fragment":        none,
		"javascript:alert(1)":                          none,
		"data:text/html,x":                             none,
		"/relative":                                    none,
	} {
		t.Run(uri, func(t *testing.T) {
			t.Parallel()
			in := func(appType any) object {
				in := object{"redirect_uris": []string{uri}, "token_endpoint_auth_method": "none"}
				if appType != nil {
					in["application_type"] = appType
				}
				return in
			}
			check := func(r reply, ok bool, appType string) {
				t.Helper()
				if !ok {
					wantError(t, r, 400, "invalid_redirect_uri", "")
				} else if c := r.Want(t, 201).Decode[object](t); c["application_type"] != appType {
					t.Errorf("application_type is %v", c["application_type"])
				}
			}
			check(e.register(t, nil, in("native")), want["native"], "native")
			check(e.register(t, nil, in("web")), want["web"], "web")
			check(e.register(t, nil, in(nil)), want["web"], "web") // the default
			inferred := "web"
			if !want["web"] {
				inferred = "native"
			}
			check(inferring.register(t, nil, in(nil)), want["web"] || want["native"], inferred)
			check(inferring.register(t, nil, in("web")), want["web"], "web")
		})
	}
	t.Run("inferred from several", func(t *testing.T) {
		t.Parallel()
		cursor := []string{"cursor://anysphere.cursor-mcp/oauth/callback", "https://www.cursor.com/agents/mcp/oauth/callback", "http://localhost:8787/callback"}
		c := inferring.register(t, nil, object{"client_name": "Cursor", "redirect_uris": cursor, "token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}}).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
		if *c.ApplicationType != "native" || !slices.Equal(c.RedirectURIs, cursor) {
			t.Errorf("client is %+v", c)
		}
		wantError(t, inferring.register(t, nil, object{"redirect_uris": []string{cursor[0], "http://rp.example.com/callback"}}), 400, "invalid_redirect_uri", "")

		u := wantPage(t, inferring.open(t, inferring.user, &c, params{"redirect_uri": cursor[0]}), "/consent")
		u = wantPage(t, result(t, inferring.user.Post(t, "/oauth2/consent", object{"accept": true, "oauth_query": u.RawQuery})), cursor[0])
		decodeTokens(t, inferring.token(t, &c, exchange(u.Query().Get("code"), form{"redirect_uri": cursor[0]})))
	})
	t.Run("native by default", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { opened(c); c.Registration.ApplicationType = "native" }, options{noUser: true})
		c := e.register(t, nil, object{"redirect_uris": []string{"cursor://anysphere.cursor-mcp/oauth/callback"}}).Want(t, 201).Decode[object](t)
		if c["application_type"] != "native" || c["client_secret"] == nil {
			t.Errorf("client is %v", c)
		}
	})
}

// TestAllowHTTPRedirect has a server on a private network.
func TestAllowHTTPRedirect(t *testing.T) {
	t.Parallel()
	const private = "http://rp.internal.example.com/callback"
	e := start(t, func(c *config) {
		opened(c)
		c.AllowHTTPRedirect = func(_ context.Context, u *netURL) (bool, error) {
			if u.Hostname == "broken.example.com" {
				return true, errors.New("policy unavailable")
			}
			return slices.Contains([]string{"rp.internal.example.com", "localhost", "127.0.0.1"}, u.Hostname), nil
		}
	})
	strict := start(t, opened)
	in := func(uri, appType string) object {
		return object{"redirect_uris": []string{uri}, "application_type": appType, "token_endpoint_auth_method": "none"}
	}
	wantError(t, strict.register(t, nil, in(private, "web")), 400, "invalid_redirect_uri", "")
	for uri, ok := range map[string]bool{private: true, "http://localhost:3000/callback": true, "http://other.example.com/callback": false, "http://broken.example.com/callback": false} {
		r := e.register(t, nil, in(uri, "web"))
		if !ok {
			wantError(t, r, 400, "invalid_redirect_uri", "")
			continue
		}
		c := r.Want(t, 201).Decode[oauthprovider.ClientInfo](t)
		patchConsent(t, e, c.ClientID)
		e.grant(t, &c, params{"redirect_uri": uri})
	}
	// The exact names of the loopback interface stay the only ones for apps.
	for _, uri := range []string{"http://localhost./callback", "http://127.1/callback", "http://0x7f.0.0.1/callback"} {
		wantError(t, e.register(t, nil, in(uri, "native")), 400, "invalid_redirect_uri", "")
	}
	e.register(t, nil, in(private, "native")).Want(t, 201)

	t.Run("ports have to match", func(t *testing.T) {
		c := e.client(t, func(in *clientInput) {
			in.RedirectURIs, in.ApplicationType = []string{"http://localhost:3000/callback"}, ptr(oauthprovider.ApplicationWeb)
		})
		wantPage(t, e.open(t, e.user, c, params{"redirect_uri": "http://localhost:3000/callback"}), "http://localhost:3000/callback")
		wantPage(t, e.open(t, e.user, c, params{"redirect_uri": "http://localhost:4000/callback"}), e.BaseURL+"/error")
	})
	// A client that was stored by a more liberal server.
	t.Run("stored", func(t *testing.T) {
		for _, uri := range []string{private, "http://localhost:3000/callback"} {
			c := strict.client(t, func(in *clientInput) { in.ApplicationType = ptr(oauthprovider.ApplicationWeb) })
			patch[oauthprovider.Client](t, strict, db.Patch{"redirectUris": []string{uri}}, db.Eq("clientId", c.ClientID))
			wantPage(t, strict.open(t, strict.user, c, params{"redirect_uri": uri}), strict.BaseURL+"/error")
		}
	})
	t.Run("credentials in the logout URI", func(t *testing.T) {
		for _, uri := range []string{"http://user:pw@rp.internal.example.com/x", "https://user:pw@rp.example.com/x"} {
			change := in(callback, "web")
			change["post_logout_redirect_uris"] = []string{uri}
			wantError(t, e.register(t, nil, change), 400, "invalid_redirect_uri", "")
		}
	})
}

func TestHTTPIssuer(t *testing.T) {
	t.Parallel()
	const issuer = "http://auth.internal.example.com/api/auth"
	e := start(t, nil, options{server: func(c *betterauth.Config) { c.BaseURL = "http://auth.internal.example.com" }})
	doc, err := e.p.API.OpenIDMetadata.Call(t.Context(), betterauth.None{})
	if err != nil || doc.Issuer != issuer {
		t.Errorf("issuer is %q, %v", doc.Issuer, err)
	}
	c := e.client(t)
	u := e.open(t, e.user, c, nil)
	wantQuery(t, u, params{"iss": issuer})
	if got := claimsOf(t, decodeTokens(t, e.token(t, c, exchange(u.Query().Get("code")))).IDToken)["iss"]; got != issuer {
		t.Errorf("iss is %v", got)
	}
}

func TestClientMetadataColumn(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	reserved := object{}
	b := `{"skipConsent":true,"enableEndSession":true,"requirePKCE":true,"clientSecret":"x","referenceId":"x","userId":"x","clientId":"x","applicationType":"native",
		"tokenEndpointAuthMethod":"none","redirectUris":["https://evil.example.com"],"postLogoutRedirectUris":["https://evil.example.com"],"grantTypes":["client_credentials"],
		"responseTypes":["token"],"scopes":["admin"],"clientCredentialsScopes":["admin"],"expiresAt":"2099","createdAt":"2099","updatedAt":"2099","disabled":true,"name":"Injected",
		"uri":"https://evil.example.com","icon":"x","contacts":["x"],"tos":"x","policy":"x","softwareId":"x","softwareVersion":"99","softwareStatement":"x","backchannelLogoutUri":"x",
		"backchannelLogoutSessionRequired":true,"jwks":"x","jwksUri":"x","dpopBoundAccessTokens":true,"subjectType":"pairwise","public":true,"type":"native","metadata":{"nested":"x"},
		"resources":["x"],"client_credentials_scopes":["admin"],"client_id":"x","client_secret":"x","redirect_uris":["x"],"user_id":"x","reference_id":"x"}`
	if err := json.Unmarshal([]byte(b), &reserved); err != nil {
		t.Fatal(err)
	}
	in := maps.Clone(reserved)
	in["custom"], in["nested"] = "preserved", object{"key": "value"}
	c := e.client(t, func(c *clientInput) {
		c.Metadata, c.RedirectURIs, c.ApplicationType = in, []string{"com.example.app:/callback"}, ptr(oauthprovider.ApplicationNative)
	})
	row := only[oauthprovider.Client](t, e)
	if !reflect.DeepEqual(map[string]any(row.Metadata), object{"custom": "preserved", "nested": object{"key": "value"}}) || *row.ApplicationType != "native" {
		t.Errorf("stored %v", row.Metadata)
	}
	body, _ := json.Marshal(c)
	var wire object
	_ = json.Unmarshal(body, &wire)
	if wire["custom"] != "preserved" || wire["application_type"] != "native" || wire["applicationType"] != nil {
		t.Errorf("client is %s", body)
	}
	for name, v := range reserved {
		if reflect.DeepEqual(wire[name], v) {
			t.Errorf("%s was injected", name)
		}
	}
	t.Run("old rows", func(t *testing.T) {
		for text, want := range map[string]oauthprovider.Object{`{"foo":"bar"}`: {"foo": "bar"}, `"{\"foo\":\"bar\"}"`: {"foo": "bar"}, `""`: nil, `null`: nil} {
			var got oauthprovider.Object
			if err := json.Unmarshal([]byte(text), &got); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("%s is read as %v, %v", text, got, err)
			}
		}
	})
}
