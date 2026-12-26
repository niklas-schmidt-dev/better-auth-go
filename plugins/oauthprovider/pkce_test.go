package oauthprovider_test

import (
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

func TestPKCE(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	none := params{"code_challenge": "-", "code_challenge_method": "-"}
	with := func(name, value string, more ...string) params {
		p := params{name: value, "code_challenge": "-", "code_challenge_method": "-"}
		for i := 0; i < len(more); i += 2 {
			p[more[i]] = more[i+1]
		}
		return p
	}
	confidential, optional := e.client(t), e.client(t, noPKCE)
	optionalPublic := e.client(t, public, func(in *clientInput) { in.RequirePKCE = ptr(false) })
	const (
		forPublic  = "pkce is required for public clients"
		forClient  = "pkce is required for this client"
		forOffline = "pkce or OIDC nonce is required when requesting offline_access scope"
	)
	for name, tc := range map[string]struct {
		client  *oauthprovider.ClientInfo
		change  params
		problem string
	}{
		"public client":                      {e.client(t, public), none, forPublic},
		"public client with PKCE":            {e.client(t, public), nil, ""},
		"confidential client":                {confidential, none, forClient},
		"confidential client with PKCE":      {confidential, nil, ""},
		"opted out, public":                  {optionalPublic, none, forPublic},
		"opted out":                          {optional, none, ""},
		"offline_access alone":               {optional, with("scope", "openid offline_access"), forOffline},
		"offline_access with nonce":          {optional, with("scope", "openid offline_access", "nonce", "n-1"), ""},
		"offline_access with nonce, no OIDC": {optional, with("scope", "offline_access", "nonce", "n-1"), forOffline},
		"offline_access with PKCE":           {optional, params{"scope": "openid offline_access"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tc.problem == "" {
				e.grant(t, tc.client, tc.change)
				return
			}
			u := wantPage(t, e.open(t, e.user, tc.client, tc.change), callback)
			wantQuery(t, u, params{"error": "invalid_request", "error_description": tc.problem, "code": ""})
		})
	}
	t.Run("verifier left out", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.token(t, optional, exchange(e.code(t, optional, nil), form{"code_verifier": "-"})), 400, "invalid_request", "code_verifier required because PKCE was used in authorization")
	})
	t.Run("verifier without a challenge", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.token(t, optional, exchange(e.code(t, optional, none))), 400, "invalid_request", "code_verifier provided but PKCE was not used in authorization")
	})
	t.Run("other verifier", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.token(t, optional, exchange(e.code(t, optional, nil), form{"code_verifier": "other-verifier-0123456789-0123456789-0123456789"})), 400, "invalid_grant", "code verification failed")
	})
	t.Run("setting is returned", func(t *testing.T) {
		t.Parallel()
		for _, required := range []bool{true, false} {
			c := e.client(t, func(in *clientInput) { in.RequirePKCE = &required })
			if c.RequirePKCE == nil || *c.RequirePKCE != required {
				t.Errorf("require_pkce is %v, want %t", c.RequirePKCE, required)
			}
		}
	})
}

func TestPKCEOfRegisteredClients(t *testing.T) {
	t.Parallel()
	metadata := map[string]any{"redirect_uris": []string{callback}, "require_pkce": false}
	none := params{"code_challenge": "-", "code_challenge_method": "-"}
	create := func(t *testing.T, e *env, path string, in map[string]any) *oauthprovider.ClientInfo {
		r := e.user.Post(t, path, in)
		if r.Status != 200 && r.Status != 201 {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
		c := r.Decode[oauthprovider.ClientInfo](t)
		patchConsent(t, e, c.ClientID)
		return &c
	}
	t.Run("cannot opt out", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { c.Registration.Enabled = true })
		for _, path := range []string{"/oauth2/register", "/oauth2/create-client"} {
			u := wantPage(t, e.open(t, e.user, create(t, e, path, metadata), none), callback)
			wantQuery(t, u, params{"error": "invalid_request", "error_description": "pkce is required for this client"})
		}
	})
	t.Run("policy of the server", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { c.Registration.Enabled, c.Registration.OptionalPKCE = true, true })
		c := create(t, e, "/oauth2/register", map[string]any{"redirect_uris": []string{callback}})
		if c.RequirePKCE == nil || *c.RequirePKCE {
			t.Errorf("require_pkce is %v", c.RequirePKCE)
		}
		e.grant(t, c, none)
		c = create(t, e, "/oauth2/register", map[string]any{"redirect_uris": []string{callback}, "token_endpoint_auth_method": "none"})
		u := wantPage(t, e.open(t, e.user, c, none), callback)
		wantQuery(t, u, params{"error": "invalid_request", "error_description": "pkce is required for public clients"})
	})
}
