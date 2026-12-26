package apikey_test

import (
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

// team is a server whose test user owns an organization.
type team struct {
	*site
	organizations *organization.Plugin
	id            string
}

func newTeam(t *testing.T, roles access.Roles, c apikey.Config) *team {
	t.Helper()
	tm := &team{organizations: organization.New(organization.Config{Roles: roles})}
	tm.site = newSite(t, c, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, tm.organizations) })
	tm.id = tm.found(t, "acme")
	return tm
}

func (tm *team) found(t *testing.T, slug string) string {
	t.Helper()
	return tm.user.Post(t, "/organization/create", body{"name": slug, "slug": slug}).Want(t, 200).Decode[struct {
		ID string `json:"id"`
	}](t).ID
}

// join signs up a user, as a member if it gets a role.
func (tm *team) join(t *testing.T, name, role string) *betterauthtest.Client {
	t.Helper()
	c := tm.Client()
	c.SignUp(t, betterauthtest.Credentials{Name: name, Email: name + "@example.com", Password: "password1234"})
	if role != "" {
		u, err := tm.Users.ByEmail(t.Context(), name+"@example.com")
		if err != nil {
			t.Fatal(err)
		}
		if err := tm.DB().Insert(t.Context(), &organization.Member{OrganizationID: tm.id, UserID: u.ID, Role: role, CreatedAt: u.CreatedAt}); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

var orgConfig = apikey.Config{ID: "user-keys", Prefix: "usr_", Additional: []apikey.Kind{
	{ID: "org-keys", Prefix: "org_", Owner: apikey.OwnerOrganization},
	{ID: "org-internal", Prefix: "int_", Owner: apikey.OwnerOrganization},
}}

func TestOrganizationKeys(t *testing.T) {
	t.Parallel()
	tm := newTeam(t, nil, orgConfig)
	own := tm.create(t, apikey.CreateInput{ConfigID: "user-keys"})
	if own.ReferenceID != tm.userID || *own.Prefix != "usr_" {
		t.Errorf("%+v", own)
	}
	r := tm.post(t, body{"configId": "org-keys", "organizationId": tm.id, "name": "shared"}).Want(t, 200)
	k := r.Decode[struct {
		apikey.Key
		Secret string `json:"key"`
	}](t)
	if k.ReferenceID != tm.id || k.ConfigID != "org-keys" || *k.Prefix != "org_" {
		t.Errorf("%+v", k)
	}
	tm.post(t, body{"configId": "org-internal", "organizationId": tm.id}).Want(t, 200)
	tm.post(t, body{"configId": "org-keys"}).WantError(t, 400, apikey.ErrOrganizationIDRequired)
	_, err := tm.keys.API.Create.Call(t.Context(), apikey.CreateInput{ConfigID: "org-keys", OrganizationID: tm.id})
	wantError(t, err, 401, apikey.ErrUnauthorizedSession)
	if _, err := tm.keys.API.Create.Call(t.Context(), apikey.CreateInput{ConfigID: "org-keys", OrganizationID: tm.found(t, "other"), UserID: tm.userID}); err != nil {
		t.Error(err)
	}

	list := func(query string) (ids []string) {
		for _, k := range tm.user.Get(t, "/api-key/list"+query).Want(t, 200).Decode[apikey.ListResult](t).Keys {
			ids = append(ids, k.ConfigID)
		}
		return ids
	}
	if ids := list(""); len(ids) != 1 || ids[0] != "user-keys" {
		t.Errorf("keys of the user %v", ids)
	}
	if ids := list("?organizationId=" + tm.id); len(ids) != 2 {
		t.Errorf("keys of the organization %v", ids)
	}
	if ids := list("?configId=org-keys&organizationId=" + tm.id); len(ids) != 1 || ids[0] != "org-keys" {
		t.Errorf("keys of one configuration %v", ids)
	}

	for _, v := range []struct{ key, configID, owner string }{{own.Secret, "user-keys", tm.userID}, {k.Secret, "org-keys", tm.id}} {
		if got, err := tm.keys.Verify(t.Context(), apikey.VerifyInput{Key: v.key, ConfigID: v.configID}); err != nil || got.ReferenceID != v.owner {
			t.Errorf("%+v, %v", got, err)
		}
	}

	ref := "configId=org-keys&id=" + k.ID
	if got := tm.user.Get(t, "/api-key/get?"+ref).Want(t, 200).Decode[apikey.Key](t); *got.Name != "shared" || got.ReferenceID != tm.id {
		t.Errorf("%+v", got)
	}
	tm.user.Get(t, "/api-key/get?configId=user-keys&id="+k.ID).WantError(t, 404, apikey.ErrKeyNotFound)
	tm.user.Post(t, "/api-key/update", body{"configId": "user-keys", "keyId": k.ID, "name": "x"}).WantError(t, 404, apikey.ErrKeyNotFound)
	if got := tm.user.Post(t, "/api-key/update", body{"configId": "org-keys", "keyId": k.ID, "name": "renamed", "enabled": false}).Want(t, 200).Decode[apikey.Key](t); *got.Name != "renamed" || got.Enabled || got.ReferenceID != tm.id {
		t.Errorf("%+v", got)
	}
	tm.user.Post(t, "/api-key/delete", body{"configId": "org-keys", "keyId": k.ID}).Want(t, 200)
	_, err = tm.keys.Verify(t.Context(), apikey.VerifyInput{Key: k.Secret, ConfigID: "org-keys"})
	wantError(t, err, 401, apikey.ErrInvalidKey)
}

func TestOrganizationPermissions(t *testing.T) {
	t.Parallel()
	control := access.New(organization.Statements(), apikey.KeyCreate, apikey.KeyRead, apikey.KeyUpdate, apikey.KeyDelete)
	roles := access.Roles{
		"owner":  organization.OwnerRole(),
		"admin":  control.MustRole(organization.AdminRole(), apikey.KeyCreate, apikey.KeyRead, apikey.KeyUpdate, apikey.KeyDelete),
		"member": control.MustRole(organization.MemberRole(), apikey.KeyRead),
		"guest":  control.MustRole(organization.MemberRole()),
	}
	tm := newTeam(t, roles, orgConfig)
	k := tm.create(t, apikey.CreateInput{ConfigID: "org-keys", OrganizationID: tm.id})
	for role, tc := range map[string]struct {
		read, write int
		refusal     *betterauth.Error
	}{
		"":       {403, 403, apikey.ErrNotMember},
		"guest":  {403, 403, apikey.ErrInsufficientPermissions},
		"member": {200, 403, apikey.ErrInsufficientPermissions},
		"admin":  {200, 200, nil},
		"owner":  {200, 200, nil},
	} {
		t.Run("role "+role, func(t *testing.T) {
			c := tm.join(t, "user-"+role, role)
			check := func(r *betterauthtest.Reply, status int) *betterauthtest.Reply {
				t.Helper()
				if status == 200 {
					return r.Want(t, 200)
				}
				return r.WantError(t, status, tc.refusal)
			}
			check(c.Get(t, "/api-key/list?organizationId="+tm.id), tc.read)
			check(c.Get(t, "/api-key/get?configId=org-keys&id="+k.ID), tc.read)
			check(c.Post(t, "/api-key/update", body{"configId": "org-keys", "keyId": k.ID, "name": "x"}), tc.write)
			created := check(c.Post(t, "/api-key/create", body{"configId": "org-keys", "organizationId": tm.id}), tc.write)
			id := k.ID
			if tc.write == 200 {
				id = created.Decode[apikey.Key](t).ID
			}
			check(c.Post(t, "/api-key/delete", body{"configId": "org-keys", "keyId": id}), tc.write)
		})
	}
}

func TestOrganizationSessions(t *testing.T) {
	t.Parallel()
	tm := newTeam(t, nil, apikey.Config{ID: "user-keys", EnableSessions: true, Headers: []string{"X-User-Key"}, Additional: []apikey.Kind{
		{ID: "org-keys", Owner: apikey.OwnerOrganization, EnableSessions: true},
	}})
	shared, own := tm.create(t, apikey.CreateInput{ConfigID: "org-keys", OrganizationID: tm.id}), tm.create(t, apikey.CreateInput{ConfigID: "user-keys"})
	tm.Client().Get(t, "/get-session", betterauthtest.WithHeader("X-API-Key", shared.Secret)).WantError(t, 401, apikey.ErrInvalidReference)
	if got := tm.Client().Get(t, "/get-session", betterauthtest.WithHeader("X-User-Key", own.Secret)).Want(t, 200).Decode[sessionState](t); got.User.ID != tm.userID {
		t.Errorf("%+v", got)
	}
	// A key may do what its user can, except for operations that need somebody who is
	// signed in at the moment.
	key := betterauthtest.WithHeader("X-User-Key", own.Secret)
	if list := tm.Client().Get(t, "/organization/list", key).Want(t, 200).Decode[[]map[string]any](t); len(list) != 1 || list[0]["id"] != tm.id {
		t.Errorf("organizations %v", list)
	}
	tm.Client().Post(t, "/organization/invite-member", body{"organizationId": tm.id, "email": "invitee@example.com", "role": "member"}, key).Want(t, 401)
}

func TestWithoutOrganizationPlugin(t *testing.T) {
	t.Parallel()
	s := newSite(t, orgConfig)
	s.post(t, body{"configId": "org-keys", "organizationId": "x"}).WantError(t, 500, apikey.ErrOrganizationsRequired)
}
