package organizationtest_test

import (
	"errors"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization/organizationtest"
)

func TestOrganization(t *testing.T) {
	t.Parallel()
	plugin := organization.New(organization.Config{})
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, plugin) })
	ctx := t.Context()

	org := organizationtest.Add(t, srv.Auth)
	if org.ID == "" || org.Name != "Test Organization" || !strings.HasPrefix(org.Slug, "test-organization-") || org.CreatedAt.IsZero() {
		t.Errorf("%+v", org)
	}
	custom := organizationtest.Add(t, srv.Auth, func(o *organization.Organization) { o.Name, o.Slug = "Custom Org", "custom-org" })
	if custom.Name != "Custom Org" || custom.Slug != "custom-org" {
		t.Errorf("%+v", custom)
	}

	admin, reader := betterauthtest.AddUser(t, srv.Auth), betterauthtest.AddUser(t, srv.Auth)
	m := organizationtest.AddMember(t, srv.Auth, org.ID, admin.ID, "admin")
	if m.UserID != admin.ID || m.OrganizationID != org.ID || m.Role != "admin" {
		t.Errorf("%+v", m)
	}
	if m := organizationtest.AddMember(t, srv.Auth, org.ID, reader.ID); m.Role != "member" {
		t.Errorf("%+v", m)
	}
	list := srv.SignedInAs(t, admin.ID).Get(t, "/organization/list").Want(t, 200).Decode[[]organization.Organization](t)
	if len(list) != 1 || list[0].ID != org.ID {
		t.Errorf("%+v", list)
	}
	srv.SignedInAs(t, admin.ID).Post(t, "/organization/invite-member", map[string]any{"organizationId": org.ID, "email": "new@example.com", "role": "member"}).Want(t, 200)

	organizationtest.Delete(t, srv.Auth, org.ID)
	if _, err := plugin.Member(ctx, org.ID, admin.ID); err == nil {
		t.Error("the member is still there")
	}
	if n, err := srv.DB().Count[organization.Invitation](ctx); n != 0 || err != nil {
		t.Errorf("%d invitations, %v", n, err)
	}
	if _, err := srv.DB().First[organization.Organization](ctx, db.Eq("id", org.ID)); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("%v", err)
	}
	if _, err := srv.DB().First[organization.Organization](ctx, db.Eq("id", custom.ID)); err != nil {
		t.Errorf("another organization: %v", err)
	}
}
