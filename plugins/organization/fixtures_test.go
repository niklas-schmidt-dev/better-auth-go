package organization_test

import (
	"errors"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

// TestFixtures shows how the tests of an application prepare organizations: with
// betterauthtest.Add, which stores a row without checks, hooks and limits.
func TestFixtures(t *testing.T) {
	t.Parallel()
	org := organization.New(organization.Config{})
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, org) })

	acme := betterauthtest.Add(t, srv.Auth, &organization.Organization{Name: "Acme", Slug: "acme", CreatedAt: time.Now()})
	owner := betterauthtest.AddUser(t, srv.Auth)
	betterauthtest.Add(t, srv.Auth, &organization.Member{OrganizationID: acme.ID, UserID: owner.ID, Role: "owner", CreatedAt: time.Now()})

	browser := srv.SignInAs(t, owner.ID)
	if list := browser.Get(t, "/organization/list").Want(t, 200).Decode[[]organization.Organization](t); len(list) != 1 || list[0].ID != acme.ID || list[0].Name != "Acme" {
		t.Errorf("organizations %+v", list)
	}
	browser.Post(t, "/organization/invite-member", map[string]any{"organizationId": acme.ID, "email": "new@example.com", "role": "member"}).Want(t, 200)

	browser.Post(t, "/organization/delete", map[string]any{"organizationId": acme.ID}).Want(t, 200)
	if _, err := srv.DB().First[organization.Organization](t.Context(), db.Eq("id", acme.ID)); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("the organization is still there: %v", err)
	}
	if n, err := srv.DB().Count[organization.Member](t.Context()); n != 0 || err != nil {
		t.Errorf("%d members, %v", n, err)
	}
}
