// Package organizationtest prepares organizations for tests of applications:
//
//	owner := betterauthtest.AddUser(t, auth)
//	org := organizationtest.Add(t, auth)
//	organizationtest.AddMember(t, auth, org.ID, owner.ID, "owner")
//
// The functions write to the database without checks, hooks and limits. They work
// with any server that has the organization plugin, and an error fails the test.
package organizationtest

import (
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Add stores an organization without members. The functions may change it before.
// It has a slug of its own, made from the name.
func Add(tb testing.TB, auth *betterauth.Auth, change ...func(*organization.Organization)) *organization.Organization {
	tb.Helper()
	o := &organization.Organization{Name: "Test Organization", CreatedAt: time.Now()}
	for _, f := range change {
		f(o)
	}
	if o.Slug == "" {
		o.Slug = strings.ToLower(strings.Join(strings.Fields(o.Name), "-") + "-" + secret.RandomString(8))
	}
	return betterauthtest.Add(tb, auth, o)
}

// AddMember makes a user a member. The default role is "member".
func AddMember(tb testing.TB, auth *betterauth.Auth, organizationID, userID string, roles ...string) *organization.Member {
	tb.Helper()
	if len(roles) == 0 {
		roles = []string{"member"}
	}
	return betterauthtest.Add(tb, auth, &organization.Member{
		OrganizationID: organizationID, UserID: userID, Role: organization.JoinRoles(roles...), CreatedAt: time.Now(),
	})
}

// Delete removes an organization with its members and invitations, if the database
// outlives the test.
func Delete(tb testing.TB, auth *betterauth.Auth, id string) {
	tb.Helper()
	ctx, conn, of := tb.Context(), auth.DB(), db.Eq("organizationId", id)
	_, err := conn.Delete[organization.Member](ctx, of)
	if err == nil {
		_, err = conn.Delete[organization.Invitation](ctx, of)
	}
	if err == nil {
		_, err = conn.Delete[organization.Organization](ctx, db.Eq("id", id))
	}
	if err != nil {
		tb.Fatalf("delete the organization %q: %v", id, err)
	}
}
