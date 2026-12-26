package organization_test

import (
	"context"
	"fmt"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

// The permissions of the application, next to those of the plugin.
const (
	CreateProject access.Permission = "project:create"
	DeleteProject access.Permission = "project:delete"
)

func Example() {
	control := access.New(organization.DefaultControl, CreateProject, DeleteProject)
	org := organization.New(organization.Config{
		Control: control,
		Roles: access.Roles{
			"owner":  control.MustRole(control), // everything
			"admin":  control.MustRole(organization.AdminRole, CreateProject, DeleteProject),
			"member": control.MustRole(organization.MemberRole, CreateProject),
		},
		Teams:        organization.Teams{Enabled: true, MaxMembers: 20},
		DynamicRoles: organization.DynamicRoles{Enabled: true},
		SendInvitation: func(ctx context.Context, m organization.InvitationMail) error {
			return sendMail(ctx, m.Email, m.Inviter.Name+" invites you to "+m.Organization.Name, "https://app.example.com/invitations/"+m.ID)
		},
		Hooks: organization.Hooks{
			BeforeCreateOrganization: func(_ context.Context, e *organization.OrganizationEvent) error {
				if e.Organization.Slug == "admin" {
					return &betterauth.Error{Status: http.StatusBadRequest, Code: "SLUG_RESERVED", Message: "This name is reserved"}
				}
				return nil
			},
		},
		Tables: organization.Tables{Organization: db.TableOptions{
			Extra: []*db.Column{{Name: "vatNumber", Kind: db.KindString, Nullable: true}},
		}},
	})
	_ = betterauth.Config{Plugins: []betterauth.Plugin{org}}

	mux := http.NewServeMux()
	mux.Handle("DELETE /projects/{id}", org.RequirePermission(DeleteProject)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m, _ := organization.MembershipFrom(r.Context())
		fmt.Fprintf(w, "%s deletes a project of %s", m.Member.UserID, m.Organization.Name)
	})))
}

func sendMail(context.Context, string, string, string) error { return nil }
