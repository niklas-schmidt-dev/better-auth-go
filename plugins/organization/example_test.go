package organization_test

import (
	"context"
	"fmt"
	"log"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

// The permissions of the application, next to those of the plugin.
const (
	ProjectCreate access.Permission = "project:create"
	ProjectDelete access.Permission = "project:delete"
)

func Example() {
	ctx := context.Background()
	org := organization.New(organization.Config{
		SendInvitation: func(ctx context.Context, m organization.InvitationMail) error {
			return sendMail(ctx, m.Email, m.Inviter.Name+" invites you to "+m.Organization.Name, "https://app.example.com/invitations/"+m.ID)
		},
	})
	auth, err := betterauth.New(ctx, betterauth.Config{Plugins: []betterauth.Plugin{org}})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx)

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", auth)
	mux.Handle("DELETE /projects/{id}", org.RequireMember(ProjectDelete)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m, _ := organization.MembershipFrom(r.Context())
		fmt.Fprintf(w, "%s deletes a project of %s", m.Member.UserID, m.Organization.Name)
	})))
}

// The application adds permissions, limits, teams and a column.
func ExampleConfig() {
	control := access.New(organization.Statements(), ProjectCreate, ProjectDelete)
	_ = organization.New(organization.Config{
		Control: control,
		Roles: access.Roles{
			"owner":  control.MustRole(control), // everything
			"admin":  control.MustRole(organization.AdminRole(), ProjectCreate, ProjectDelete),
			"member": control.MustRole(organization.MemberRole(), ProjectCreate),
		},
		MaxMembersFunc: func(_ context.Context, in organization.MaxMembersInput) (int, error) {
			if in.Organization.Extra["plan"] == "business" {
				return -1, nil // no limit
			}
			return 10, nil
		},
		Teams:        organization.Teams{Enabled: true, MaxMembers: 20},
		DynamicRoles: organization.DynamicRoles{Enabled: true},
		Hooks: organization.Hooks{
			BeforeCreateOrganization: func(_ context.Context, e *organization.OrganizationEvent) error {
				if e.Organization.Slug == "admin" {
					return &betterauth.Error{Status: http.StatusBadRequest, Code: "SLUG_RESERVED", Message: "This name is reserved"}
				}
				return nil
			},
		},
		Tables: organization.Tables{Organization: db.TableOptions{
			Extra: []*db.Column{{Name: "plan", Kind: db.KindString, Nullable: true, ReadOnly: true}},
		}},
	})
}

func sendMail(context.Context, string, string, string) error { return nil }
