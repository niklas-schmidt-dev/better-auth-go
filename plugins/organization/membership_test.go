package organization_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

func TestRequireMember(t *testing.T) {
	t.Parallel()
	const createProject access.Permission = "project:create"
	a := start(t, organization.Config{Control: access.New(organization.Statements(), createProject), DynamicRoles: organization.DynamicRoles{Enabled: true}})
	o := a.create(t, a.owner, "acme")
	bob, carol, outsider := a.person(t, "bob@example.com"), a.person(t, "carol@example.com"), a.person(t, "outsider@example.com")
	a.join(t, o.ID, bob, "admin")
	a.insert(t, &organization.DynamicRole{OrganizationID: o.ID, Name: "builder", Permission: access.Of(createProject)})
	m := a.join(t, o.ID, carol, "member")
	a.set[organization.Member](t, db.Patch{"role": "member,builder"}, db.Eq("id", m.ID))

	mux := http.NewServeMux()
	show := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m, ok := organization.MembershipFrom(r.Context())
		s, signedIn := betterauth.SessionFrom(r.Context())
		if !ok || !signedIn || m.Member.UserID != s.User.ID {
			t.Error("the handler does not know who called")
			return
		}
		fmt.Fprintf(w, "%s %s %t", m.Organization.Slug, m.Member.Role, m.Allows(createProject))
	})
	mux.Handle("GET /home", a.org.RequireMember()(show))
	mux.Handle("GET /invite", a.org.RequireMember(organization.InvitationCreate)(show))
	mux.Handle("GET /build", a.org.RequireMember(access.Any(organization.Delete, createProject))(show))
	mux.Handle("GET /{org}/home", a.org.RequireMemberOf(func(r *http.Request) string { return r.PathValue("org") })(show))

	for _, tt := range []struct {
		by     *person
		path   string
		status int
		want   string // the body or the error code
	}{
		{nil, "/home", 401, "UNAUTHORIZED"},
		{outsider, "/home", 400, "NO_ACTIVE_ORGANIZATION"},
		{outsider, "/" + o.ID + "/home", 403, "YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION"},
		{carol, "/unknown/home", 403, "YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION"},
		{carol, "/" + o.ID + "/home", 200, "acme member,builder true"},
		{carol, "/home", 200, "acme member,builder true"},
		{carol, "/invite", 403, "FORBIDDEN"},
		{carol, "/build", 200, "acme member,builder true"},
		{bob, "/invite", 200, "acme admin false"},
		{bob, "/build", 403, "FORBIDDEN"},
		{a.owner, "/build", 200, "acme owner false"},
	} {
		c := betterauthtest.NewClient(mux, betterauthtest.BaseURL, nil)
		if tt.by != nil {
			c.SetHeader("Cookie", tt.by.Header().Get("Cookie"))
		}
		r := c.Get(t, tt.path).Want(t, tt.status)
		if got := string(r.Body); tt.status == 200 && got != tt.want || tt.status != 200 && r.Code() != tt.want {
			t.Errorf("%s: %s, want %s", tt.path, got, tt.want)
		}
	}
	// Somebody who was removed keeps the organization in the session.
	call(t, a.org.API.RemoveMember, a.owner, organization.RemoveMemberInput{MemberIDOrEmail: m.ID})
	c := betterauthtest.NewClient(mux, betterauthtest.BaseURL, nil)
	c.SetHeader("Cookie", carol.Header().Get("Cookie"))
	c.Get(t, "/home").WantError(t, http.StatusForbidden, organization.ErrNotMember)
}

// billing is a plugin that builds on organizations.
type billing struct {
	invoices *betterauth.Endpoint[invoicesInput, *organization.Member]
	roles    []string
}

type invoicesInput struct {
	OrganizationID string `query:"organizationId" check:"optional"`
}

func (*billing) ID() string { return "billing" }

func (p *billing) Register(reg *betterauth.Registry) error {
	id := func(r *betterauth.Request) string { return r.Input().(*invoicesInput).OrganizationID }
	p.invoices = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listInvoices", Methods: []string{http.MethodGet}, Path: "/billing/invoices",
		Use: []betterauth.Middleware{betterauth.NeedSession, organization.NeedRole(id, p.roles...)},
	}, func(ctx context.Context, _ *betterauth.Request, _ *invoicesInput) (*organization.Member, error) {
		m, ok := organization.MembershipFrom(ctx)
		if !ok || m.Organization == nil {
			return nil, errors.New("the handler does not know who called")
		}
		return m.Member, nil
	})
	reg.Endpoint(p.invoices)
	return nil
}

func TestNeedRole(t *testing.T) {
	t.Parallel()
	p := &billing{roles: []string{"admin", "billing"}}
	a := start(t, organization.Config{}, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, p) })
	o := a.create(t, a.owner, "acme")
	bob := a.person(t, "bob@example.com")
	a.join(t, o.ID, bob, "member", "admin")
	in := invoicesInput{OrganizationID: o.ID}
	if m := call(t, p.invoices, bob, in); m.UserID != bob.ID || m.Role != "member,admin" {
		t.Errorf("the endpoint sees %+v", m)
	}
	for _, tt := range []struct {
		by      *person
		in      invoicesInput
		status  int
		message string
	}{
		{a.owner, in, 403, "Insufficient role for this operation"},
		{a.person(t, "outsider@example.com"), in, 403, "Not a member of this organization"},
		{bob, invoicesInput{}, 400, "Missing required parameter: organizationId"},
	} {
		if err := refused(t, p.invoices, tt.by, tt.in, tt.status, nil); err.Message != tt.message {
			t.Errorf("message %q, want %q", err.Message, tt.message)
		}
	}
	a.Client().Get(t, "/billing/invoices?organizationId="+o.ID).Want(t, http.StatusUnauthorized)

	alone := &billing{}
	b := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, alone) })
	b.SignIn(t).Get(t, "/billing/invoices?organizationId=x").Want(t, http.StatusBadRequest)
}

func TestMembership(t *testing.T) {
	t.Parallel()
	const createKey access.Permission = "apiKey:create"
	control := access.New(organization.Statements(), createKey)
	a := start(t, organization.Config{Control: control, Roles: access.Roles{
		"owner": organization.OwnerRole(), "admin": control.MustRole(organization.AdminRole(), createKey), "member": organization.MemberRole(),
	}})
	o := a.create(t, a.owner, "acme")
	admin, member := a.person(t, "admin@example.com"), a.person(t, "member@example.com")
	a.join(t, o.ID, admin, "member", "admin")
	a.join(t, o.ID, member, "member")
	for _, tt := range []struct {
		p                *person
		allowed, creator bool
	}{
		{admin, true, false}, {member, false, false},
		{a.owner, false, true}, // the role does not name the permission
	} {
		m, err := a.org.Membership(t.Context(), o.ID, tt.p.ID)
		if err != nil || m.Allows(createKey) != tt.allowed || m.IsCreator() != tt.creator || !m.Allows() {
			t.Errorf("%s: %+v, %v", tt.p.Email, m, err)
		}
	}
	if m, err := a.org.Membership(t.Context(), o.ID, a.person(t, "outsider@example.com").ID); !errors.Is(err, organization.ErrNotMember) {
		t.Errorf("outsider: %+v, %v", m, err)
	}
}

func TestDisabledFeatures(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	// Endpoints of features that are off do not exist.
	for _, path := range []string{"/organization/list-teams", "/organization/list-roles"} {
		a.owner.Get(t, path).Want(t, http.StatusNotFound)
	}
}
