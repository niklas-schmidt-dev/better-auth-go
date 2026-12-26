package organization_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

// app is a server with the plugin and the test user, who has no organization.
type app struct {
	*betterauthtest.Instance
	org   *organization.Plugin
	owner *person
}

// person is a user with a session.
type person struct {
	*betterauthtest.Client
	ID    string
	Email string
}

func start(t testing.TB, c organization.Config, configure ...func(*betterauth.Config)) *app {
	t.Helper()
	return startOn(t, betterauthtest.Options{}, c, configure...)
}

func startOn(t testing.TB, o betterauthtest.Options, c organization.Config, configure ...func(*betterauth.Config)) *app {
	t.Helper()
	p := organization.New(c)
	srv := o.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) { c.Plugins = append(c.Plugins, p) }}, configure...)...)
	a := &app{Instance: srv, org: p}
	a.owner = a.person(t, betterauthtest.TestUser().Email)
	return a
}

// person signs in the user with an address, who signs up first unless it is the
// test user.
func (a *app) person(t testing.TB, email string) *person {
	t.Helper()
	c := a.Client()
	if email == betterauthtest.TestUser().Email {
		c.SignIn(t, email, betterauthtest.TestUser().Password)
	} else {
		c.SignUp(t, betterauthtest.Credentials{Name: email, Email: email, Password: "password123"})
	}
	u, err := a.Users.ByEmail(t.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	return &person{Client: c, ID: u.ID, Email: u.Email}
}

// verified is person with a verified address.
func (a *app) verified(t testing.TB, email string) *person {
	t.Helper()
	p := a.person(t, email)
	if _, err := a.Users.Update(t.Context(), p.ID, db.Patch{"emailVerified": true}); err != nil {
		t.Fatal(err)
	}
	return p
}

// as passes the headers of a person, or none for nil.
func as(p *person) []betterauth.CallOption {
	if p == nil {
		return nil
	}
	return []betterauth.CallOption{betterauth.WithHeader(p.Header())}
}

// call runs an endpoint that has to succeed.
func call[In, Out any](t testing.TB, e *betterauth.Endpoint[In, Out], p *person, in In) Out {
	t.Helper()
	out, err := e.Call(t.Context(), in, as(p)...)
	if err != nil {
		t.Fatalf("%s: %v", e.Describe().Name, err)
	}
	return out
}

// refused runs an endpoint that has to fail with a status and, unless it is nil,
// an error code.
func refused[In, Out any](t testing.TB, e *betterauth.Endpoint[In, Out], p *person, in In, status int, code *betterauth.Error) *betterauth.Error {
	t.Helper()
	_, err := e.Call(t.Context(), in, as(p)...)
	got, ok := errors.AsType[*betterauth.Error](err)
	if !ok || got.Status != status || code != nil && got.Code != code.Code || code == nil && got.Code != "" {
		want := "no code"
		if code != nil {
			want = code.Code
		}
		t.Fatalf("%s: got %+v (%v), want status %d with %s", e.Describe().Name, got, err, status, want)
	}
	return got
}

// create makes an organization of p, which becomes the active one.
func (a *app) create(t testing.TB, p *person, slug string) *organization.CreateResult {
	t.Helper()
	return new(call(t, a.org.API.Create, p, organization.CreateInput{Name: slug, Slug: slug}))
}

// join adds p to an organization, which becomes the active one.
func (a *app) join(t testing.TB, organizationID string, p *person, roles ...string) *organization.Member {
	t.Helper()
	m := call(t, a.org.API.AddMember, nil, organization.AddMemberInput{UserID: p.ID, OrganizationID: organizationID, Role: roles})
	call(t, a.org.API.SetActive, p, setActive(organizationID))
	return &m
}

func (a *app) invite(t testing.TB, by *person, email string, teams []string, roles ...string) *organization.Invitation {
	t.Helper()
	return new(call(t, a.org.API.CreateInvitation, by, organization.CreateInvitationInput{Email: email, Role: roles, TeamID: teams}))
}

func (a *app) team(t testing.TB, by *person, name string) *organization.Team {
	t.Helper()
	return new(call(t, a.org.API.CreateTeam, by, organization.CreateTeamInput{Name: name}))
}

// active returns the organization and team of the session as the server stores
// them.
func (a *app) active(t testing.TB, p *person) (organizationID, teamID string) {
	t.Helper()
	s, err := a.API.GetSession.Call(t.Context(), betterauth.GetSessionInput{}, as(p)...)
	if err != nil || s == nil {
		t.Fatalf("no session: %v", err)
	}
	return organization.ActiveOrganizationID(&s.Session.Session), organization.ActiveTeamID(&s.Session.Session)
}

func (a *app) count[T db.Model](t testing.TB, where ...db.Query) int {
	t.Helper()
	n, err := a.DB().Count[T](t.Context(), where...)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (a *app) first[T db.Model](t testing.TB, where ...db.Query) *T {
	t.Helper()
	v, err := a.DB().First[T](t.Context(), where...)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (a *app) set[T db.Model](t testing.TB, set db.Patch, where ...db.Query) {
	t.Helper()
	if _, err := a.DB().UpdateAll[T](t.Context(), set, where...); err != nil {
		t.Fatal(err)
	}
}

func (a *app) insert[T db.Model](t testing.TB, v *T) *T {
	t.Helper()
	if err := a.DB().InsertWithID(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (a *app) can(t testing.TB, p *person, check access.Requested) bool {
	t.Helper()
	return call(t, a.org.API.HasPermission, p, organization.HasPermissionInput{Requested: check}).Success
}

func equal[E comparable](t testing.TB, what string, got, want []E) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

func sorted(list ...string) []string { slices.Sort(list); return list }

func each[E any](list []E, f func(E) string) []string {
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = f(v)
	}
	slices.Sort(out)
	return out
}

func always[E any](err error) organization.Hook[E] {
	return func(context.Context, *E) error { return err }
}
