package organization_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

// record returns hooks that note their name.
func record(calls *[]string) organization.Hooks {
	note := func(name string) { *calls = append(*calls, name) }
	return organization.Hooks{
		BeforeCreateOrganization: noted[organization.OrganizationEvent](note, "before create organization"),
		AfterCreateOrganization:  noted[organization.OrganizationEvent](note, "after create organization"),
		BeforeUpdateOrganization: noted[organization.OrganizationUpdateEvent](note, "before update organization"),
		AfterUpdateOrganization:  noted[organization.OrganizationEvent](note, "after update organization"),
		BeforeDeleteOrganization: noted[organization.OrganizationEvent](note, "before delete organization"),
		AfterDeleteOrganization:  noted[organization.OrganizationEvent](note, "after delete organization"),
		BeforeAddMember:          noted[organization.MemberEvent](note, "before add member"),
		AfterAddMember:           noted[organization.MemberEvent](note, "after add member"),
		BeforeRemoveMember:       noted[organization.MemberEvent](note, "before remove member"),
		AfterRemoveMember:        noted[organization.MemberEvent](note, "after remove member"),
		BeforeUpdateMemberRole:   noted[organization.MemberRoleEvent](note, "before update role"),
		AfterUpdateMemberRole:    noted[organization.MemberRoleEvent](note, "after update role"),
		BeforeCreateInvitation:   noted[organization.InvitationEvent](note, "before invite"),
		AfterCreateInvitation:    noted[organization.InvitationEvent](note, "after invite"),
		BeforeAcceptInvitation:   noted[organization.InvitationEvent](note, "before accept"),
		AfterAcceptInvitation:    noted[organization.InvitationEvent](note, "after accept"),
		BeforeRejectInvitation:   noted[organization.InvitationEvent](note, "before reject"),
		AfterRejectInvitation:    noted[organization.InvitationEvent](note, "after reject"),
		BeforeCancelInvitation:   noted[organization.InvitationEvent](note, "before cancel"),
		AfterCancelInvitation:    noted[organization.InvitationEvent](note, "after cancel"),
		BeforeCreateTeam:         noted[organization.TeamEvent](note, "before create team"),
		AfterCreateTeam:          noted[organization.TeamEvent](note, "after create team"),
		BeforeUpdateTeam:         noted[organization.TeamUpdateEvent](note, "before update team"),
		AfterUpdateTeam:          noted[organization.TeamEvent](note, "after update team"),
		BeforeDeleteTeam:         noted[organization.TeamEvent](note, "before delete team"),
		AfterDeleteTeam:          noted[organization.TeamEvent](note, "after delete team"),
		BeforeAddTeamMember:      noted[organization.TeamMemberEvent](note, "before add team member"),
		AfterAddTeamMember:       noted[organization.TeamMemberEvent](note, "after add team member"),
		BeforeRemoveTeamMember:   noted[organization.TeamMemberEvent](note, "before remove team member"),
		AfterRemoveTeamMember:    noted[organization.TeamMemberEvent](note, "after remove team member"),
	}
}

func noted[E any](note func(string), name string) organization.Hook[E] {
	return func(ctx context.Context, _ *E) error {
		if r, ok := betterauth.RequestFrom(ctx); !ok || strings.Contains(name, "delete organization") && r.HTTP == nil {
			name += " without a request"
		}
		note(name)
		return nil
	}
}

func TestHooksRun(t *testing.T) {
	t.Parallel()
	var calls []string
	a := start(t, organization.Config{Teams: organization.Teams{Enabled: true}, Hooks: record(&calls)})
	want := func(want ...string) {
		t.Helper()
		if !slices.Equal(calls, want) {
			t.Errorf("called %q, want %q", calls, want)
		}
		calls = nil
	}
	o := a.create(t, a.owner, "acme")
	want("before create organization", "before add member", "before create team", "after add member", "after create team", "after create organization")
	call(t, a.org.API.UpdateOrganization, a.owner, organization.UpdateOrganizationInput{Data: organization.OrganizationUpdate{Name: new("x")}})
	want("before update organization", "after update organization")
	bob, carol := a.person(t, "bob@example.com"), a.person(t, "carol@example.com")
	m := a.join(t, o.ID, bob, "member")
	want("before add member", "after add member")
	call(t, a.org.API.UpdateMemberRole, a.owner, organization.UpdateMemberRoleInput{MemberID: m.ID, Role: []string{"admin"}})
	want("before update role", "after update role")
	team := a.team(t, a.owner, "Team")
	want("before create team", "after create team")
	call(t, a.org.API.UpdateTeam, a.owner, organization.UpdateTeamInput{TeamID: team.ID, Data: organization.TeamUpdate{Name: new("y")}})
	want("before update team", "after update team")
	a.addToTeam(t, team.ID, bob)
	want("before add team member", "after add team member")
	call(t, a.org.API.RemoveTeamMember, a.owner, organization.TeamMemberInput{TeamID: team.ID, UserID: bob.ID})
	want("before remove team member", "after remove team member")
	call(t, a.org.API.RemoveTeam, a.owner, organization.RemoveTeamInput{TeamID: team.ID})
	want("before delete team", "after delete team")
	call(t, a.org.API.RemoveMember, a.owner, organization.RemoveMemberInput{MemberIDOrEmail: m.ID})
	want("before remove member", "after remove member")
	call(t, a.org.API.CancelInvitation, a.owner, answer(a.invite(t, a.owner, carol.Email, nil, "member")))
	want("before invite", "after invite", "before cancel", "after cancel")
	call(t, a.org.API.RejectInvitation, carol, answer(a.invite(t, a.owner, carol.Email, nil, "member")))
	want("before invite", "after invite", "before reject", "after reject")
	call(t, a.org.API.AcceptInvitation, carol, answer(a.invite(t, a.owner, carol.Email, nil, "member")))
	want("before invite", "after invite", "before accept", "after accept")
	a.owner.Post(t, "/organization/delete", map[string]any{"organizationId": o.ID}).Want(t, 200)
	want("before delete organization", "after delete organization")
}

func TestHooksChangeData(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{Teams: organization.Teams{Enabled: true}, Hooks: organization.Hooks{
		BeforeCreateOrganization: func(_ context.Context, e *organization.OrganizationEvent) error {
			e.Organization.Name, e.Organization.Metadata = "changed-name", organization.Metadata{"hookCalled": true}
			return nil
		},
		BeforeUpdateOrganization: func(_ context.Context, e *organization.OrganizationUpdateEvent) error {
			e.Update.Name = new(*e.Update.Name + "!")
			return nil
		},
		BeforeAddMember: func(_ context.Context, e *organization.MemberEvent) error {
			if e.Member.Role == "member" {
				e.Member.Role = "changed-role"
			}
			return nil
		},
		BeforeCreateTeam: func(_ context.Context, e *organization.TeamEvent) error {
			e.Team.ID, e.Team.Name = "custom-"+e.Team.Name, "changed "+e.Team.Name
			return nil
		},
		BeforeUpdateTeam: func(_ context.Context, e *organization.TeamUpdateEvent) error {
			e.Update.Name = new(e.Team.Name + " to " + *e.Update.Name)
			return nil
		},
		BeforeCreateInvitation: func(_ context.Context, e *organization.InvitationEvent) error {
			e.Invitation.ID = "custom-invitation-id"
			return nil
		},
		BeforeUpdateMemberRole: func(_ context.Context, e *organization.MemberRoleEvent) error {
			if e.PreviousRole != "changed-role" || e.NewRole != "admin" {
				t.Errorf("a new role: %+v", e)
			}
			e.NewRole = "from-hook"
			return nil
		},
	}})
	o := a.create(t, a.owner, "acme")
	if o.Name != "changed-name" || o.Metadata["hookCalled"] != true {
		t.Errorf("created %+v", o)
	}
	if got := call(t, a.org.API.UpdateOrganization, a.owner, organization.UpdateOrganizationInput{Data: organization.OrganizationUpdate{Name: new("New")}}); got.Name != "New!" {
		t.Errorf("updated to %q", got.Name)
	}
	bob := a.person(t, "bob@example.com")
	m := a.join(t, o.ID, bob, "member")
	if got := call(t, a.org.API.GetActiveMember, bob, betterauth.None{}); got.Role != "changed-role" {
		t.Errorf("role %q", got.Role)
	}
	if got := call(t, a.org.API.UpdateMemberRole, a.owner, organization.UpdateMemberRoleInput{MemberID: m.ID, Role: []string{"admin"}}); got.Role != "from-hook" {
		t.Errorf("role %q", got.Role)
	}
	teams := call(t, a.org.API.ListOrganizationTeams, a.owner, organization.ListOrganizationTeamsInput{})
	if len(teams) != 1 || teams[0].ID != "custom-changed-name" || teams[0].Name != "changed changed-name" {
		t.Errorf("teams %+v", teams)
	}
	team := a.team(t, a.owner, "Sales")
	if got := call(t, a.org.API.UpdateTeam, a.owner, organization.UpdateTeamInput{TeamID: team.ID, Data: organization.TeamUpdate{Name: new("Marketing")}}); got.Name != "changed Sales to Marketing" {
		t.Errorf("updated to %q", got.Name)
	}
	if i := a.invite(t, a.owner, "carol@example.com", nil, "member"); i.ID != "custom-invitation-id" {
		t.Errorf("id %q", i.ID)
	}
}

// A before hook that fails leaves nothing behind, whatever it runs before.
func TestHooksRefuse(t *testing.T) {
	t.Parallel()
	refusal := &betterauth.Error{Status: http.StatusBadRequest, Code: "REFUSED", Message: "refused by a hook"}
	for name, hooks := range map[string]organization.Hooks{
		"organization": {BeforeCreateOrganization: always[organization.OrganizationEvent](refusal)},
		"member":       {BeforeAddMember: always[organization.MemberEvent](refusal)},
		"team":         {BeforeCreateTeam: always[organization.TeamEvent](refusal)},
	} {
		t.Run("create/"+name, func(t *testing.T) {
			t.Parallel()
			a := start(t, organization.Config{Teams: organization.Teams{Enabled: true}, Hooks: hooks})
			refused(t, a.org.API.CreateOrganization, a.owner, organization.CreateOrganizationInput{Name: "x", Slug: "x"}, http.StatusBadRequest, refusal)
			if n := a.count[organization.Organization](t) + a.count[organization.Member](t) + a.count[organization.Team](t); n != 0 {
				t.Errorf("%d rows are left", n)
			}
			if id, _ := a.active(t, a.owner); id != "" {
				t.Error("an organization is active")
			}
		})
	}
	t.Run("delete", func(t *testing.T) {
		t.Parallel()
		a := start(t, organization.Config{Hooks: organization.Hooks{BeforeDeleteOrganization: always[organization.OrganizationEvent](refusal)}})
		o := a.create(t, a.owner, "kept")
		refused(t, a.org.API.DeleteOrganization, a.owner, organization.DeleteOrganizationInput{OrganizationID: o.ID}, http.StatusBadRequest, refusal)
		if id, _ := a.active(t, a.owner); id != o.ID {
			t.Error("the organization is not active any more")
		}
	})
	t.Run("after", func(t *testing.T) {
		t.Parallel()
		a := start(t, organization.Config{Hooks: organization.Hooks{AfterCreateOrganization: always[organization.OrganizationEvent](refusal)}})
		refused(t, a.org.API.CreateOrganization, a.owner, organization.CreateOrganizationInput{Name: "x", Slug: "x"}, http.StatusBadRequest, refusal)
		if a.count[organization.Organization](t) != 1 {
			t.Error("an after hook has undone the operation")
		}
	})
}

// Other plugins add hooks, which run after those of the configuration.
func TestAddHooks(t *testing.T) {
	t.Parallel()
	var calls []string
	note := func(name string) organization.Hooks {
		return organization.Hooks{AfterAddMember: func(context.Context, *organization.MemberEvent) error { calls = append(calls, name); return nil }}
	}
	a := start(t, organization.Config{Hooks: note("configuration")}, func(c *betterauth.Config) {
		p := c.Plugins[0].(*organization.Plugin)
		p.AddHooks(note("plugin"))
	})
	a.create(t, a.owner, "acme")
	if !slices.Equal(calls, []string{"configuration", "plugin"}) {
		t.Errorf("called %q", calls)
	}
}

// A step in the middle of a deletion fails, for example because the database
// goes away.
func TestDeletionRollsBack(t *testing.T) {
	t.Parallel()
	broken := errors.New("simulated failure")
	fail := ""
	failing := func(c *betterauth.Config) { c.Database = failingOpener{c.Database, &fail, broken} }
	a := start(t, organization.Config{Teams: organization.Teams{Enabled: true}}, failing)
	o := a.create(t, a.owner, "acme")
	bob := a.person(t, "bob@example.com")
	m := a.join(t, o.ID, bob, "member")
	team := a.team(t, a.owner, "Team")
	a.addToTeam(t, team.ID, bob)
	a.invite(t, a.owner, "carol@example.com", nil, "member")
	rows := func() [5]int {
		return [5]int{
			a.count[organization.Organization](t), a.count[organization.Member](t), a.count[organization.Invitation](t),
			a.count[organization.Team](t), a.count[organization.TeamMember](t),
		}
	}
	before := rows()
	fail = "invitation"
	if _, err := a.org.API.DeleteOrganization.Call(t.Context(), organization.DeleteOrganizationInput{OrganizationID: o.ID}, as(a.owner)...); !errors.Is(err, broken) {
		t.Errorf("deleting the organization: %v", err)
	}
	fail = "teamMember"
	if _, err := a.org.API.RemoveMember.Call(t.Context(), organization.RemoveMemberInput{MemberIDOrEmail: m.ID}, as(a.owner)...); !errors.Is(err, broken) {
		t.Errorf("removing the member: %v", err)
	}
	fail = ""
	if after := rows(); after != before {
		t.Errorf("rows changed from %v to %v", before, after)
	}
}

// failingOpener opens a database that cannot delete from the table *fail.
type failingOpener struct {
	db.Opener
	fail *string
	err  error
}

func (o failingOpener) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	d, err := o.Opener.Open(ctx, opts)
	return failingDriver{d, o.fail, o.err}, err
}

type failingDriver struct {
	db.Driver
	fail *string
	err  error
}

func (d failingDriver) PlanMigration(ctx context.Context) (*db.Migration, error) {
	return d.Driver.(db.Migrator).PlanMigration(ctx)
}

func (d failingDriver) Begin(ctx context.Context) (db.Tx, error) {
	tx, err := d.Driver.Begin(ctx)
	return failingTx{tx, d.fail, d.err}, err
}

type failingTx struct {
	db.Tx
	fail *string
	err  error
}

func (tx failingTx) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	if q.Table.Key == *tx.fail {
		return nil, 0, tx.err
	}
	return tx.Tx.Delete(ctx, q)
}

// Applications create an organization for every new user.
func TestCreateInUserHook(t *testing.T) {
	t.Parallel()
	p := organization.New(organization.Config{})
	var auth *betterauth.Auth
	slug := func(u *betterauth.User) string { return "org-" + u.ID }
	a := &app{org: p}
	server := start(t, organization.Config{}, func(c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{p}
		c.DatabaseHooks.User = betterauth.Hooks[betterauth.User]{
			BeforeCreate: func(_ context.Context, u *betterauth.User) error { u.Image = new("prepared"); return nil },
			AfterCreate: func(ctx context.Context, u *betterauth.User) error {
				if u.Email == "test@test.com" {
					return nil
				}
				if _, err := auth.Users.Get(ctx, u.ID); err != nil {
					return err
				}
				_, err := p.API.CreateOrganization.Call(ctx, organization.CreateOrganizationInput{Name: u.Email + "'s Organization", Slug: slug(u), UserID: u.ID})
				return err
			},
		}
	})
	a.Instance, auth = server.Instance, server.Auth
	bob := a.person(t, "bob@example.com")
	o := a.first[organization.Organization](t, db.Eq("slug", "org-"+bob.ID))
	if o.Name != "bob@example.com's Organization" {
		t.Errorf("organization %+v", o)
	}
	if m := a.first[organization.Member](t, db.Eq("organizationId", o.ID)); m.UserID != bob.ID || m.Role != "owner" {
		t.Errorf("member %+v", m)
	}

	// The user is stored before the hook runs, so its failure is the answer but
	// undoes nothing.
	slug = func(*betterauth.User) string { return "org-" + bob.ID }
	reply := a.Client().Post(t, "/sign-up/email", map[string]any{"name": "Carol", "email": "carol@example.com", "password": "password123"})
	reply.WantError(t, http.StatusBadRequest, organization.ErrOrganizationAlreadyExists)
	if _, err := a.Users.ByEmail(t.Context(), "carol@example.com"); err != nil {
		t.Errorf("the user: %v", err)
	}
	if n := a.count[organization.Organization](t); n != 1 {
		t.Errorf("%d organizations", n)
	}
}

// A session hook can restore the organization a user worked in last.
func TestActiveOrganizationInSessionHook(t *testing.T) {
	t.Parallel()
	id := ""
	a := start(t, organization.Config{}, func(c *betterauth.Config) {
		c.DatabaseHooks.Session.BeforeCreate = func(_ context.Context, s *betterauth.Session) error {
			organization.SetActiveOrganizationID(s, id)
			return nil
		}
	})
	id = a.create(t, a.owner, "acme").ID
	if got, _ := a.active(t, a.person(t, a.owner.Email)); got != id {
		t.Errorf("after a new sign-in %q is active", got)
	}
}
