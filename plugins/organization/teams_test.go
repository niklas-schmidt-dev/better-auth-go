package organization_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

var withTeams = organization.Config{Teams: organization.Teams{Enabled: true}}

func names(teams []organization.Team) []string {
	return each(teams, func(t organization.Team) string { return t.Name })
}

func membersOf(list []organization.TeamMember) []string {
	return each(list, func(m organization.TeamMember) string { return m.UserID })
}

func activeTeam(id string) organization.SetActiveTeamInput {
	return organization.SetActiveTeamInput{TeamID: opt.Of(id)}
}

func (a *app) addToTeam(t testing.TB, teamID string, p *person) *organization.TeamMember {
	t.Helper()
	return call(t, a.org.API.AddTeamMember, a.owner, organization.TeamMemberInput{TeamID: teamID, UserID: p.ID})
}

func TestTeams(t *testing.T) {
	t.Parallel()
	a := start(t, withTeams)
	o := a.create(t, a.owner, "acme")
	general := a.first[organization.Team](t)
	if _, active := a.active(t, a.owner); general.Name != "acme" || active != general.ID || general.MemberCount != 1 {
		t.Errorf("the default team is %+v, the active one %q", general, active)
	}
	development, marketing := a.team(t, a.owner, "Development"), a.team(t, a.owner, "Marketing")
	if development.OrganizationID != o.ID || development.UpdatedAt == nil {
		t.Errorf("team %+v", development)
	}

	bob := a.person(t, "bob@example.com")
	i := a.invite(t, a.owner, bob.Email, []string{development.ID}, "member")
	equal(t, "invited teams", i.TeamIDs(), []string{development.ID})
	call(t, a.org.API.AcceptInvitation, bob, answer(i))
	if organizationID, teamID := a.active(t, bob); organizationID != o.ID || teamID != development.ID {
		t.Errorf("after joining, the session works in %q and %q", organizationID, teamID)
	}
	equal(t, "own teams", names(call(t, a.org.API.ListUserTeams, bob, organization.ListUserTeamsInput{})), []string{"Development"})
	equal(t, "members of the active team", membersOf(call(t, a.org.API.ListTeamMembers, bob, organization.ListTeamMembersInput{})), []string{bob.ID})
	all := []string{"Development", "Marketing", "acme"}
	equal(t, "teams", names(call(t, a.org.API.ListOrganizationTeams, a.owner, organization.ListOrganizationTeamsInput{})), all)
	equal(t, "teams of the full organization", names(call(t, a.org.API.GetFullOrganization, a.owner, organization.GetFullOrganizationInput{}).Teams), all)

	updated := call(t, a.org.API.UpdateTeam, a.owner, organization.UpdateTeamInput{TeamID: development.ID, Data: organization.TeamUpdate{Name: new("Engineering")}})
	if updated.Name != "Engineering" || updated.ID != development.ID {
		t.Errorf("updated %+v", updated)
	}
	if got := call(t, a.org.API.RemoveTeam, a.owner, organization.RemoveTeamInput{TeamID: development.ID}); got.Message != "Team removed successfully." {
		t.Errorf("message %q", got.Message)
	}
	if a.count[organization.TeamMember](t, db.Eq("teamId", development.ID)) != 0 {
		t.Error("members of the removed team are left")
	}
	refused(t, a.org.API.RemoveTeam, a.owner, organization.RemoveTeamInput{TeamID: general.ID}, http.StatusForbidden, organization.ErrNotAllowedToDeleteTeam) // active
	call(t, a.org.API.SetActiveTeam, a.owner, organization.SetActiveTeamInput{TeamID: opt.Null[string]()})
	call(t, a.org.API.RemoveTeam, a.owner, organization.RemoveTeamInput{TeamID: general.ID})
	refused(t, a.org.API.RemoveTeam, a.owner, organization.RemoveTeamInput{TeamID: marketing.ID}, http.StatusBadRequest, organization.ErrLastTeam)

	t.Run("another organization", func(t *testing.T) {
		other := a.create(t, a.owner, "other")
		call(t, a.org.API.SetActiveOrganization, a.owner, setActive(o.ID))
		team := call(t, a.org.API.CreateTeam, a.owner, organization.CreateTeamInput{Name: "Elsewhere", OrganizationID: other.ID})
		in := organization.UpdateTeamInput{TeamID: team.ID, Data: organization.TeamUpdate{Name: new("Renamed")}}
		refused(t, a.org.API.UpdateTeam, a.owner, in, http.StatusBadRequest, organization.ErrTeamNotFound)
		in.Data.OrganizationID = other.ID
		if got := call(t, a.org.API.UpdateTeam, a.owner, in); got.Name != "Renamed" || got.OrganizationID != other.ID {
			t.Errorf("updated %+v", got)
		}
	})
	t.Run("without permission", func(t *testing.T) {
		refused(t, a.org.API.CreateTeam, bob, organization.CreateTeamInput{Name: "x"}, http.StatusForbidden, organization.ErrNotAllowedToCreateTeams)
		refused(t, a.org.API.UpdateTeam, bob, organization.UpdateTeamInput{TeamID: marketing.ID}, http.StatusForbidden, organization.ErrNotAllowedToUpdateTeam)
		refused(t, a.org.API.RemoveTeam, bob, organization.RemoveTeamInput{TeamID: marketing.ID}, http.StatusForbidden, organization.ErrNotAllowedToDeleteTeams)
		refused(t, a.org.API.AddTeamMember, bob, organization.TeamMemberInput{TeamID: marketing.ID, UserID: bob.ID}, http.StatusForbidden, organization.ErrNotAllowedToAddTeamMember)
		refused(t, a.org.API.RemoveTeamMember, bob, organization.TeamMemberInput{TeamID: marketing.ID, UserID: bob.ID}, http.StatusForbidden, organization.ErrNotAllowedToRemoveTeamMember)
		outsider := a.person(t, "outsider@example.com")
		refused(t, a.org.API.ListOrganizationTeams, outsider, organization.ListOrganizationTeamsInput{OrganizationID: o.ID}, http.StatusForbidden, organization.ErrNotAllowedToAccess)
		refused(t, a.org.API.CreateTeam, outsider, organization.CreateTeamInput{Name: "x", OrganizationID: o.ID}, http.StatusForbidden, organization.ErrNotAllowedToInvite)
	})
	t.Run("from the server", func(t *testing.T) {
		team := call(t, a.org.API.CreateTeam, nil, organization.CreateTeamInput{Name: "Server", OrganizationID: o.ID})
		call(t, a.org.API.RemoveTeam, nil, organization.RemoveTeamInput{TeamID: team.ID, OrganizationID: o.ID})
		body := map[string]any{"name": "x", "teamId": "x", "organizationId": o.ID}
		for _, path := range []string{"create-team", "remove-team"} {
			a.Client().Post(t, "/organization/"+path, body).Want(t, http.StatusUnauthorized)
		}
	})
}

func TestTeamLimits(t *testing.T) {
	t.Parallel()
	for name, teams := range map[string]organization.Teams{
		"numbers": {Enabled: true, Max: 2, MaxMembers: 1},
		"functions": {
			Enabled: true,
			Limit:   func(_ context.Context, id string, s *betterauth.SessionUser) (int, error) { return 2, nil },
			MemberLimit: func(_ context.Context, in organization.TeamLimitInput) (int, error) {
				if in.TeamID == "" || in.OrganizationID == "" || in.Session == nil {
					t.Errorf("asked about %+v", in)
				}
				return 1, nil
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := start(t, organization.Config{Teams: teams})
			o := a.create(t, a.owner, "acme")
			team := a.team(t, a.owner, "Development")
			refused(t, a.org.API.CreateTeam, a.owner, organization.CreateTeamInput{Name: "x"}, http.StatusBadRequest, organization.ErrTooManyTeams)
			bob := a.person(t, "bob@example.com")
			call(t, a.org.API.AcceptInvitation, bob, answer(a.invite(t, a.owner, bob.Email, []string{team.ID}, "member")))
			in := inviteInput("carol@example.com", "member")
			in.TeamID = []string{team.ID}
			refused(t, a.org.API.CreateInvitation, a.owner, in, http.StatusForbidden, organization.ErrTeamMemberLimitReached)
			carol := a.person(t, "carol@example.com")
			a.join(t, o.ID, carol, "member")
			refused(t, a.org.API.AddTeamMember, a.owner, organization.TeamMemberInput{TeamID: team.ID, UserID: carol.ID}, http.StatusForbidden, organization.ErrTeamMemberLimitReached)
			// Adding somebody again needs no seat.
			first := a.first[organization.TeamMember](t, db.Eq("teamId", team.ID))
			if again := a.addToTeam(t, team.ID, bob); again.ID != first.ID {
				t.Error("the member joined twice")
			}
			call(t, a.org.API.RemoveTeamMember, a.owner, organization.TeamMemberInput{TeamID: team.ID, UserID: bob.ID})
			a.addToTeam(t, team.ID, carol)
			if name == "functions" {
				dave := a.person(t, "dave@example.com")
				// The function needs a session, which a call from the server lacks.
				refused(t, a.org.API.AddMember, nil, organization.AddMemberInput{UserID: dave.ID, OrganizationID: o.ID, TeamID: team.ID, Role: []string{"member"}}, http.StatusUnauthorized, nil)
				if n := a.count[organization.Member](t, db.Eq("userId", dave.ID)); n != 0 {
					t.Error("the member was added anyway")
				}
			}
		})
	}
	t.Run("removing all", func(t *testing.T) {
		t.Parallel()
		a := start(t, organization.Config{Teams: organization.Teams{Enabled: true, NoDefaultTeam: true, AllowRemovingAll: true}})
		a.create(t, a.owner, "acme")
		if n := a.count[organization.Team](t); n != 0 {
			t.Errorf("%d teams at the start", n)
		}
		call(t, a.org.API.RemoveTeam, a.owner, organization.RemoveTeamInput{TeamID: a.team(t, a.owner, "Only").ID})
	})
	t.Run("own default team", func(t *testing.T) {
		t.Parallel()
		c := organization.Config{Teams: organization.Teams{Enabled: true}}
		var a *app
		c.Teams.CreateDefault = func(ctx context.Context, o *organization.Organization) (*organization.Team, error) {
			team := &organization.Team{Name: "Everybody at " + o.Name, OrganizationID: o.ID, CreatedAt: o.CreatedAt}
			return team, a.DB().Insert(ctx, team)
		}
		a = start(t, c)
		a.create(t, a.owner, "acme")
		equal(t, "teams", names(call(t, a.org.API.ListOrganizationTeams, a.owner, organization.ListOrganizationTeamsInput{})), []string{"Everybody at acme"})
		equal(t, "own teams", names(call(t, a.org.API.ListUserTeams, a.owner, organization.ListUserTeamsInput{})), []string{"Everybody at acme"})
	})
}

func TestSeveralTeams(t *testing.T) {
	t.Parallel()
	a := start(t, withTeams)
	o := a.create(t, a.owner, "acme")
	bob := a.person(t, "bob@example.com")
	one, two, three := a.team(t, a.owner, "One"), a.team(t, a.owner, "Two"), a.team(t, a.owner, "Three")
	i := a.invite(t, a.owner, bob.Email, []string{one.ID, two.ID, three.ID}, "member")
	if i.Extra["teamId"] != strings.Join([]string{one.ID, two.ID, three.ID}, ",") {
		t.Errorf("stored teams: %v", i.Extra["teamId"])
	}
	call(t, a.org.API.AcceptInvitation, bob, answer(i))
	equal(t, "own teams", names(call(t, a.org.API.ListUserTeams, bob, organization.ListUserTeamsInput{})), []string{"One", "Three", "Two"})
	if _, team := a.active(t, bob); team != "" {
		t.Error("one of several teams is active")
	}
	if got := call(t, a.org.API.SetActiveTeam, bob, activeTeam(one.ID)); got.ID != one.ID || got.OrganizationID != o.ID {
		t.Errorf("active team %+v", got)
	}
	equal(t, "members of the active team", membersOf(call(t, a.org.API.ListTeamMembers, bob, organization.ListTeamMembersInput{})), []string{bob.ID})
	for _, team := range []string{two.ID, three.ID} {
		if got := call(t, a.org.API.ListTeamMembers, bob, organization.ListTeamMembersInput{TeamID: team}); len(got) != 1 || got[0].TeamID != team {
			t.Errorf("members %+v", got)
		}
	}

	four := a.team(t, a.owner, "Four")
	if m := a.addToTeam(t, four.ID, bob); m.TeamID != four.ID || m.UserID != bob.ID || m.CreatedAt == nil {
		t.Errorf("added %+v", m)
	}
	remove := organization.TeamMemberInput{TeamID: four.ID, UserID: bob.ID, OrganizationID: o.ID}
	if got := call(t, a.org.API.RemoveTeamMember, a.owner, remove); got.Message != "Team member removed successfully." {
		t.Errorf("message %q", got.Message)
	}
	refused(t, a.org.API.RemoveTeamMember, a.owner, remove, http.StatusBadRequest, organization.ErrUserNotTeamMember)
	if n := len(call(t, a.org.API.ListUserTeams, bob, organization.ListUserTeamsInput{})); n != 3 {
		t.Errorf("%d teams", n)
	}
	refused(t, a.org.API.ListTeamMembers, bob, organization.ListTeamMembersInput{TeamID: four.ID}, http.StatusBadRequest, organization.ErrUserNotTeamMember)
	refused(t, a.org.API.AddTeamMember, a.owner, organization.TeamMemberInput{TeamID: four.ID, UserID: a.person(t, "outsider@example.com").ID}, http.StatusBadRequest, organization.ErrUserNotMember)

	if i := a.invite(t, a.owner, "noteam@example.com", nil, "member"); i.TeamIDs() != nil || i.Extra["teamId"] != nil {
		t.Errorf("an invitation without a team has %v", i.Extra)
	}
	body := a.owner.Post(t, "/organization/invite-member", map[string]any{"email": "x@example.com", "role": "member"}).Want(t, 200).Decode[map[string]any](t)
	if v, ok := body["teamId"]; !ok || v != nil {
		t.Errorf("teamId in JSON is %v, %t", v, ok)
	}

	t.Run("leaving takes all teams along", func(t *testing.T) {
		carol := a.person(t, "carol@example.com")
		m := a.join(t, o.ID, carol, "member")
		a.addToTeam(t, one.ID, carol)
		a.addToTeam(t, two.ID, carol)
		call(t, a.org.API.RemoveMember, a.owner, organization.RemoveMemberInput{MemberIDOrEmail: m.ID})
		call(t, a.org.API.LeaveOrganization, bob, organization.LeaveOrganizationInput{OrganizationID: o.ID})
		for _, team := range []string{one.ID, two.ID, three.ID} {
			if got := a.first[organization.Team](t, db.Eq("id", team)); got.MemberCount != 0 || a.count[organization.TeamMember](t, db.Eq("teamId", team)) != 0 {
				t.Errorf("team %s still has %d members", got.Name, got.MemberCount)
			}
		}
	})
}

func TestSetActiveTeam(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{Teams: organization.Teams{Enabled: true, NoDefaultTeam: true}})
	first := a.create(t, a.owner, "first")
	inside := a.team(t, a.owner, "Inside")
	a.addToTeam(t, inside.ID, a.owner)
	second := a.create(t, a.owner, "second")
	outside := a.team(t, a.owner, "Outside")
	a.addToTeam(t, outside.ID, a.owner)
	call(t, a.org.API.SetActiveOrganization, a.owner, setActive(first.ID))
	call(t, a.org.API.SetActiveTeam, a.owner, activeTeam(inside.ID))
	want := func(organizationID, teamID string) {
		t.Helper()
		if o, team := a.active(t, a.owner); o != organizationID || team != teamID {
			t.Errorf("the session works in %q and %q", o, team)
		}
	}
	want(first.ID, inside.ID)
	refused(t, a.org.API.SetActiveTeam, a.owner, activeTeam(outside.ID), http.StatusBadRequest, organization.ErrTeamNotFound)
	want(first.ID, inside.ID)
	empty := a.team(t, a.owner, "Empty")
	refused(t, a.org.API.SetActiveTeam, a.owner, activeTeam(empty.ID), http.StatusForbidden, organization.ErrUserNotTeamMember)

	// Confirming the active team fails once the session is in another
	// organization.
	call(t, a.org.API.SetActiveOrganization, a.owner, setActive(second.ID))
	refused(t, a.org.API.SetActiveTeam, a.owner, organization.SetActiveTeamInput{}, http.StatusBadRequest, organization.ErrTeamNotFound)
	want(second.ID, inside.ID)

	call(t, a.org.API.SetActiveOrganization, a.owner, noOrganization)
	refused(t, a.org.API.SetActiveTeam, a.owner, activeTeam(inside.ID), http.StatusBadRequest, organization.ErrNoActiveOrganization)
	want("", inside.ID)
	call(t, a.org.API.SetActiveTeam, a.owner, organization.SetActiveTeamInput{TeamID: opt.Null[string]()})
	want("", "")
	if got := call(t, a.org.API.SetActiveTeam, a.owner, organization.SetActiveTeamInput{}); got != nil {
		t.Errorf("got %+v", got)
	}
	refused(t, a.org.API.ListTeamMembers, a.owner, organization.ListTeamMembersInput{}, http.StatusBadRequest, organization.ErrNoActiveTeam)
}

func TestListUserTeams(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{Teams: organization.Teams{Enabled: true, NoDefaultTeam: true}})
	bob, outsider := a.person(t, "bob@example.com"), a.person(t, "outsider@example.com")
	first := a.create(t, a.owner, "first")
	a.join(t, first.ID, bob, "member")
	a.addToTeam(t, a.team(t, a.owner, "In first").ID, bob)
	second := a.create(t, a.owner, "second")
	a.join(t, second.ID, bob, "member")
	a.addToTeam(t, a.team(t, a.owner, "In second").ID, bob)
	call(t, a.org.API.SetActiveOrganization, bob, setActive(first.ID))

	for _, tt := range []struct {
		name string
		by   *person
		in   organization.ListUserTeamsInput
		want []string
		err  *betterauth.Error
	}{
		{"own, all", bob, organization.ListUserTeamsInput{}, []string{"In first", "In second"}, nil},
		{"own, by id", bob, organization.ListUserTeamsInput{UserID: bob.ID}, []string{"In first", "In second"}, nil},
		{"own, one organization", bob, organization.ListUserTeamsInput{OrganizationID: second.ID}, []string{"In second"}, nil},
		{"others in the active organization", a.owner, organization.ListUserTeamsInput{UserID: bob.ID}, []string{"In second"}, nil},
		{"others in another organization", a.owner, organization.ListUserTeamsInput{UserID: bob.ID, OrganizationID: first.ID}, []string{"In first"}, nil},
		{"others without permission", bob, organization.ListUserTeamsInput{UserID: a.owner.ID}, nil, organization.ErrNotAllowedToUpdateMember},
		{"a user who is no member", a.owner, organization.ListUserTeamsInput{UserID: "unknown"}, nil, organization.ErrUserNotMember},
		{"others without an organization", outsider, organization.ListUserTeamsInput{UserID: bob.ID}, nil, organization.ErrNoActiveOrganization},
		{"others as an outsider", outsider, organization.ListUserTeamsInput{UserID: bob.ID, OrganizationID: first.ID}, nil, organization.ErrNotMember},
		{"own as an outsider", outsider, organization.ListUserTeamsInput{OrganizationID: first.ID}, nil, organization.ErrNotMember},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.err == nil {
				equal(t, "teams", names(call(t, a.org.API.ListUserTeams, tt.by, tt.in)), tt.want)
				return
			}
			status := http.StatusForbidden
			if tt.err == organization.ErrUserNotMember || tt.err == organization.ErrNoActiveOrganization {
				status = http.StatusBadRequest
			}
			refused(t, a.org.API.ListUserTeams, tt.by, tt.in, status, tt.err)
		})
	}
	t.Run("a stray membership", func(t *testing.T) {
		team := a.first[organization.Team](t, db.Eq("name", "In first"))
		a.insert(t, &organization.TeamMember{TeamID: team.ID, UserID: outsider.ID})
		if got := call(t, a.org.API.ListUserTeams, outsider, organization.ListUserTeamsInput{}); len(got) != 0 {
			t.Errorf("an outsider sees %+v", got)
		}
		refused(t, a.org.API.ListTeamMembers, outsider, organization.ListTeamMembersInput{TeamID: team.ID}, http.StatusBadRequest, organization.ErrUserNotTeamMember)
	})
}

func TestInvitationTeams(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (a *app, o *organization.CreateOrganizationResult, own, foreign *organization.Team) {
		a = start(t, withTeams)
		a.create(t, a.owner, "other")
		foreign = a.team(t, a.owner, "Foreign")
		o = a.create(t, a.owner, "acme")
		return a, o, a.team(t, a.owner, "Own"), foreign
	}
	t.Run("of another organization", func(t *testing.T) {
		t.Parallel()
		a, _, own, foreign := setup(t)
		in := inviteInput("bob@example.com", "member")
		in.TeamID = []string{own.ID, foreign.ID}
		refused(t, a.org.API.CreateInvitation, a.owner, in, http.StatusBadRequest, organization.ErrTeamNotFound)
		// One that was stored before this was checked.
		bob := a.person(t, "bob@example.com")
		i := a.invite(t, a.owner, bob.Email, []string{own.ID}, "member")
		a.set[organization.Invitation](t, db.Patch{"teamId": foreign.ID}, db.Eq("id", i.ID))
		refused(t, a.org.API.AcceptInvitation, bob, answer(i), http.StatusBadRequest, organization.ErrTeamNotFound)
		if a.count[organization.TeamMember](t, db.Eq("userId", bob.ID)) != 0 || a.count[organization.Member](t, db.Eq("userId", bob.ID)) != 0 {
			t.Error("the user has joined something")
		}
	})
	t.Run("deleted", func(t *testing.T) {
		t.Parallel()
		a, _, own, _ := setup(t)
		bob := a.person(t, "bob@example.com")
		i := a.invite(t, a.owner, bob.Email, []string{own.ID}, "member")
		if _, err := a.DB().Delete[organization.Team](t.Context(), db.Eq("id", own.ID)); err != nil {
			t.Fatal(err)
		}
		refused(t, a.org.API.AcceptInvitation, bob, answer(i), http.StatusBadRequest, organization.ErrTeamNotFound)
		if got := a.first[organization.Invitation](t, db.Eq("id", i.ID)); got.Status != organization.Pending {
			t.Errorf("the invitation is %s", got.Status)
		}
	})
	t.Run("removed", func(t *testing.T) {
		t.Parallel()
		a, _, own, _ := setup(t)
		other := a.team(t, a.owner, "Other")
		bob, carol := a.person(t, "bob@example.com"), a.person(t, "carol@example.com")
		single := a.invite(t, a.owner, bob.Email, []string{own.ID}, "member")
		several := a.invite(t, a.owner, carol.Email, []string{own.ID, other.ID}, "member")
		untouched := a.invite(t, a.owner, "dave@example.com", []string{other.ID}, "member")
		call(t, a.org.API.RemoveTeam, a.owner, organization.RemoveTeamInput{TeamID: own.ID})
		for i, want := range map[*organization.Invitation][]string{single: nil, several: {other.ID}, untouched: {other.ID}} {
			got := a.first[organization.Invitation](t, db.Eq("id", i.ID))
			equal(t, "teams of "+got.Email, got.TeamIDs(), want)
			if got.Status != organization.Pending {
				t.Errorf("the invitation of %s is %s", got.Email, got.Status)
			}
		}
		call(t, a.org.API.AcceptInvitation, bob, answer(single))
		call(t, a.org.API.AcceptInvitation, carol, answer(several))
		if n := a.count[organization.TeamMember](t, db.Eq("userId", bob.ID)); n != 0 {
			t.Errorf("%d teams", n)
		}
		equal(t, "teams", names(call(t, a.org.API.ListUserTeams, carol, organization.ListUserTeamsInput{})), []string{"Other"})
	})
	t.Run("changed while accepting", func(t *testing.T) {
		t.Parallel()
		var a *app
		var current string
		c := withTeams
		c.Hooks.BeforeAcceptInvitation = func(ctx context.Context, e *organization.InvitationEvent) error {
			_, err := a.DB().UpdateAll[organization.Invitation](ctx, db.Patch{"teamId": current}, db.Eq("id", e.Invitation.ID))
			return err
		}
		a = start(t, c)
		a.create(t, a.owner, "acme")
		stale := a.team(t, a.owner, "Stale")
		current = a.team(t, a.owner, "Current").ID
		bob := a.person(t, "bob@example.com")
		got := call(t, a.org.API.AcceptInvitation, bob, answer(a.invite(t, a.owner, bob.Email, []string{stale.ID}, "member")))
		equal(t, "accepted teams", got.Invitation.TeamIDs(), []string{current})
		equal(t, "teams", names(call(t, a.org.API.ListUserTeams, bob, organization.ListUserTeamsInput{})), []string{"Current"})
	})
	t.Run("with a comma in the id", func(t *testing.T) {
		t.Parallel()
		n := 0
		a := start(t, withTeams, func(c *betterauth.Config) {
			c.Advanced.IDs = db.CustomIDs(func(table string) string {
				n++
				id := table + strings.Repeat("x", n)
				if table == "team" {
					id = "team,id," + id
				}
				return id
			})
		})
		a.create(t, a.owner, "acme")
		team := a.team(t, a.owner, "Comma")
		if !strings.Contains(team.ID, ",") {
			t.Fatalf("id %q", team.ID)
		}
		for _, id := range []any{team.ID, []string{team.ID}} {
			body := map[string]any{"email": "bob@example.com", "role": "member", "teamId": id}
			a.owner.Post(t, "/organization/invite-member", body).WantError(t, http.StatusBadRequest, organization.ErrInvalidTeamID)
		}
	})
}

// Teams of older versions have members that are not in the count.
func TestTeamCapacity(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{Teams: organization.Teams{Enabled: true, MaxMembers: 2}})
	o := a.create(t, a.owner, "acme")
	seed := func(team *organization.Team, email string) {
		a.insert(t, &organization.TeamMember{TeamID: team.ID, UserID: a.person(t, email).ID})
	}
	check := func(team *organization.Team, want int) {
		t.Helper()
		if n := a.count[organization.TeamMember](t, db.Eq("teamId", team.ID)); n != want {
			t.Errorf("%d members, want %d", n, want)
		}
		if got := a.first[organization.Team](t, db.Eq("id", team.ID)); got.MemberCount > int64(want) {
			t.Errorf("the count is %d, want at most %d", got.MemberCount, want)
		}
	}
	t.Run("the last seat", func(t *testing.T) {
		team := a.team(t, a.owner, "Almost full")
		seed(team, "seed1@example.com")
		bob := a.person(t, "bob@example.com")
		got := call(t, a.org.API.AcceptInvitation, bob, answer(a.invite(t, a.owner, bob.Email, []string{team.ID}, "member")))
		if got.Invitation.Status != organization.Accepted || got.Member.UserID != bob.ID {
			t.Errorf("accepted %+v", got)
		}
		check(team, 2)
		if n := a.first[organization.Team](t, db.Eq("id", team.ID)).MemberCount; n != 2 {
			t.Errorf("the count is %d", n)
		}
	})
	t.Run("adding members of the organization", func(t *testing.T) {
		team := a.team(t, a.owner, "Direct")
		seed(team, "seed2@example.com")
		one, two := a.person(t, "one@example.com"), a.person(t, "two@example.com")
		a.join(t, o.ID, one, "member")
		a.join(t, o.ID, two, "member")
		a.addToTeam(t, team.ID, one)
		refused(t, a.org.API.AddTeamMember, a.owner, organization.TeamMemberInput{TeamID: team.ID, UserID: two.ID}, http.StatusForbidden, organization.ErrTeamMemberLimitReached)
		check(team, 2)
	})
	for _, database := range databases {
		t.Run("a full team/"+database.name, func(t *testing.T) {
			t.Parallel()
			a := startOn(t, database.options, organization.Config{Teams: organization.Teams{Enabled: true, MaxMembers: 1}}, database.configure(t))
			o := a.create(t, a.owner, "acme")
			team := a.team(t, a.owner, "Full")
			bob := a.person(t, "bob@example.com")
			i := a.invite(t, a.owner, bob.Email, []string{team.ID}, "member")
			carol := a.person(t, "carol@example.com")
			a.insert(t, &organization.TeamMember{TeamID: team.ID, UserID: a.owner.ID})
			refused(t, a.org.API.AddMember, nil, organization.AddMemberInput{UserID: carol.ID, OrganizationID: o.ID, TeamID: team.ID, Role: []string{"member"}}, http.StatusForbidden, organization.ErrTeamMemberLimitReached)
			refused(t, a.org.API.AcceptInvitation, bob, answer(i), http.StatusForbidden, organization.ErrTeamMemberLimitReached)
			if n := a.count[organization.Member](t); n != 1 {
				t.Errorf("%d members, want only the owner", n)
			}
			if got := a.first[organization.Invitation](t, db.Eq("id", i.ID)); got.Status != organization.Pending {
				t.Errorf("the invitation is %s", got.Status)
			}
		})
	}
}
