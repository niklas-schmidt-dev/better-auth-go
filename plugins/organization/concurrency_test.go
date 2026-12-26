package organization_test

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

// race runs the functions at the same time and returns how many succeeded. The
// others have to fail with one of the errors.
func race(t *testing.T, allowed []*betterauth.Error, run ...func() error) int {
	t.Helper()
	start, results := make(chan struct{}), make([]error, len(run))
	var wg sync.WaitGroup
	for i, f := range run {
		wg.Go(func() { <-start; results[i] = f() })
	}
	close(start)
	wg.Wait()
	won := 0
	for _, err := range results {
		if err == nil {
			won++
		} else if !slices.ContainsFunc(allowed, func(e *betterauth.Error) bool { return errors.Is(err, e) }) {
			t.Errorf("unexpected error: %v", err)
		}
	}
	return won
}

func attempt[In, Out any](t *testing.T, e *betterauth.Endpoint[In, Out], p *person, in In) func() error {
	opts := as(p)
	return func() error { _, err := e.Call(t.Context(), in, opts...); return err }
}

func onDatabases(t *testing.T, c organization.Config, test func(t *testing.T, a *app, d database)) {
	for _, d := range databases {
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()
			test(t, startOn(t, d.options, c, d.configure(t)), d)
		})
	}
}

func TestLastSeat(t *testing.T) {
	t.Parallel()
	c := organization.Config{Teams: organization.Teams{Enabled: true, MaxMembers: 2}}
	onDatabases(t, c, func(t *testing.T, a *app, d database) {
		a.create(t, a.owner, "acme")
		team := a.team(t, a.owner, "Team")
		a.addToTeam(t, team.ID, a.owner)
		var accept []func() error
		for i := range 4 {
			p := a.person(t, "user"+strconv.Itoa(i)+"@example.com")
			accept = append(accept, attempt(t, a.org.API.AcceptInvitation, p, answer(a.invite(t, a.owner, p.Email, []string{team.ID}, "member"))))
		}
		if won := race(t, []*betterauth.Error{organization.ErrTeamMemberLimitReached}, accept...); won != 1 {
			t.Errorf("%d users got the last seat", won)
		}
		if n, members := a.count[organization.TeamMember](t, db.Eq("teamId", team.ID)), a.count[organization.Member](t); n != 2 || members != 2 {
			t.Errorf("%d members of the team, %d of the organization", n, members)
		}
		if n := a.first[organization.Team](t, db.Eq("id", team.ID)).MemberCount; n != 2 {
			t.Errorf("the count is %d", n)
		}
		if n := a.count[organization.Invitation](t, db.Eq("status", organization.Pending)); n != 3 {
			t.Errorf("%d invitations are still pending, want 3", n)
		}
	})
}

func TestAcceptOnce(t *testing.T) {
	t.Parallel()
	onDatabases(t, organization.Config{Teams: organization.Teams{Enabled: true}}, func(t *testing.T, a *app, d database) {
		a.create(t, a.owner, "acme")
		team := a.team(t, a.owner, "Team")
		bob := a.person(t, "bob@example.com")
		accept := attempt(t, a.org.API.AcceptInvitation, bob, answer(a.invite(t, a.owner, bob.Email, []string{team.ID}, "member")))
		if won := race(t, []*betterauth.Error{organization.ErrInvitationNotFound}, accept, accept, accept); won != 1 {
			t.Errorf("accepted %d times", won)
		}
		if n := a.count[organization.Member](t, db.Eq("userId", bob.ID)); n != 1 {
			t.Errorf("%d memberships", n)
		}
	})
}

func TestJoinTeamAtTheSameTime(t *testing.T) {
	t.Parallel()
	c := organization.Config{Teams: organization.Teams{Enabled: true, NoDefaultTeam: true, MaxMembers: 4}}
	onDatabases(t, c, func(t *testing.T, a *app, d database) {
		o := a.create(t, a.owner, "acme")
		team := a.team(t, a.owner, "Team")
		bob := a.person(t, "bob@example.com")
		a.join(t, o.ID, bob, "member")
		add := attempt(t, a.org.API.AddTeamMember, a.owner, organization.TeamMemberInput{TeamID: team.ID, UserID: bob.ID})
		if won := race(t, nil, add, add, add, add); won != 4 {
			t.Errorf("%d of 4 calls succeeded", won)
		}
		if n, count := a.count[organization.TeamMember](t), a.first[organization.Team](t).MemberCount; n != 1 || count != 1 {
			t.Errorf("%d memberships, the count is %d", n, count)
		}
	})
}

// Each of the owners sees the others and could go. One of them has to stay.
func TestOneOwnerStays(t *testing.T) {
	t.Parallel()
	onDatabases(t, organization.Config{}, func(t *testing.T, a *app, d database) {
		if !d.transactions {
			t.Skip("without transactions nothing can keep the last owner")
		}
		o := a.create(t, a.owner, "acme")
		members := []*organization.Member{&o.Members[0]}
		people := []*person{a.owner}
		for i := range 3 {
			p := a.person(t, "owner"+strconv.Itoa(i)+"@example.com")
			people, members = append(people, p), append(members, a.join(t, o.ID, p, "owner"))
		}
		refusals := []*betterauth.Error{organization.ErrOnlyOwnerCannotLeave, organization.ErrOwnerRequired}
		won := race(t, refusals,
			attempt(t, a.org.API.LeaveOrganization, people[0], organization.LeaveOrganizationInput{OrganizationID: o.ID}),
			attempt(t, a.org.API.LeaveOrganization, people[1], organization.LeaveOrganizationInput{OrganizationID: o.ID}),
			attempt(t, a.org.API.UpdateMemberRole, people[2], organization.UpdateMemberRoleInput{MemberID: members[2].ID, Role: []string{"admin"}}),
			attempt(t, a.org.API.UpdateMemberRole, people[3], organization.UpdateMemberRoleInput{MemberID: members[3].ID, Role: []string{"admin"}}),
		)
		if n := a.count[organization.Member](t, db.Eq("role", "owner")); n != 1 || won != 3 {
			t.Errorf("%d owners are left after %d went", n, won)
		}
	})
}

func TestSameSlugAtTheSameTime(t *testing.T) {
	t.Parallel()
	onDatabases(t, organization.Config{}, func(t *testing.T, a *app, d database) {
		create := attempt(t, a.org.API.CreateOrganization, nil, organization.CreateOrganizationInput{Name: "x", Slug: "x", UserID: a.owner.ID})
		if won := race(t, []*betterauth.Error{organization.ErrOrganizationAlreadyExists}, create, create, create); won != 1 {
			t.Errorf("created %d times", won)
		}
		if n, members := a.count[organization.Organization](t), a.count[organization.Member](t); n != 1 || members != 1 {
			t.Errorf("%d organizations with %d members", n, members)
		}
	})
}

// Giving an accepted invitation back must not touch one that somebody has
// decided on since.
func TestInvitationStatusIsGuarded(t *testing.T) {
	t.Parallel()
	onDatabases(t, organization.Config{}, func(t *testing.T, a *app, d database) {
		a.create(t, a.owner, "acme")
		i := a.invite(t, a.owner, "bob@example.com", nil, "member")
		move := func(from, to organization.InvitationStatus) error {
			_, err := a.DB().Update[organization.Invitation](t.Context(), db.Patch{"status": to}, db.Eq("id", i.ID), db.Eq("status", from))
			return err
		}
		if err := errors.Join(move(organization.Pending, organization.Accepted), move(organization.Accepted, organization.Rejected)); err != nil {
			t.Fatal(err)
		}
		if err := move(organization.Accepted, organization.Pending); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("a stale update: %v", err)
		}
		if got := a.first[organization.Invitation](t); got.Status != organization.Rejected {
			t.Errorf("the invitation is %s", got.Status)
		}
	})
}

// TypeScript servers store the same key and count.
func TestStoredTeamMember(t *testing.T) {
	t.Parallel()
	n := 0
	a := start(t, withTeams, func(c *betterauth.Config) {
		c.Advanced.IDs = db.CustomIDs(func(table string) string { n++; return table + strings.Repeat("-", n) })
	})
	a.create(t, a.owner, "acme")
	m := a.first[organization.TeamMember](t)
	// echo -n '["team-1","user-1"]' | openssl dgst -sha256 -binary | basenc --base64url
	const want = "q2l3Rfjg7lVPxWsiTmz4MdMdWfSfMMgiwE_nXwdpNRc"
	if got, err := organization.MembershipKey("team-1", "user-1"); err != nil || got != want {
		t.Errorf("key %q, %v, want %q", got, err, want)
	}
	if key, _ := organization.MembershipKey(m.TeamID, m.UserID); m.MembershipKey == nil || *m.MembershipKey != key {
		t.Errorf("stored key %v, want %q", m.MembershipKey, key)
	}
}
