package organization_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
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

// meeting is a point that nobody passes before all others have arrived. A hook that
// waits there runs after the first check of a limit and before anything is stored.
type meeting struct {
	expected atomic.Int64
	open     atomic.Pointer[chan struct{}]
}

// expect makes the next n callers of wait meet.
func (m *meeting) expect(n int) {
	m.open.Store(new(make(chan struct{})))
	m.expected.Store(int64(n))
}

func (m *meeting) wait() {
	open := m.open.Load()
	if open == nil {
		return
	}
	switch left := m.expected.Add(-1); {
	case left == 0:
		close(*open)
	case left > 0:
		<-*open
	}
}

func meet[E any](m *meeting) organization.Hook[E] {
	return func(context.Context, *E) error { m.wait(); return nil }
}

// twoServers share a database. Requests that race have to use both, since those to
// the same one wait for each other before they reach the database.
type twoServers struct {
	*app
	other *organization.Plugin
	*meeting
}

// server returns one of the two.
func (a *twoServers) server(i int) *organization.API {
	if i%2 == 0 {
		return &a.org.API
	}
	return &a.other.API
}

// onLockingDatabases is onDatabases for what takes a transaction.
func onLockingDatabases(t *testing.T, c func(m *meeting) organization.Config, test func(t *testing.T, a *twoServers)) {
	for _, d := range databases {
		if !d.transactions {
			continue
		}
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()
			m, configure := new(meeting), d.configure(t)
			var shared db.Opener
			config := c(m)
			a := startOn(t, d.options, config, configure, func(c *betterauth.Config) { shared = c.Database })
			other := organization.New(config)
			betterauthtest.Options{DisableTestUser: true}.New(t, func(c *betterauth.Config) {
				c.Database, c.Plugins = shared, append(c.Plugins, other)
			})
			test(t, &twoServers{a, other, m})
		})
	}
}

func TestMemberLimitAtTheSameTime(t *testing.T) {
	t.Parallel()
	const limit, people = 4, 8
	var asked, created atomic.Int64
	onLockingDatabases(t, func(m *meeting) organization.Config {
		return organization.Config{
			MaxMembersFunc: func(context.Context, organization.MaxMembersInput) (int, error) { asked.Add(1); return limit, nil },
			Hooks: organization.Hooks{
				BeforeAcceptInvitation: meet[organization.InvitationEvent](m),
				BeforeAddMember:        meet[organization.MemberEvent](m),
				AfterAcceptInvitation:  func(context.Context, *organization.InvitationEvent) error { created.Add(1); return nil },
				AfterAddMember:         func(context.Context, *organization.MemberEvent) error { created.Add(1); return nil },
			},
			Tables: organization.Tables{Organization: db.TableOptions{Extra: []*db.Column{
				{Name: "changedAt", Kind: db.KindTime, Nullable: true, OnUpdate: func() any { return time.Now() }},
			}}},
		}
	}, func(t *testing.T, a *twoServers) {
		o := a.create(t, a.owner, "acme")
		call(t, a.org.API.Update, a.owner, organization.UpdateInput{Data: organization.Changes{Name: new("Acme")}})
		before := a.first[organization.Organization](t)
		var join []func() error
		for i := range people {
			p := a.person(t, "user"+strconv.Itoa(i)+"@example.com")
			if i%2 == 0 {
				join = append(join, attempt(t, a.server(i/2).AcceptInvitation, p, answer(a.invite(t, a.owner, p.Email, nil, "member"))))
			} else {
				join = append(join, attempt(t, a.server(i/2).AddMember, nil, organization.AddMemberInput{UserID: p.ID, OrganizationID: o.ID, Role: []string{"member"}}))
			}
		}
		a.expect(people)
		if won := race(t, []*betterauth.Error{organization.ErrMemberLimitReached}, join...); won != limit-1 {
			t.Errorf("%d people joined", won)
		}
		if n := a.count[organization.Member](t); n != limit {
			t.Errorf("%d members", n)
		}
		if open, accepted := a.count[organization.Invitation](t, db.Eq("status", organization.Pending)), a.count[organization.Invitation](t, db.Eq("status", organization.Accepted)); open+accepted != people/2 || accepted > limit-1 {
			t.Errorf("%d invitations are open and %d accepted", open, accepted)
		}
		if after := a.first[organization.Organization](t); !reflect.DeepEqual(after, before) {
			t.Errorf("the organization has changed from %+v to %+v", before, after)
		}
	})
	t.Cleanup(func() {
		// Nobody is asked again and nothing announced twice, however often a transaction runs.
		if n := int(asked.Load()); n%people != 0 {
			t.Errorf("MaxMembersFunc ran %d times for %d requests per database", n, people)
		}
		if n := int(created.Load()); n%limit != 0 { // with the creator
			t.Errorf("the hooks ran %d times for %d members per database", n, limit)
		}
	})
}

func TestOneMembershipPerUser(t *testing.T) {
	t.Parallel()
	onLockingDatabases(t, func(m *meeting) organization.Config {
		return organization.Config{Hooks: organization.Hooks{
			BeforeAcceptInvitation: meet[organization.InvitationEvent](m), BeforeAddMember: meet[organization.MemberEvent](m),
		}}
	}, func(t *testing.T, a *twoServers) {
		o := a.create(t, a.owner, "acme")
		bob := a.person(t, "bob@example.com")
		accept := attempt(t, a.org.API.AcceptInvitation, bob, answer(a.invite(t, a.owner, bob.Email, nil, "member")))
		add := func(i int) func() error {
			return attempt(t, a.server(i).AddMember, nil, organization.AddMemberInput{UserID: bob.ID, OrganizationID: o.ID, Role: []string{"admin"}})
		}
		a.expect(4)
		// Whoever accepts an invitation as a member gets the membership they have.
		if won := race(t, []*betterauth.Error{organization.ErrAlreadyMember}, add(0), accept, add(1), add(1)); won != 1 && won != 2 {
			t.Errorf("%d requests succeeded", won)
		}
		if n := a.count[organization.Member](t, db.Eq("userId", bob.ID)); n != 1 {
			t.Errorf("%d memberships", n)
		}
	})
}

func TestOrganizationLimitAtTheSameTime(t *testing.T) {
	t.Parallel()
	const limit, requests = 2, 8
	onLockingDatabases(t, func(m *meeting) organization.Config {
		return organization.Config{MaxOrganizations: limit, Hooks: organization.Hooks{BeforeCreateOrganization: meet[organization.OrganizationEvent](m)}}
	}, func(t *testing.T, a *twoServers) {
		before, err := a.Users.Get(t.Context(), a.owner.ID)
		if err != nil {
			t.Fatal(err)
		}
		var create []func() error
		for i := range requests {
			create = append(create, attempt(t, a.server(i).Create, a.owner, organization.CreateInput{Name: "x", Slug: "x" + strconv.Itoa(i)}))
		}
		a.expect(requests)
		if won := race(t, []*betterauth.Error{organization.ErrTooManyOrganizations}, create...); won != limit {
			t.Errorf("created %d times", won)
		}
		if n, members := a.count[organization.Organization](t), a.count[organization.Member](t); n != limit || members != limit {
			t.Errorf("%d organizations with %d members", n, members)
		}
		if after, err := a.Users.Get(t.Context(), a.owner.ID); err != nil || !reflect.DeepEqual(after, before) {
			t.Errorf("the user has changed from %+v to %+v, %v", before, after, err)
		}
	})
}

func TestTeamLimitAtTheSameTime(t *testing.T) {
	t.Parallel()
	const limit, requests = 2, 8
	onLockingDatabases(t, func(m *meeting) organization.Config {
		return organization.Config{
			Teams: organization.Teams{Enabled: true, DisableDefaultTeam: true, Max: limit, MaxMembers: limit},
			Hooks: organization.Hooks{BeforeCreateTeam: meet[organization.TeamEvent](m), BeforeAddTeamMember: meet[organization.TeamMemberEvent](m)},
		}
	}, func(t *testing.T, a *twoServers) {
		o := a.create(t, a.owner, "acme")
		var create, join []func() error
		for i := range requests {
			create = append(create, attempt(t, a.server(i).CreateTeam, a.owner, organization.CreateTeamInput{Name: strconv.Itoa(i)}))
		}
		a.expect(requests)
		if won := race(t, []*betterauth.Error{organization.ErrTooManyTeams}, create...); won != limit {
			t.Errorf("created %d times", won)
		}
		if n := a.count[organization.Team](t); n != limit {
			t.Fatalf("%d teams", n)
		}
		team := a.first[organization.Team](t).ID
		for i := range requests {
			p := a.person(t, "user"+strconv.Itoa(i)+"@example.com")
			a.join(t, o.ID, p, "member")
			join = append(join, attempt(t, a.server(i).AddTeamMember, a.owner, organization.TeamMemberInput{TeamID: team, UserID: p.ID}))
		}
		a.expect(requests)
		if won := race(t, []*betterauth.Error{organization.ErrTeamMemberLimitReached}, join...); won != limit {
			t.Errorf("%d people joined the team", won)
		}
		if n := a.count[organization.TeamMember](t); n != limit {
			t.Errorf("%d members of the team", n)
		}
	})
}

func TestInvitationsAtTheSameTime(t *testing.T) {
	t.Parallel()
	const limit, requests = 2, 8
	for name, tt := range map[string]struct {
		same, resend, replace bool
		refused               *betterauth.Error
		won, sent, pending    int
	}{
		"different addresses": {refused: organization.ErrInvitationLimitReached, won: limit, sent: limit, pending: limit},
		"same address":        {same: true, refused: organization.ErrAlreadyInvited, won: 1, sent: 1, pending: 1},
		"resend":              {same: true, resend: true, won: requests, sent: requests, pending: 1},
		"replace":             {same: true, replace: true, won: requests, sent: requests, pending: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var sent sync.Map
			onLockingDatabases(t, func(m *meeting) organization.Config {
				n := new(atomic.Int64)
				sent.Store(m, n)
				return organization.Config{
					MaxInvitations: limit, ReplaceInvitations: tt.replace,
					SendInvitation: func(context.Context, organization.InvitationMail) error { n.Add(1); return nil },
					Hooks:          organization.Hooks{BeforeCreateInvitation: meet[organization.InvitationEvent](m)},
				}
			}, func(t *testing.T, a *twoServers) {
				a.create(t, a.owner, "acme")
				var invite []func() error
				for i := range requests {
					in := inviteInput("user@example.com", "member")
					if !tt.same {
						in = inviteInput("user"+strconv.Itoa(i)+"@example.com", "member")
					}
					in.Resend = tt.resend
					invite = append(invite, attempt(t, a.server(i).CreateInvitation, a.owner, in))
				}
				var allowed []*betterauth.Error
				if tt.refused != nil {
					allowed = append(allowed, tt.refused)
				}
				a.expect(requests)
				if won := race(t, allowed, invite...); won != tt.won {
					t.Errorf("%d requests succeeded, want %d", won, tt.won)
				}
				if n := a.count[organization.Invitation](t, db.Eq("status", organization.Pending)); n != tt.pending {
					t.Errorf("%d pending invitations, want %d", n, tt.pending)
				}
				mails, _ := sent.Load(a.meeting)
				if n := int(mails.(*atomic.Int64).Load()); n != tt.sent {
					t.Errorf("%d mails, want %d", n, tt.sent)
				}
			})
		})
	}
}

func TestDynamicRolesAtTheSameTime(t *testing.T) {
	t.Parallel()
	const limit, requests = 2, 8
	for name, tt := range map[string]struct {
		same    bool
		refused *betterauth.Error
		won     int
	}{
		"different names": {false, organization.ErrTooManyRoles, limit},
		"same name":       {true, organization.ErrRoleNameTaken, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			onLockingDatabases(t, func(m *meeting) organization.Config {
				return organization.Config{
					Control: access.New(organization.Statements()),
					// It runs before the first check, and there is no hook after that.
					DynamicRoles: organization.DynamicRoles{Enabled: true, MaxFunc: func(context.Context, string) (int, error) { m.wait(); return limit, nil }},
				}
			}, func(t *testing.T, a *twoServers) {
				a.create(t, a.owner, "acme")
				var create []func() error
				for i := range requests {
					in := organization.CreateRoleInput{Role: "role", Permission: access.Statements{}}
					if !tt.same {
						in.Role += strconv.Itoa(i)
					}
					create = append(create, attempt(t, a.server(i).CreateRole, a.owner, in))
				}
				a.expect(requests)
				if won := race(t, []*betterauth.Error{tt.refused}, create...); won != tt.won {
					t.Errorf("created %d times, want %d", won, tt.won)
				}
				if n := a.count[organization.DynamicRole](t); n != tt.won {
					t.Errorf("%d roles, want %d", n, tt.won)
				}
			})
		})
	}
}

// Whoever joins an organization that is being deleted leaves nothing behind.
func TestDeleteWhileJoining(t *testing.T) {
	t.Parallel()
	onLockingDatabases(t, func(m *meeting) organization.Config {
		return organization.Config{Teams: organization.Teams{Enabled: true}, Hooks: organization.Hooks{
			BeforeAcceptInvitation: meet[organization.InvitationEvent](m), BeforeAddMember: meet[organization.MemberEvent](m),
			BeforeDeleteOrganization: meet[organization.OrganizationEvent](m),
		}}
	}, func(t *testing.T, a *twoServers) {
		o := a.create(t, a.owner, "acme")
		team := a.team(t, a.owner, "Team")
		run := []func() error{attempt(t, a.org.API.Delete, a.owner, organization.DeleteInput{OrganizationID: o.ID})}
		for i := range 6 {
			p := a.person(t, "user"+strconv.Itoa(i)+"@example.com")
			if i%2 == 0 {
				run = append(run, attempt(t, a.server(i/2).AcceptInvitation, p, answer(a.invite(t, a.owner, p.Email, []string{team.ID}, "member"))))
			} else {
				run = append(run, attempt(t, a.server(i/2).AddMember, nil, organization.AddMemberInput{UserID: p.ID, OrganizationID: o.ID, TeamID: team.ID, Role: []string{"member"}}))
			}
		}
		a.expect(len(run))
		race(t, []*betterauth.Error{organization.ErrOrganizationNotFound}, run...)
		if n := []int{a.count[organization.Organization](t), a.count[organization.Member](t), a.count[organization.Team](t), a.count[organization.TeamMember](t), a.count[organization.Invitation](t)}; !slices.Equal(n, make([]int, len(n))) {
			t.Errorf("%v organizations, members, teams, members of teams and invitations are left", n)
		}
	})
}

// An after hook runs while others wait for the organization or the user, and may use
// them itself.
func TestAfterHookUsesTheSameRow(t *testing.T) {
	t.Parallel()
	var p *organization.Plugin
	nested := 0
	a := start(t, organization.Config{MaxOrganizations: 2, Hooks: organization.Hooks{
		AfterCreateOrganization: func(ctx context.Context, e *organization.OrganizationEvent) error {
			if nested++; nested > 1 {
				return nil
			}
			_, err := p.API.Create.Call(ctx, organization.CreateInput{Name: "y", Slug: "y", UserID: e.User.ID})
			return err
		},
	}})
	p = a.org
	a.create(t, a.owner, "x")
	if n := a.count[organization.Organization](t); n != 2 {
		t.Errorf("%d organizations", n)
	}
	refused(t, a.org.API.Create, a.owner, organization.CreateInput{Name: "z", Slug: "z"}, http.StatusForbidden, organization.ErrTooManyOrganizations)

	// A caller with a transaction of its own does not wait for the queue.
	bob := a.person(t, "bob@example.com")
	o := a.first[organization.Organization](t, db.Eq("slug", "x"))
	err := a.DB().InTx(t.Context(), func(ctx context.Context) error {
		if _, err := a.org.API.AddMember.Call(ctx, organization.AddMemberInput{UserID: bob.ID, OrganizationID: o.ID, Role: []string{"member"}}); err != nil {
			return err
		}
		_, err := a.org.API.AddMember.Call(ctx, organization.AddMemberInput{UserID: bob.ID, OrganizationID: o.ID, Role: []string{"member"}})
		if !errors.Is(err, organization.ErrAlreadyMember) {
			t.Errorf("a second membership: %v", err)
		}
		return nil
	})
	if n := a.count[organization.Member](t, db.Eq("userId", bob.ID)); n != 1 || err != nil {
		t.Errorf("%d memberships, %v", n, err)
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
	c := organization.Config{Teams: organization.Teams{Enabled: true, DisableDefaultTeam: true, MaxMembers: 4}}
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
			attempt(t, a.org.API.Leave, people[0], organization.LeaveInput{OrganizationID: o.ID}),
			attempt(t, a.org.API.Leave, people[1], organization.LeaveInput{OrganizationID: o.ID}),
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
		create := attempt(t, a.org.API.Create, nil, organization.CreateInput{Name: "x", Slug: "x", UserID: a.owner.ID})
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
