package organization

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"sync"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/rowlock"
)

// An operation that uses up a limit checks it twice. The first check refuses a request
// before any hook has run. The second one is in the transaction that stores the
// result, which locks a row first: that of the user for the number of organizations,
// else that of the organization. Those who wait for it count again when it is their
// turn.
//
// Transactions lock the user before the organization, and that before its
// invitations, teams and members, so that they never wait for each other in a circle.
// The functions of the configuration that compute limits run before the transaction,
// since they may take their time or use a connection of their own.

// exclusive runs f in a transaction once lock has locked a row in it, one at a time
// for each key.
//
// Requests to this server queue up before their transaction begins. Otherwise each
// would hold a connection while it waits, and a database that does not let
// transactions wait but aborts them would run them over and over.
func (p *Plugin) exclusive(ctx context.Context, key string, lock, f func(ctx context.Context) error) error {
	release := func() {}
	if !db.InTransaction(ctx) { // those in the queue may wait for its connection or locks
		unlock, err := p.queue.Acquire(ctx, key)
		if err != nil {
			return err
		}
		release = sync.OnceFunc(unlock)
		defer release()
	}
	return p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		// This comes before the after hooks, which may need the queue themselves.
		if err := db.AfterCommit(ctx, func(context.Context) error { release(); return nil }); err != nil {
			return err
		}
		if err := lock(ctx); err != nil {
			return err
		}
		return f(ctx)
	})
}

// inOrganization runs f in a transaction that has locked the organization.
func (p *Plugin) inOrganization(ctx context.Context, o *Organization, f func(ctx context.Context) error) error {
	return p.exclusive(ctx, "organization "+o.ID, func(ctx context.Context) error {
		err := rowlock.Lock(ctx, p.Auth().DB(), o.ID, o, func(o *Organization) db.Values {
			values := db.Values{"createdAt": o.CreatedAt}
			maps.Copy(values, o.Extra)
			return values
		})
		if errors.Is(err, db.ErrNotFound) {
			return ErrOrganizationNotFound.WithStatus(http.StatusBadRequest)
		}
		return err
	}, f)
}

// checkLimit returns refused if there are as many rows as a limit allows. A negative
// one is none.
func (p *Plugin) checkLimit[T db.Model](ctx context.Context, limit int, refused error, where ...db.Query) error {
	if limit < 0 {
		return nil
	}
	n, err := p.Auth().DB().Count[T](ctx, where...)
	if err == nil && n >= limit {
		return refused
	}
	return err
}

// organizationLimit returns the number of organizations of which a user can be a
// member and create another.
func (p *Plugin) organizationLimit(ctx context.Context, u *betterauth.User) (int, error) {
	if f := p.config.MaxOrganizationsFunc; f != nil {
		return f(ctx, u)
	}
	return p.config.MaxOrganizations, nil
}

func (p *Plugin) checkOrganizationLimit(ctx context.Context, limit int, userID string) error {
	return p.checkLimit[Member](ctx, limit, ErrTooManyOrganizations.WithStatus(http.StatusForbidden), db.Eq("userId", userID))
}

// withinOrganizationLimit runs f in a transaction that has locked the user, if the limit
// allows another organization.
func (p *Plugin) withinOrganizationLimit(ctx context.Context, limit int, userID string, f func(ctx context.Context) error) error {
	deleted := betterauth.StatusError(http.StatusUnauthorized, "")
	// A session may hold an incomplete copy of the user.
	u, err := p.Auth().Users.Get(ctx, userID)
	if errors.Is(err, db.ErrNotFound) {
		return deleted
	}
	if err != nil {
		return err
	}
	return p.exclusive(ctx, "user "+userID, func(ctx context.Context) error {
		err := rowlock.User(ctx, p.Auth().DB(), u)
		if errors.Is(err, db.ErrNotFound) {
			return deleted
		}
		if err != nil {
			return err
		}
		return p.checkOrganizationLimit(ctx, limit, userID)
	}, f)
}

// memberLimit returns the number of members an organization may have when u joins.
func (p *Plugin) memberLimit(ctx context.Context, u *betterauth.User, o *Organization) (int, error) {
	if f := p.config.MaxMembersFunc; f != nil {
		return f(ctx, MaxMembersInput{User: u, Organization: o})
	}
	return p.config.MaxMembers, nil
}

func (p *Plugin) checkRoom(ctx context.Context, limit int, organizationID string) error {
	return p.checkLimit[Member](ctx, limit, ErrMemberLimitReached.WithStatus(http.StatusForbidden), db.Eq("organizationId", organizationID))
}

// invitationLimit returns the number of open invitations an organization may have.
func (p *Plugin) invitationLimit(ctx context.Context, in MaxInvitationsInput) (int, error) {
	if f := p.config.MaxInvitationsFunc; f != nil {
		return f(ctx, in)
	}
	return p.config.MaxInvitations, nil
}

// checkInvitationLimit does not count the invitations that are about to be replaced.
func (p *Plugin) checkInvitationLimit(ctx context.Context, limit int, organizationID string, replaced []Invitation) error {
	if limit >= 0 {
		limit += len(replaced)
	}
	return p.checkLimit[Invitation](ctx, limit, ErrInvitationLimitReached.WithStatus(http.StatusForbidden), openInvitations(organizationID)...)
}

// teamLimit returns the number of teams an organization may have.
func (p *Plugin) teamLimit(ctx context.Context, organizationID string, s *betterauth.SessionUser) (int, error) {
	if f := p.config.Teams.MaxFunc; f != nil {
		return f(ctx, MaxTeamsInput{OrganizationID: organizationID, Session: s})
	}
	return p.config.Teams.Max, nil
}

func (p *Plugin) checkTeamLimit(ctx context.Context, limit int, organizationID string) error {
	return p.checkLimit[Team](ctx, limit, ErrTooManyTeams.WithStatus(http.StatusBadRequest), db.Eq("organizationId", organizationID))
}

// seatLimit returns the number of members a team may have.
func (p *Plugin) seatLimit(ctx context.Context, organizationID, teamID string, s *betterauth.SessionUser) (int, error) {
	if f := p.config.Teams.MaxMembersFunc; f != nil {
		return f(ctx, MaxTeamMembersInput{TeamID: teamID, OrganizationID: organizationID, Session: s})
	}
	return p.config.Teams.MaxMembers, nil
}

// seatLimits asks for the limits of teams before the transaction that needs them. An
// error only matters if the team is still there by then.
func (p *Plugin) seatLimits(ctx context.Context, organizationID string, teamIDs []string, s *betterauth.SessionUser) func(teamID string) (int, error) {
	type answer struct {
		limit int
		err   error
	}
	known := make(map[string]answer, len(teamIDs))
	for _, id := range teamIDs {
		limit, err := p.seatLimit(ctx, organizationID, id, s)
		known[id] = answer{limit, err}
	}
	return func(id string) (int, error) {
		if a, ok := known[id]; ok {
			return a.limit, a.err
		}
		return p.seatLimit(ctx, organizationID, id, s)
	}
}

// roleLimit returns the number of dynamic roles an organization may have.
func (p *Plugin) roleLimit(ctx context.Context, organizationID string) (int, error) {
	if f := p.config.DynamicRoles.MaxFunc; f != nil {
		return f(ctx, organizationID)
	}
	return p.config.DynamicRoles.Max, nil
}

func (p *Plugin) checkRoleLimit(ctx context.Context, limit int, organizationID string) error {
	return p.checkLimit[DynamicRole](ctx, limit, ErrTooManyRoles.WithStatus(http.StatusBadRequest), db.Eq("organizationId", organizationID))
}
