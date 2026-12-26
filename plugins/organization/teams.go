package organization

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

// CreateTeamInput is the input of [API.CreateTeam].
type CreateTeamInput struct {
	Name           string `json:"name" doc:"The name of the team. Eg: \"my-team\""`
	OrganizationID string `json:"organizationId" check:"optional" doc:"The organization ID which the team will be created in. Defaults to the active organization. Eg: \"organization-id\""`
	// Extra holds values for additional columns.
	Extra map[string]any `json:",embed"`
}

// UpdateTeamInput is the input of [API.UpdateTeam].
type UpdateTeamInput struct {
	TeamID string      `json:"teamId" doc:"The ID of the team to be updated. Eg: \"team-id\""`
	Data   TeamChanges `json:"data"`
}

// TeamChanges holds new values for a team. Fields that are not set stay as they
// are.
type TeamChanges struct {
	Name *string `json:"name" check:"nonempty"`
	// OrganizationID says which organization the team belongs to, by default the
	// active one. It does not move the team.
	OrganizationID string `json:"organizationId" check:"optional"`
	// Extra holds values for additional columns.
	Extra map[string]any `json:",embed"`
}

// DeleteTeamInput is the input of [API.DeleteTeam].
type DeleteTeamInput struct {
	TeamID         string `json:"teamId" doc:"The team ID of the team to remove. Eg: \"team-id\""`
	OrganizationID string `json:"organizationId" check:"optional" doc:"The organization ID which the team falls under. If not provided, it will default to the user's active organization. Eg: \"organization-id\""`
}

// MessageResult confirms an operation.
type MessageResult struct {
	Message string `json:"message"`
}

// ListTeamsInput is the input of [API.ListTeams].
type ListTeamsInput struct {
	OrganizationID string `query:"organizationId" check:"optional" doc:"The organization ID which the teams are under to list. Defaults to the users active organization. Eg: \"organization-id\""`
}

// SetActiveTeamInput is the input of [API.SetActiveTeam]. A null TeamID leaves the
// active team. Without a value the current one is confirmed.
type SetActiveTeamInput struct {
	TeamID opt.Value[string] `json:"teamId" doc:"The team id to set as active. It can be null to unset the active team"`
}

// ListUserTeamsInput is the input of [API.ListUserTeams].
type ListUserTeamsInput struct {
	UserID         string `query:"userId" check:"optional" doc:"The user ID to list teams for. Defaults to the current session user."`
	OrganizationID string `query:"organizationId" check:"optional" doc:"The organization ID to scope the team list to. When omitted on a self-query, teams are returned across every organization the user belongs to. When querying another user, falls back to the session's active organization and is required if there is no active organization."`
}

// ListTeamMembersInput is the input of [API.ListTeamMembers].
type ListTeamMembersInput struct {
	TeamID string `query:"teamId" check:"optional" doc:"The team whose members we should return. If this is not provided the members of the current active team get returned."`
}

// TeamMemberInput is the input of [API.AddTeamMember] and [API.RemoveTeamMember].
type TeamMemberInput struct {
	TeamID         string `json:"teamId" doc:"The team of the member."`
	UserID         string `json:"userId" check:"coerce" doc:"The user Id which represents the member."`
	OrganizationID string `json:"organizationId" check:"optional" doc:"The organization ID which the team falls under. If not provided, it will default to the user's active organization."`
}

func (p *Plugin) teamEndpoints() {
	post, get := []string{http.MethodPost}, []string{http.MethodGet}
	session := []betterauth.Middleware{betterauth.NeedSession}
	extra := p.config.Tables.Team.Extra
	p.API.CreateTeam = betterauth.NewEndpoint(betterauth.Spec{
		Name: "createTeam", Methods: post, Path: "/organization/create-team", Columns: input("", extra, false),
		Doc: betterauth.Doc{Description: "Create a new team within an organization"},
	}, p.createTeam)
	p.API.UpdateTeam = betterauth.NewEndpoint(betterauth.Spec{
		Name: "updateTeam", Methods: post, Path: "/organization/update-team", NeedsHeader: true, Use: session, Columns: input("data", extra, true),
		Doc: betterauth.Doc{Description: "Update an existing team in an organization"},
	}, p.updateTeam)
	p.API.DeleteTeam = betterauth.NewEndpoint(betterauth.Spec{
		Name: "removeTeam", Methods: post, Path: "/organization/remove-team",
		Doc: betterauth.Doc{Description: "Remove a team from an organization"},
	}, p.removeTeam)
	p.API.ListTeams = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listOrganizationTeams", Methods: get, Path: "/organization/list-teams", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "List all teams in an organization"},
	}, p.listOrganizationTeams)
	p.API.SetActiveTeam = betterauth.NewEndpoint(betterauth.Spec{
		Name: "setActiveTeam", Methods: post, Path: "/organization/set-active-team", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "Set the active team for the current active organization"},
	}, p.setActiveTeam)
	p.API.ListUserTeams = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listUserTeams", Methods: get, Path: "/organization/list-user-teams", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "List teams for a user. Without parameters, returns teams for the current user across every organization they belong to. Pass `organizationId` to scope the result to a specific organization. Pass `userId` to list teams for another member; this requires `member:update` permission in the target organization (the explicit `organizationId` if provided, otherwise the session's active organization)."},
	}, p.listUserTeams)
	p.API.ListTeamMembers = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listTeamMembers", Methods: get, Path: "/organization/list-team-members", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "List the members of the given team."},
	}, p.listTeamMembers)
	p.API.AddTeamMember = betterauth.NewEndpoint(betterauth.Spec{
		Name: "addTeamMember", Methods: post, Path: "/organization/add-team-member", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "The newly created member"},
	}, p.addTeamMember)
	p.API.RemoveTeamMember = betterauth.NewEndpoint(betterauth.Spec{
		Name: "removeTeamMember", Methods: post, Path: "/organization/remove-team-member", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "Remove a member from a team"},
	}, p.removeTeamMember)
}

// team returns a team of the organization.
func (p *Plugin) team(ctx context.Context, organizationID, id string) (*Team, error) {
	t, err := p.Auth().DB().First[Team](ctx, db.Eq("id", id), db.Eq("organizationId", organizationID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, ErrTeamNotFound.WithStatus(http.StatusBadRequest)
	}
	return t, err
}

// teamLimit returns the number of members a team may have, or a negative one.
func (p *Plugin) teamLimit(ctx context.Context, organizationID, teamID string, s *betterauth.SessionUser) (int, error) {
	if f := p.config.Teams.MaxMembersFunc; f != nil {
		return f(ctx, MaxTeamMembersInput{TeamID: teamID, OrganizationID: organizationID, Session: s})
	}
	return p.config.Teams.MaxMembers, nil
}

// membershipKey equals what the TypeScript server stores.
func membershipKey(teamID, userID string) (string, error) {
	pair, err := jsonx.Marshal([]string{teamID, userID})
	sum := sha256.Sum256(pair)
	return base64.RawURLEncoding.EncodeToString(sum[:]), err
}

// teamMember returns the membership of a user in a team, or nil.
func (p *Plugin) teamMember(ctx context.Context, teamID, userID string) (*TeamMember, error) {
	return optional(p.Auth().DB().First[TeamMember](ctx, db.Eq("teamId", teamID), db.Eq("userId", userID)))
}

// joinTeam adds a user to a team, or returns the membership they have. The
// member count of the team is what enforces the limit: raising it locks the row,
// so requests for the last seat wait for each other.
func (p *Plugin) joinTeam(ctx context.Context, organizationID, teamID, userID string, s *betterauth.SessionUser) (*TeamMember, error) {
	limit, err := p.teamLimit(ctx, organizationID, teamID, s)
	if err != nil {
		return nil, err
	}
	key, err := membershipKey(teamID, userID)
	if err != nil {
		return nil, err
	}
	conn, id := p.Auth().DB(), db.Eq("id", teamID)
	var joined *TeamMember
	err = conn.InTx(ctx, func(ctx context.Context) error {
		var err error
		if joined, err = p.teamMember(ctx, teamID, userID); joined != nil || err != nil {
			return err
		}
		n, err := conn.Count[TeamMember](ctx, db.Eq("teamId", teamID))
		if err != nil {
			return err
		}
		// Rows of older versions are not in the count.
		if _, err := conn.UpdateAll[Team](ctx, db.Patch{"memberCount": n}, id, db.Lt("memberCount", n)); err != nil {
			return err
		}
		seat := []db.Query{id}
		if limit >= 0 {
			seat = append(seat, db.Lt("memberCount", limit))
		}
		taken, err := conn.UpdateAll[Team](ctx, db.Patch{"memberCount": db.Add(1)}, seat...)
		if err != nil {
			return err
		}
		if taken == 0 && limit >= 0 {
			// The last seat may have gone to the same user a moment ago.
			if joined, err = p.teamMember(ctx, teamID, userID); joined != nil || err != nil {
				return err
			}
			return ErrTeamMemberLimitReached.WithStatus(http.StatusForbidden)
		}
		joined = &TeamMember{TeamID: teamID, UserID: userID, MembershipKey: &key, CreatedAt: new(js.Now())}
		err = conn.Insert(ctx, joined)
		if !errors.Is(err, db.ErrUnique) {
			return p.undoWithoutTx(ctx, err, func(ctx context.Context) error { return p.freeSeats(ctx, []string{teamID}) })
		}
		// The same user has joined in the meantime. Running the transaction again
		// finds that membership. Without transactions it is there already.
		found, lookup := p.teamMember(ctx, teamID, userID)
		if lookup != nil || found == nil {
			return fmt.Errorf("%w: %w", db.ErrTxConflict, err)
		}
		joined = found
		return p.freeSeats(ctx, []string{teamID})
	})
	return joined, err
}

// freeSeats lowers the member counts of teams by one.
func (p *Plugin) freeSeats(ctx context.Context, teamIDs []string) error {
	_, err := p.Auth().DB().UpdateAll[Team](ctx, db.Patch{"memberCount": db.Add(-1)}, db.In("id", teamIDs), db.Gt("memberCount", 0))
	return err
}

// leaveTeams removes a user from all teams of an organization.
func (p *Plugin) leaveTeams(ctx context.Context, organizationID, userID string) error {
	conn := p.Auth().DB()
	joined, err := conn.Find[TeamMember](ctx, db.Eq("userId", userID), db.NoLimit())
	if err != nil || len(joined) == 0 {
		return err
	}
	ids := make([]string, len(joined))
	for i := range joined {
		ids[i] = joined[i].TeamID
	}
	teams, err := conn.Find[Team](ctx, db.Eq("organizationId", organizationID), db.In("id", ids), db.NoLimit())
	if err != nil || len(teams) == 0 {
		return err
	}
	ids = teamIDs(teams)
	if _, err := conn.Delete[TeamMember](ctx, db.Eq("userId", userID), db.In("teamId", ids)); err != nil {
		return err
	}
	return p.freeSeats(ctx, ids)
}

// forgetUser runs in the transaction that deletes a user. SQL databases would
// cascade, but leave the member counts of teams as they are, and MongoDB does
// not cascade at all.
func (p *Plugin) forgetUser(ctx context.Context, u *betterauth.User) error {
	conn, of := p.Auth().DB(), db.Eq("userId", u.ID)
	if p.config.Teams.Enabled {
		joined, err := conn.Find[TeamMember](ctx, of, db.NoLimit())
		if err != nil {
			return err
		}
		if len(joined) > 0 {
			ids := make([]string, len(joined))
			for i := range joined {
				ids[i] = joined[i].TeamID
			}
			if _, err := conn.Delete[TeamMember](ctx, of); err != nil {
				return err
			}
			if err := p.freeSeats(ctx, ids); err != nil {
				return err
			}
		}
	}
	if _, err := conn.Delete[Member](ctx, of); err != nil {
		return err
	}
	_, err := conn.Delete[Invitation](ctx, db.Eq("inviterId", u.ID))
	return err
}

func (p *Plugin) createDefaultTeam(ctx context.Context, o *Organization, u *betterauth.User) (*Team, error) {
	t := &Team{OrganizationID: o.ID, Name: o.Name, CreatedAt: js.Now()}
	e := &TeamEvent{Team: t, Organization: o, User: u}
	if err := p.before(ctx, e, func(h *Hooks) Hook[TeamEvent] { return h.BeforeCreateTeam }); err != nil {
		return nil, err
	}
	var custom *Team
	if create := p.config.Teams.CreateDefault; create != nil {
		var err error
		if custom, err = create(ctx, o); err != nil {
			return nil, err
		}
	}
	if custom != nil {
		e.Team = custom
	} else if err := p.Auth().DB().InsertWithID(ctx, t); err != nil {
		return nil, err
	}
	// The creator joins whatever the limit is.
	if _, err := p.joinDefaultTeam(ctx, e.Team.ID, u.ID); err != nil {
		return nil, err
	}
	return e.Team, p.after(ctx, e, func(h *Hooks) Hook[TeamEvent] { return h.AfterCreateTeam })
}

// joinDefaultTeam adds the first member to a new team.
func (p *Plugin) joinDefaultTeam(ctx context.Context, teamID, userID string) (*TeamMember, error) {
	if m, err := p.teamMember(ctx, teamID, userID); m != nil || err != nil {
		return m, err // Teams.CreateDefault has added them
	}
	key, err := membershipKey(teamID, userID)
	if err != nil {
		return nil, err
	}
	m := &TeamMember{TeamID: teamID, UserID: userID, MembershipKey: &key, CreatedAt: new(js.Now())}
	if err := p.Auth().DB().Insert(ctx, m); err != nil {
		return nil, err
	}
	_, err = p.Auth().DB().UpdateAll[Team](ctx, db.Patch{"memberCount": db.Add(1)}, db.Eq("id", teamID))
	return m, err
}

func sessionUser(s *betterauth.SessionUser) *betterauth.User {
	if s == nil {
		return nil
	}
	return &s.User
}

func (p *Plugin) createTeam(ctx context.Context, r *betterauth.Request, in *CreateTeamInput) (Team, error) {
	session, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return Team{}, err
	}
	if session == nil && !trusted(r) {
		return Team{}, betterauth.StatusError(http.StatusUnauthorized, "")
	}
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return Team{}, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	if session != nil {
		m, err := p.member(ctx, id, session.User.ID, ErrNotAllowedToInvite.WithStatus(http.StatusForbidden))
		if err != nil {
			return Team{}, err
		}
		if err := p.require(ctx, m, TeamCreate, ErrNotAllowedToCreateTeams.WithStatus(http.StatusForbidden)); err != nil {
			return Team{}, err
		}
	}
	limit := p.config.Teams.Max
	if p.config.Teams.MaxFunc != nil {
		if limit, err = p.config.Teams.MaxFunc(ctx, MaxTeamsInput{OrganizationID: id, Session: session}); err != nil {
			return Team{}, err
		}
	}
	if limit >= 0 {
		n, err := p.Auth().DB().Count[Team](ctx, db.Eq("organizationId", id))
		if err != nil {
			return Team{}, err
		}
		if reached(limit, n) {
			return Team{}, ErrTooManyTeams.WithStatus(http.StatusBadRequest)
		}
	}
	o, err := p.organization(ctx, db.Eq("id", id))
	if err != nil {
		return Team{}, err
	}
	extra, err := parseExtra(p.config.Tables.Team.Extra, in.Extra, true)
	if err != nil {
		return Team{}, err
	}
	created := js.Now()
	t := &Team{Name: in.Name, OrganizationID: id, CreatedAt: created, UpdatedAt: &created, Extra: extra}
	e := &TeamEvent{Team: t, Organization: o, User: sessionUser(session)}
	if err := p.before(ctx, e, func(h *Hooks) Hook[TeamEvent] { return h.BeforeCreateTeam }); err != nil {
		return Team{}, err
	}
	if err := p.Auth().DB().InsertWithID(ctx, t); err != nil {
		return Team{}, err
	}
	if err := p.after(ctx, e, func(h *Hooks) Hook[TeamEvent] { return h.AfterCreateTeam }); err != nil {
		return Team{}, err
	}
	return *p.public(t, teamExtra), nil
}

func (p *Plugin) updateTeam(ctx context.Context, r *betterauth.Request, in *UpdateTeamInput) (Team, error) {
	session := r.Session()
	id := orActive(r, in.Data.OrganizationID)
	if id == "" {
		return Team{}, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	refused := ErrNotAllowedToUpdateTeam.WithStatus(http.StatusForbidden)
	m, err := p.member(ctx, id, session.User.ID, refused)
	if err != nil {
		return Team{}, err
	}
	if err := p.require(ctx, m, TeamUpdate, refused); err != nil {
		return Team{}, err
	}
	t, err := p.team(ctx, id, in.TeamID)
	if err != nil {
		return Team{}, err
	}
	o, err := p.organization(ctx, db.Eq("id", id))
	if err != nil {
		return Team{}, err
	}
	update := in.Data
	if update.Extra, err = parseExtra(p.config.Tables.Team.Extra, update.Extra, false); err != nil {
		return Team{}, err
	}
	e := &TeamUpdateEvent{TeamEvent: TeamEvent{Team: t, Organization: o, User: &session.User}, Update: &update}
	if err := p.before(ctx, e, func(h *Hooks) Hook[TeamUpdateEvent] { return h.BeforeUpdateTeam }); err != nil {
		return Team{}, err
	}
	set := patch(update.Extra, db.Patch{})
	if update.Name != nil {
		set["name"] = *update.Name
	}
	updated, err := p.Auth().DB().Update[Team](ctx, set, db.Eq("id", t.ID))
	if errors.Is(err, db.ErrNotFound) {
		return Team{}, ErrTeamNotFound.WithStatus(http.StatusBadRequest)
	}
	if err != nil {
		return Team{}, err
	}
	err = p.after(ctx, &TeamEvent{Team: updated, Organization: o, User: &session.User}, func(h *Hooks) Hook[TeamEvent] { return h.AfterUpdateTeam })
	if err != nil {
		return Team{}, err
	}
	return *p.public(updated, teamExtra), nil
}

func (p *Plugin) removeTeam(ctx context.Context, r *betterauth.Request, in *DeleteTeamInput) (MessageResult, error) {
	session, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return MessageResult{}, err
	}
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return MessageResult{}, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	if session == nil && !trusted(r) {
		return MessageResult{}, betterauth.StatusError(http.StatusUnauthorized, "")
	}
	if session != nil {
		refused := ErrNotAllowedToDeleteTeam.WithStatus(http.StatusForbidden)
		m, err := p.member(ctx, id, session.User.ID, refused)
		if err != nil {
			return MessageResult{}, err
		}
		if ActiveTeamID(&session.Session) == in.TeamID {
			return MessageResult{}, refused
		}
		if err := p.require(ctx, m, TeamDelete, ErrNotAllowedToDeleteTeams.WithStatus(http.StatusForbidden)); err != nil {
			return MessageResult{}, err
		}
	}
	t, err := p.team(ctx, id, in.TeamID)
	if err != nil {
		return MessageResult{}, err
	}
	if !p.config.Teams.AllowRemovingAll {
		n, err := p.Auth().DB().Count[Team](ctx, db.Eq("organizationId", id))
		if err != nil {
			return MessageResult{}, err
		}
		if n <= 1 {
			return MessageResult{}, ErrLastTeam.WithStatus(http.StatusBadRequest)
		}
	}
	o, err := p.organization(ctx, db.Eq("id", id))
	if err != nil {
		return MessageResult{}, err
	}
	e := &TeamEvent{Team: t, Organization: o, User: sessionUser(session)}
	if err := p.before(ctx, e, func(h *Hooks) Hook[TeamEvent] { return h.BeforeDeleteTeam }); err != nil {
		return MessageResult{}, err
	}
	if err := p.Auth().DB().InTx(ctx, func(ctx context.Context) error { return p.deleteTeam(ctx, t) }); err != nil {
		return MessageResult{}, err
	}
	if err := p.after(ctx, e, func(h *Hooks) Hook[TeamEvent] { return h.AfterDeleteTeam }); err != nil {
		return MessageResult{}, err
	}
	return MessageResult{Message: "Team removed successfully."}, nil
}

// deleteTeam removes a team and takes it out of pending invitations, so that
// these can still be accepted.
func (p *Plugin) deleteTeam(ctx context.Context, t *Team) error {
	conn := p.Auth().DB()
	if _, err := conn.Delete[TeamMember](ctx, db.Eq("teamId", t.ID)); err != nil {
		return err
	}
	if _, err := conn.Delete[Team](ctx, db.Eq("id", t.ID)); err != nil {
		return err
	}
	pending, err := conn.Find[Invitation](ctx, append(openInvitations(t.OrganizationID), db.Contains(teamColumn, t.ID), db.NoLimit())...)
	if err != nil {
		return err
	}
	// Most invitations are for one team, so few statements are needed.
	byRest := map[string][]string{}
	for i := range pending {
		ids := pending[i].TeamIDs()
		if rest := slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return id == t.ID }); len(rest) < len(ids) {
			key := strings.Join(rest, ",")
			byRest[key] = append(byRest[key], pending[i].ID)
		}
	}
	for rest, ids := range byRest {
		if _, err := conn.UpdateAll[Invitation](ctx, db.Patch{teamColumn: nullable(rest)}, db.In("id", ids)); err != nil {
			return err
		}
	}
	return nil
}

func (p *Plugin) listOrganizationTeams(ctx context.Context, r *betterauth.Request, in *ListTeamsInput) ([]Team, error) {
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return nil, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	if _, err := p.member(ctx, id, r.Session().User.ID, ErrNotAllowedToAccess.WithStatus(http.StatusForbidden)); err != nil {
		return nil, err
	}
	teams, err := p.Auth().DB().Find[Team](ctx, db.Eq("organizationId", id))
	return p.publicAll(teams, teamExtra), err
}

func (p *Plugin) setActiveTeam(ctx context.Context, r *betterauth.Request, in *SetActiveTeamInput) (*Team, error) {
	session := r.Session()
	current := ActiveTeamID(&session.Session)
	if in.TeamID.IsNull() {
		if current == "" {
			return nil, nil
		}
		return nil, p.activateWithCookie(ctx, r, db.Patch{activeTeam: nil})
	}
	teamID := in.TeamID.Or("")
	if teamID == "" {
		if teamID = current; teamID == "" {
			return nil, nil
		}
	}
	id := ActiveOrganizationID(&session.Session)
	if id == "" {
		return nil, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	t, err := p.team(ctx, id, teamID)
	if err != nil {
		return nil, err
	}
	if m, err := p.teamMember(ctx, teamID, session.User.ID); err != nil {
		return nil, err
	} else if m == nil {
		return nil, ErrUserNotTeamMember.WithStatus(http.StatusForbidden)
	}
	if err := p.activateWithCookie(ctx, r, db.Patch{activeTeam: t.ID}); err != nil {
		return nil, err
	}
	return p.public(t, teamExtra), nil
}

func (p *Plugin) listUserTeams(ctx context.Context, r *betterauth.Request, in *ListUserTeamsInput) ([]Team, error) {
	self := r.Session().User.ID
	refused := ErrNotMember.WithStatus(http.StatusForbidden)
	if in.UserID != "" && in.UserID != self {
		id := orActive(r, in.OrganizationID)
		if id == "" {
			return nil, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
		}
		m, err := p.member(ctx, id, self, refused)
		if err != nil {
			return nil, err
		}
		// The teams of others are for those who manage members.
		if err := p.require(ctx, m, MemberUpdate, ErrNotAllowedToUpdateMember.WithStatus(http.StatusForbidden)); err != nil {
			return nil, err
		}
		if _, err := p.member(ctx, id, in.UserID, ErrUserNotMember.WithStatus(http.StatusBadRequest)); err != nil {
			return nil, err
		}
		return p.teamsOf(ctx, in.UserID, db.Eq("organizationId", id))
	}
	if in.OrganizationID != "" {
		if _, err := p.member(ctx, in.OrganizationID, self, refused); err != nil {
			return nil, err
		}
		return p.teamsOf(ctx, self, db.Eq("organizationId", in.OrganizationID))
	}
	teams, err := p.teamsOf(ctx, self)
	if err != nil || len(teams) == 0 {
		return teams, err
	}
	// A membership in a team does not count without one in its organization.
	ids := make([]string, len(teams))
	for i := range teams {
		ids[i] = teams[i].OrganizationID
	}
	members, err := p.Auth().DB().Find[Member](ctx, db.Eq("userId", self), db.In("organizationId", ids), db.NoLimit())
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(teams, func(t Team) bool {
		return !slices.ContainsFunc(members, func(m Member) bool { return m.OrganizationID == t.OrganizationID })
	}), nil
}

// teamsOf returns the teams a user has joined, in that order.
func (p *Plugin) teamsOf(ctx context.Context, userID string, where ...db.Query) ([]Team, error) {
	joined, err := p.Auth().DB().Find[TeamMember](ctx, db.Eq("userId", userID))
	if err != nil || len(joined) == 0 {
		return []Team{}, err
	}
	position := make(map[string]int, len(joined))
	ids := make([]string, len(joined))
	for i := range joined {
		ids[i] = joined[i].TeamID
		position[ids[i]] = i
	}
	teams, err := p.Auth().DB().Find[Team](ctx, append(where, db.In("id", ids), db.NoLimit())...)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(teams, func(a, b Team) int { return position[a.ID] - position[b.ID] })
	return p.publicAll(teams, teamExtra), nil
}

func (p *Plugin) listTeamMembers(ctx context.Context, r *betterauth.Request, in *ListTeamMembersInput) ([]TeamMember, error) {
	session := r.Session()
	id := in.TeamID
	if id == "" {
		id = ActiveTeamID(&session.Session)
	}
	if id == "" {
		return nil, ErrNoActiveTeam.WithStatus(http.StatusBadRequest)
	}
	t, err := optional(p.Auth().DB().First[Team](ctx, db.Eq("id", id)))
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, ErrTeamNotFound.WithStatus(http.StatusBadRequest)
	}
	refused := ErrUserNotTeamMember.WithStatus(http.StatusBadRequest)
	if _, err := p.member(ctx, t.OrganizationID, session.User.ID, refused); err != nil {
		return nil, err
	}
	if m, err := p.teamMember(ctx, id, session.User.ID); err != nil {
		return nil, err
	} else if m == nil {
		return nil, refused
	}
	return p.Auth().DB().Find[TeamMember](ctx, db.Eq("teamId", id))
}

// teamMemberEvent checks a request to change the members of a team and describes
// it for hooks.
func (p *Plugin) teamMemberEvent(ctx context.Context, r *betterauth.Request, in *TeamMemberInput, rule permission) (*TeamMemberEvent, error) {
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return nil, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	outsider := ErrUserNotMember.WithStatus(http.StatusBadRequest)
	m, err := p.member(ctx, id, r.Session().User.ID, outsider)
	if err != nil {
		return nil, err
	}
	if err := p.require(ctx, m, rule.needed, rule.refused.WithStatus(http.StatusForbidden)); err != nil {
		return nil, err
	}
	if _, err := p.member(ctx, id, in.UserID, outsider); err != nil {
		return nil, err
	}
	t, err := p.team(ctx, id, in.TeamID)
	if err != nil {
		return nil, err
	}
	o, err := p.organization(ctx, db.Eq("id", id))
	if err != nil {
		return nil, err
	}
	u, err := p.user(ctx, in.UserID)
	if err != nil {
		return nil, err
	}
	return &TeamMemberEvent{Team: t, User: u, Organization: o}, nil
}

func (p *Plugin) addTeamMember(ctx context.Context, r *betterauth.Request, in *TeamMemberInput) (TeamMember, error) {
	e, err := p.teamMemberEvent(ctx, r, in, permission{MemberUpdate, ErrNotAllowedToAddTeamMember})
	if err != nil {
		return TeamMember{}, err
	}
	e.TeamMember = &TeamMember{TeamID: in.TeamID, UserID: in.UserID}
	if err := p.before(ctx, e, func(h *Hooks) Hook[TeamMemberEvent] { return h.BeforeAddTeamMember }); err != nil {
		return TeamMember{}, err
	}
	if e.TeamMember, err = p.joinTeam(ctx, e.Organization.ID, in.TeamID, in.UserID, r.Session()); err != nil {
		return TeamMember{}, err
	}
	if err := p.after(ctx, e, func(h *Hooks) Hook[TeamMemberEvent] { return h.AfterAddTeamMember }); err != nil {
		return TeamMember{}, err
	}
	return *e.TeamMember, nil
}

func (p *Plugin) removeTeamMember(ctx context.Context, r *betterauth.Request, in *TeamMemberInput) (MessageResult, error) {
	e, err := p.teamMemberEvent(ctx, r, in, permission{MemberDelete, ErrNotAllowedToRemoveTeamMember})
	if err != nil {
		return MessageResult{}, err
	}
	if e.TeamMember, err = p.teamMember(ctx, in.TeamID, in.UserID); err != nil {
		return MessageResult{}, err
	}
	if e.TeamMember == nil {
		return MessageResult{}, ErrUserNotTeamMember.WithStatus(http.StatusBadRequest)
	}
	if err := p.before(ctx, e, func(h *Hooks) Hook[TeamMemberEvent] { return h.BeforeRemoveTeamMember }); err != nil {
		return MessageResult{}, err
	}
	err = p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		n, err := p.Auth().DB().Delete[TeamMember](ctx, db.Eq("teamId", in.TeamID), db.Eq("userId", in.UserID))
		if err != nil || n == 0 {
			return err
		}
		return p.freeSeats(ctx, []string{in.TeamID})
	})
	if err != nil {
		return MessageResult{}, err
	}
	if err := p.after(ctx, e, func(h *Hooks) Hook[TeamMemberEvent] { return h.AfterRemoveTeamMember }); err != nil {
		return MessageResult{}, err
	}
	return MessageResult{Message: "Team member removed successfully."}, nil
}
