package organization

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// CreateInvitationInput is the input of [API.CreateInvitation].
type CreateInvitationInput struct {
	Email string `json:"email" doc:"The email address of the user to invite"`
	// Role holds one or more names.
	Role           []string "json:\"role\" check:\"single\" doc:\"The role(s) to assign to the user. It can be `admin`, `member`, owner. Eg: \\\"member\\\"\""
	OrganizationID string   `json:"organizationId" check:"optional" doc:"The organization ID to invite the user to"`
	// Resend sends the mail of a pending invitation again and extends it, instead
	// of refusing the request.
	Resend bool `json:"resend" check:"optional" doc:"Resend the invitation email, if the user is already invited. Eg: true"`
	// TeamID holds the teams the user will join, if teams are enabled.
	TeamID []string `json:"teamId" check:"single,optional"`
	// Extra holds values for additional columns.
	Extra map[string]any `json:",embed"`
}

// InvitationInput is the input of [API.AcceptInvitation], [API.RejectInvitation] and
// CancelInvitation.
type InvitationInput struct {
	InvitationID string `json:"invitationId" doc:"The ID of the invitation"`
}

// InvitationAnswer is the output of [API.AcceptInvitation] and [API.RejectInvitation].
type InvitationAnswer struct {
	Invitation *Invitation `json:"invitation"`
	// Member is the new membership, or nil after a rejection.
	Member *Member `json:"member"`
}

// GetInvitationInput is the input of [API.GetInvitation].
type GetInvitationInput struct {
	ID string `query:"id" doc:"The ID of the invitation to get"`
}

// InvitationDetails is the output of [API.GetInvitation].
type InvitationDetails struct {
	Invitation
	OrganizationName string `json:"organizationName"`
	OrganizationSlug string `json:"organizationSlug"`
	InviterEmail     string `json:"inviterEmail"`
}

// ListInvitationsInput is the input of [API.ListInvitations].
type ListInvitationsInput struct {
	OrganizationID string `query:"organizationId" check:"optional" doc:"The ID of the organization to list invitations for"`
}

// ListUserInvitationsInput is the input of [API.ListUserInvitations].
type ListUserInvitationsInput struct {
	// Email names the recipient if the application calls without a session. It is
	// refused over HTTP.
	Email string `query:"email" check:"optional" doc:"The email of the user to list invitations for. This only works for server side API calls."`
}

// UserInvitation is an invitation as its recipient sees it.
type UserInvitation struct {
	Invitation
	OrganizationName string `json:"organizationName,omitzero"`
}

func (p *Plugin) invitationEndpoints() {
	post, get := []string{http.MethodPost}, []string{http.MethodGet}
	session := []betterauth.Middleware{betterauth.NeedSession}
	p.API.CreateInvitation = betterauth.NewEndpoint(betterauth.Spec{
		Name: "createInvitation", Methods: post, Path: "/organization/invite-member", NeedsHeader: true,
		// Somebody who was signed out must not let others in.
		Use:     []betterauth.Middleware{betterauth.NeedStoredSession},
		Columns: input("", p.config.Tables.Invitation.Extra, false),
		Doc:     betterauth.Doc{OperationID: "createOrganizationInvitation", Description: "Create an invitation to an organization"},
	}, p.createInvitation)
	p.API.CancelInvitation = betterauth.NewEndpoint(betterauth.Spec{
		Name: "cancelInvitation", Methods: post, Path: "/organization/cancel-invitation", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{OperationID: "cancelOrganizationInvitation", Description: "Cancel an invitation to an organization"},
	}, p.cancelInvitation)
	p.API.AcceptInvitation = betterauth.NewEndpoint(betterauth.Spec{
		Name: "acceptInvitation", Methods: post, Path: "/organization/accept-invitation", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "Accept an invitation to an organization"},
	}, p.acceptInvitation)
	p.API.RejectInvitation = betterauth.NewEndpoint(betterauth.Spec{
		Name: "rejectInvitation", Methods: post, Path: "/organization/reject-invitation", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "Reject an invitation to an organization"},
	}, p.rejectInvitation)
	p.API.GetInvitation = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getInvitation", Methods: get, Path: "/organization/get-invitation", NeedsHeader: true,
		Doc: betterauth.Doc{Description: "Get an invitation by ID"},
	}, p.getInvitation)
	p.API.ListInvitations = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listInvitations", Methods: get, Path: "/organization/list-invitations", NeedsHeader: true, Use: session,
	}, p.listInvitations)
	p.API.ListUserInvitations = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listUserInvitations", Methods: get, Path: "/organization/list-user-invitations",
		Doc: betterauth.Doc{Description: "List all invitations a user has received"},
	}, p.listUserInvitations)
}

func (p *Plugin) createInvitation(ctx context.Context, r *betterauth.Request, in *CreateInvitationInput) (Invitation, error) {
	session := r.Session()
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return Invitation{}, ErrOrganizationNotFound.WithStatus(http.StatusBadRequest)
	}
	email := js.ToLower(in.Email)
	if !netx.IsEmail(email) {
		return Invitation{}, betterauth.ErrInvalidEmail.WithStatus(http.StatusBadRequest)
	}
	m, err := p.member(ctx, id, session.User.ID, ErrMemberNotFound.WithStatus(http.StatusBadRequest))
	if err != nil {
		return Invitation{}, err
	}
	if err := p.require(ctx, m, InvitationCreate, ErrNotAllowedToInvite.WithStatus(http.StatusForbidden)); err != nil {
		return Invitation{}, err
	}
	roles := ParseRoles(in.Role...)
	if len(roles) == 0 {
		return Invitation{}, ErrRoleNotFound.WithStatus(http.StatusBadRequest)
	}
	if err := p.checkRoles(ctx, id, roles, betterauth.StatusError(http.StatusBadRequest, "")); err != nil {
		return Invitation{}, err
	}
	if p.hasCreatorRole(roles) && !p.isCreator(m) {
		return Invitation{}, ErrNotAllowedToInviteRole.WithStatus(http.StatusForbidden)
	}
	if existing, _, err := p.byEmail(ctx, id, email); err != nil {
		return Invitation{}, err
	} else if existing != nil {
		return Invitation{}, ErrAlreadyMember.WithStatus(http.StatusBadRequest)
	}
	pending, err := p.pendingFor(ctx, id, email)
	if err != nil {
		return Invitation{}, err
	}
	invited := ErrAlreadyInvited.WithStatus(http.StatusBadRequest)
	if len(pending) > 0 && !in.Resend && !p.config.ReplaceInvitations {
		return Invitation{}, invited
	}
	o, err := p.organization(ctx, db.Eq("id", id))
	if err != nil {
		return Invitation{}, err
	}
	mail := InvitationMail{Organization: o, Inviter: &session.User, Member: m}

	if len(pending) > 0 && in.Resend {
		invitation, err := p.extend(ctx, &pending[0], m)
		if err != nil {
			return Invitation{}, err
		}
		p.sendInvitation(ctx, mail, invitation)
		return *p.public(invitation, invitationExtra), nil
	}

	limit, err := p.invitationLimit(ctx, MaxInvitationsInput{User: &session.User, Member: m, Organization: o})
	if err != nil {
		return Invitation{}, err
	}
	if err := p.checkInvitationLimit(ctx, limit, id, pending); err != nil {
		return Invitation{}, err
	}
	teams := slices.DeleteFunc(slices.Clone(in.TeamID), func(id string) bool { return id == "" })
	if p.config.Teams.Enabled {
		if err := p.checkInvitedTeams(ctx, session, id, teams); err != nil {
			return Invitation{}, err
		}
	}
	extra, err := parseExtra(p.config.Tables.Invitation.Extra, in.Extra, true)
	if err != nil {
		return Invitation{}, err
	}
	invitation := &Invitation{
		OrganizationID: id, Email: email, Role: JoinRoles(roles...), Status: Pending, InviterID: session.User.ID,
		CreatedAt: js.Now(), ExpiresAt: js.Now().Add(p.config.InvitationExpiresIn), Extra: extra,
	}
	if p.randomIDs() {
		// The database may prefer ids that can be guessed, such as an ObjectId.
		invitation.ID = secret.RandomStringFrom(32, secret.Alphanumeric)
	}
	if p.config.Teams.Enabled {
		invitation.SetTeamIDs(teams...)
	}
	e := &InvitationEvent{Invitation: invitation, Organization: o, User: &session.User}
	if err := p.before(ctx, e, func(h *Hooks) Hook[InvitationEvent] { return h.BeforeCreateInvitation }); err != nil {
		return Invitation{}, err
	}
	var extended *Invitation // another one that somebody has created in the meantime
	err = p.inOrganization(ctx, o, func(ctx context.Context) error {
		extended = nil
		pending, err := p.pendingFor(ctx, id, email)
		switch {
		case err != nil:
			return err
		case len(pending) > 0 && in.Resend:
			extended, err = p.extend(ctx, &pending[0], m)
			return err
		case len(pending) > 0 && !p.config.ReplaceInvitations:
			return invited
		}
		if err := p.checkInvitationLimit(ctx, limit, id, pending); err != nil {
			return err
		}
		if len(pending) > 0 {
			ids := make([]string, len(pending))
			for i := range pending {
				ids[i] = pending[i].ID
			}
			_, err := p.Auth().DB().UpdateAll[Invitation](ctx, db.Patch{"status": Canceled}, db.In("id", ids), db.Eq("status", Pending))
			if err != nil {
				return err
			}
		}
		return p.Auth().DB().InsertWithID(ctx, invitation)
	})
	if err != nil {
		return Invitation{}, err
	}
	if extended != nil {
		p.sendInvitation(ctx, mail, extended)
		return *p.public(extended, invitationExtra), nil
	}
	p.sendInvitation(ctx, mail, invitation)
	if err := p.after(ctx, e, func(h *Hooks) Hook[InvitationEvent] { return h.AfterCreateInvitation }); err != nil {
		return Invitation{}, err
	}
	return *p.public(invitation, invitationExtra), nil
}

// openInvitations selects those that can be accepted.
func openInvitations(organizationID string) []db.Query {
	return []db.Query{db.Eq("organizationId", organizationID), db.Eq("status", Pending), db.Gt("expiresAt", time.Now())}
}

// pendingFor returns the open invitations of an address.
func (p *Plugin) pendingFor(ctx context.Context, organizationID, email string) ([]Invitation, error) {
	return p.Auth().DB().Find[Invitation](ctx, append(openInvitations(organizationID), db.Eq("email", email), db.NoLimit())...)
}

// extend renews a pending invitation before m sends it again.
func (p *Plugin) extend(ctx context.Context, pending *Invitation, m *Member) (*Invitation, error) {
	if p.hasCreatorRole(ParseRoles(pending.Role)) && !p.isCreator(m) {
		return nil, ErrNotAllowedToInviteRole.WithStatus(http.StatusForbidden)
	}
	i, err := p.Auth().DB().Update[Invitation](ctx, db.Patch{"expiresAt": js.Now().Add(p.config.InvitationExpiresIn)}, db.Eq("id", pending.ID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, ErrInvitationNotFound.WithStatus(http.StatusBadRequest)
	}
	return i, err
}

func (p *Plugin) sendInvitation(ctx context.Context, m InvitationMail, i *Invitation) {
	if p.config.SendInvitation == nil {
		return
	}
	m.ID, m.Role, m.Email, m.Invitation = i.ID, i.Role, js.ToLower(i.Email), i
	p.Auth().AfterCommit(ctx, "invitation mail", func(ctx context.Context) error { return p.config.SendInvitation(ctx, m) })
}

// randomIDs reports whether ids are left to the default.
func (p *Plugin) randomIDs() bool {
	ids := p.Auth().Config().Advanced.IDs
	return !ids.Serial() && !ids.UUID() && !ids.Database() && !ids.Custom()
}

// needsVerification reports whether the id of an invitation does not prove that
// its holder has access to the mailbox.
func (p *Plugin) needsVerification() bool {
	return p.config.RequireEmailVerification.Or(!p.randomIDs() && !p.Auth().Config().Advanced.IDs.UUID())
}

// checkInvitedTeams makes sure that all teams belong to the organization and
// have room for another member.
func (p *Plugin) checkInvitedTeams(ctx context.Context, s *betterauth.SessionUser, organizationID string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	if slices.ContainsFunc(ids, func(id string) bool { return strings.Contains(id, ",") }) {
		return ErrInvalidTeamID.WithStatus(http.StatusBadRequest)
	}
	teams, err := p.Auth().DB().Find[Team](ctx, db.Eq("organizationId", organizationID), db.In("id", ids), db.NoLimit())
	if err != nil {
		return err
	}
	for _, id := range ids {
		if !slices.ContainsFunc(teams, func(t Team) bool { return t.ID == id }) {
			return ErrTeamNotFound.WithStatus(http.StatusBadRequest)
		}
	}
	if p.config.Teams.MaxMembers < 0 && p.config.Teams.MaxMembersFunc == nil {
		return nil
	}
	for _, id := range ids {
		limit, err := p.seatLimit(ctx, organizationID, id, s)
		if err != nil {
			return err
		}
		if err := p.checkLimit[TeamMember](ctx, limit, ErrTeamMemberLimitReached.WithStatus(http.StatusForbidden), db.Eq("teamId", id)); err != nil {
			return err
		}
	}
	return nil
}

// received loads an invitation for its recipient. It returns nil if there is
// none that can still be answered.
func (p *Plugin) received(ctx context.Context, id string, u *betterauth.User, unverified *betterauth.Error) (*Invitation, error) {
	i, err := optional(p.Auth().DB().First[Invitation](ctx, db.Eq("id", id)))
	if i == nil || err != nil || i.Status != Pending {
		return nil, err
	}
	if js.ToLower(i.Email) != js.ToLower(u.Email) {
		return i, ErrNotTheRecipient.WithStatus(http.StatusForbidden)
	}
	if !u.EmailVerified && p.needsVerification() {
		return i, unverified.WithStatus(http.StatusForbidden)
	}
	return i, nil
}

func (p *Plugin) acceptInvitation(ctx context.Context, r *betterauth.Request, in *InvitationInput) (InvitationAnswer, error) {
	session := r.Session()
	notFound := ErrInvitationNotFound.WithStatus(http.StatusBadRequest)
	i, err := p.received(ctx, in.InvitationID, &session.User, ErrVerifyEmailToAnswer)
	if i != nil && i.ExpiresAt.Before(time.Now()) || i == nil && err == nil {
		return InvitationAnswer{}, notFound
	}
	if err != nil {
		return InvitationAnswer{}, err
	}
	o, err := p.organization(ctx, db.Eq("id", i.OrganizationID))
	if err != nil {
		return InvitationAnswer{}, err
	}
	limit, err := p.memberLimit(ctx, &session.User, o)
	if err != nil {
		return InvitationAnswer{}, err
	}
	if err := p.checkRoom(ctx, limit, o.ID); err != nil {
		return InvitationAnswer{}, err
	}
	e := &InvitationEvent{Invitation: i, Organization: o, User: &session.User}
	if err := p.before(ctx, e, func(h *Hooks) Hook[InvitationEvent] { return h.BeforeAcceptInvitation }); err != nil {
		return InvitationAnswer{}, err
	}

	var seats func(teamID string) (int, error)
	if p.config.Teams.Enabled {
		seats = p.seatLimits(ctx, o.ID, i.TeamIDs(), session)
	}
	var accepted *Invitation
	var m *Member
	var active db.Patch
	err = p.inOrganization(ctx, o, func(ctx context.Context) error {
		// Of several requests that accept the invitation at the same time only one
		// gets past this statement.
		var err error
		accepted, err = p.setStatus(ctx, i.ID, Accepted, db.Eq("status", Pending))
		if errors.Is(err, db.ErrNotFound) {
			return notFound
		}
		if err != nil {
			return err
		}
		if err = p.checkRoom(ctx, limit, o.ID); err == nil {
			m, active, err = p.join(ctx, accepted, session.User.ID, seats)
		}
		return p.undoWithoutTx(ctx, err, func(ctx context.Context) error {
			_, err := p.setStatus(ctx, i.ID, Pending, db.Eq("status", Accepted))
			return err
		})
	})
	if err != nil {
		return InvitationAnswer{}, err
	}
	if active[activeTeam] != nil {
		err = p.activateWithCookie(ctx, r, active)
	} else {
		_, err = p.activate(ctx, r, active)
	}
	if err != nil {
		return InvitationAnswer{}, err
	}
	e.Invitation, e.Member = accepted, m
	if err := p.after(ctx, e, func(h *Hooks) Hook[InvitationEvent] { return h.AfterAcceptInvitation }); err != nil {
		return InvitationAnswer{}, err
	}
	return InvitationAnswer{Invitation: p.public(accepted, invitationExtra), Member: p.public(m, memberExtra)}, nil
}

func (p *Plugin) setStatus(ctx context.Context, id string, status InvitationStatus, guard ...db.Query) (*Invitation, error) {
	return p.Auth().DB().Update[Invitation](ctx, db.Patch{"status": status}, append(guard, db.Eq("id", id))...)
}

// join creates the memberships an accepted invitation grants. It returns what
// the session of the user should switch to. seats returns the limits of teams.
func (p *Plugin) join(ctx context.Context, i *Invitation, userID string, seats func(teamID string) (int, error)) (*Member, db.Patch, error) {
	active := db.Patch{activeOrganization: i.OrganizationID}
	if p.config.Teams.Enabled {
		ids := i.TeamIDs()
		for _, id := range ids {
			// The team may have been moved or removed since the invitation.
			if _, err := p.team(ctx, i.OrganizationID, id); err != nil {
				return nil, nil, err
			}
			limit, err := seats(id)
			if err != nil {
				return nil, nil, err
			}
			if _, err := p.joinTeam(ctx, limit, id, userID); err != nil {
				return nil, nil, err
			}
		}
		if len(ids) == 1 {
			active[activeTeam] = ids[0]
		}
	}
	// Somebody may have added the user since. A second membership would survive
	// the removal of the first.
	if existing, err := optional(p.Member(ctx, i.OrganizationID, userID)); existing != nil || err != nil {
		return existing, active, err
	}
	m := &Member{OrganizationID: i.OrganizationID, UserID: userID, Role: JoinRoles(i.Role), CreatedAt: js.Now()}
	return m, active, p.insertMember(ctx, m)
}

func (p *Plugin) rejectInvitation(ctx context.Context, r *betterauth.Request, in *InvitationInput) (InvitationAnswer, error) {
	session := r.Session()
	notFound := ErrInvitationNotFound.WithStatus(http.StatusBadRequest).WithMessage("Invitation not found!")
	i, err := p.received(ctx, in.InvitationID, &session.User, ErrVerifyEmailToAnswer)
	if err != nil {
		return InvitationAnswer{}, err
	}
	if i == nil {
		return InvitationAnswer{}, notFound
	}
	o, err := p.organization(ctx, db.Eq("id", i.OrganizationID))
	if err != nil {
		return InvitationAnswer{}, err
	}
	e := &InvitationEvent{Invitation: i, Organization: o, User: &session.User}
	if err := p.before(ctx, e, func(h *Hooks) Hook[InvitationEvent] { return h.BeforeRejectInvitation }); err != nil {
		return InvitationAnswer{}, err
	}
	rejected, err := p.setStatus(ctx, i.ID, Rejected, db.Eq("status", Pending))
	if errors.Is(err, db.ErrNotFound) {
		return InvitationAnswer{}, notFound
	}
	if err != nil {
		return InvitationAnswer{}, err
	}
	e.Invitation = rejected
	if err := p.after(ctx, e, func(h *Hooks) Hook[InvitationEvent] { return h.AfterRejectInvitation }); err != nil {
		return InvitationAnswer{}, err
	}
	return InvitationAnswer{Invitation: p.public(rejected, invitationExtra)}, nil
}

func (p *Plugin) cancelInvitation(ctx context.Context, r *betterauth.Request, in *InvitationInput) (*Invitation, error) {
	session := r.Session()
	i, err := optional(p.Auth().DB().First[Invitation](ctx, db.Eq("id", in.InvitationID)))
	if err != nil {
		return nil, err
	}
	if i == nil {
		return nil, ErrInvitationNotFound.WithStatus(http.StatusBadRequest)
	}
	m, err := p.member(ctx, i.OrganizationID, session.User.ID, ErrMemberNotFound.WithStatus(http.StatusBadRequest))
	if err != nil {
		return nil, err
	}
	if err := p.require(ctx, m, InvitationCancel, ErrNotAllowedToCancelInvitation.WithStatus(http.StatusForbidden)); err != nil {
		return nil, err
	}
	o, err := p.organization(ctx, db.Eq("id", i.OrganizationID))
	if err != nil {
		return nil, err
	}
	e := &InvitationEvent{Invitation: i, Organization: o, User: &session.User}
	if err := p.before(ctx, e, func(h *Hooks) Hook[InvitationEvent] { return h.BeforeCancelInvitation }); err != nil {
		return nil, err
	}
	canceled, err := optional(p.setStatus(ctx, i.ID, Canceled))
	if err != nil {
		return nil, err
	}
	if canceled != nil {
		e.Invitation = canceled
	}
	if err := p.after(ctx, e, func(h *Hooks) Hook[InvitationEvent] { return h.AfterCancelInvitation }); err != nil {
		return nil, err
	}
	return p.public(canceled, invitationExtra), nil
}

func (p *Plugin) getInvitation(ctx context.Context, r *betterauth.Request, in *GetInvitationInput) (InvitationDetails, error) {
	session, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return InvitationDetails{}, err
	}
	if session == nil {
		return InvitationDetails{}, betterauth.StatusError(http.StatusUnauthorized, "Not authenticated")
	}
	i, err := p.received(ctx, in.ID, &session.User, ErrVerifyEmailToView)
	if i != nil && i.ExpiresAt.Before(time.Now()) || i == nil && err == nil {
		return InvitationDetails{}, ErrInvitationNotFound.WithStatus(http.StatusBadRequest)
	}
	if err != nil {
		return InvitationDetails{}, err
	}
	o, err := p.organization(ctx, db.Eq("id", i.OrganizationID))
	if err != nil {
		return InvitationDetails{}, err
	}
	inviter, user, err := p.withUser(ctx, i.OrganizationID, i.InviterID)
	if err != nil {
		return InvitationDetails{}, err
	}
	if inviter == nil {
		return InvitationDetails{}, ErrInviterLeft.WithStatus(http.StatusBadRequest)
	}
	return InvitationDetails{
		Invitation: *p.public(i, invitationExtra), OrganizationName: o.Name, OrganizationSlug: o.Slug, InviterEmail: user.Email,
	}, nil
}

func (p *Plugin) listInvitations(ctx context.Context, r *betterauth.Request, in *ListInvitationsInput) ([]Invitation, error) {
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return nil, betterauth.StatusError(http.StatusBadRequest, "Organization ID is required")
	}
	m, err := p.member(ctx, id, r.Session().User.ID, betterauth.StatusError(http.StatusForbidden, "You are not a member of this organization"))
	if err != nil {
		return nil, err
	}
	// The ids work as links, so they are only for those who can invite anyway.
	if err := p.require(ctx, m, InvitationCreate, ErrNotAllowedToListInvitations.WithStatus(http.StatusForbidden)); err != nil {
		return nil, err
	}
	return p.invitationsFor(ctx, m)
}

// invitationsFor lists the invitations of an organization for a member who may
// invite. Those that grant the creator role are only shown to members with it.
func (p *Plugin) invitationsFor(ctx context.Context, m *Member) ([]Invitation, error) {
	list, err := p.Auth().DB().Find[Invitation](ctx, db.Eq("organizationId", m.OrganizationID))
	if err != nil {
		return nil, err
	}
	if !p.isCreator(m) {
		list = slices.DeleteFunc(list, func(i Invitation) bool { return p.hasCreatorRole(ParseRoles(i.Role)) })
	}
	return p.publicAll(list, invitationExtra), nil
}

func (p *Plugin) listUserInvitations(ctx context.Context, r *betterauth.Request, in *ListUserInvitationsInput) ([]UserInvitation, error) {
	session, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return nil, err
	}
	if r.HTTP != nil && in.Email != "" {
		return nil, betterauth.StatusError(http.StatusBadRequest, "User email cannot be passed for client side API calls.")
	}
	email := in.Email
	if session != nil {
		// The list reveals ids, so an address somebody only claims is not enough.
		if !session.User.EmailVerified {
			return nil, ErrVerifyEmailToView.WithStatus(http.StatusForbidden)
		}
		email = session.User.Email
	}
	if email == "" {
		return nil, betterauth.StatusError(http.StatusBadRequest, "Missing session headers, or email query parameter.")
	}
	list, err := p.Auth().DB().Find[Invitation](ctx, db.Eq("email", js.ToLower(email)), db.Eq("status", Pending))
	if err != nil || len(list) == 0 {
		return []UserInvitation{}, err
	}
	ids := make([]string, len(list))
	for i := range list {
		ids[i] = list[i].OrganizationID
	}
	organizations, err := p.Auth().DB().Find[Organization](ctx, db.In("id", ids), db.NoLimit())
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(organizations))
	for i := range organizations {
		names[organizations[i].ID] = organizations[i].Name
	}
	out := make([]UserInvitation, len(list))
	for i := range list {
		out[i] = UserInvitation{*p.public(&list[i], invitationExtra), names[list[i].OrganizationID]}
	}
	return out, nil
}
