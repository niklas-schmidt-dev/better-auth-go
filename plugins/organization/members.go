package organization

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/listing"
)

// AddMemberInput is the input of [API.AddMember].
type AddMemberInput struct {
	UserID string `json:"userId" check:"coerce" doc:"The ID of the user to add as a member. Eg: \"user-id\""`
	// Role holds one or more names.
	Role []string `json:"role" check:"single" doc:"The role(s) to assign to the new member. Eg: [\"admin\", \"sale\"]"`
	// OrganizationID defaults to the active organization of the session, if the
	// call has one.
	OrganizationID string `json:"organizationId" check:"optional" doc:"An optional organization ID to pass. If not provided, will default to the user's active organization. Eg: \"org-id\""`
	TeamID         string `json:"teamId" check:"optional" doc:"An optional team ID to add the member to. Eg: \"team-id\""`
	// Extra holds values for additional columns.
	Extra map[string]any `json:",embed"`
}

// RemoveMemberInput is the input of [API.RemoveMember].
type RemoveMemberInput struct {
	MemberIDOrEmail string `json:"memberIdOrEmail" doc:"The ID or email of the member to remove"`
	OrganizationID  string `json:"organizationId" check:"optional" doc:"The ID of the organization to remove the member from. If not provided, the active organization will be used. Eg: \"org-id\""`
}

// RemoveMemberResult is the output of [API.RemoveMember].
type RemoveMemberResult struct {
	// Member has a User only if it was named by its email address.
	Member MemberWithUser `json:"member"`
}

// UpdateMemberRoleInput is the input of [API.UpdateMemberRole].
type UpdateMemberRoleInput struct {
	Role           []string `json:"role" check:"single" doc:"The new role to be applied. This can be a string or array of strings representing the roles. Eg: [\"admin\", \"sale\"]"`
	MemberID       string   `json:"memberId" doc:"The member id to apply the role update to. Eg: \"member-id\""`
	OrganizationID string   `json:"organizationId" check:"optional" doc:"An optional organization ID which the member is a part of to apply the role update. If not provided, you must provide session headers to get the active organization. Eg: \"organization-id\""`
}

// LeaveInput is the input of [API.Leave].
type LeaveInput struct {
	OrganizationID string `json:"organizationId" doc:"The organization Id for the member to leave. Eg: \"organization-id\""`
}

// ListMembersInput is the input of [API.ListMembers].
type ListMembersInput struct {
	Limit            bind.Number `query:"limit" check:"type=string|number,optional" doc:"The number of users to return"`
	Offset           bind.Number `query:"offset" check:"type=string|number,optional" doc:"The offset to start from"`
	SortBy           string      `query:"sortBy" check:"optional" doc:"The field to sort by"`
	SortDirection    string      `query:"sortDirection" check:"oneof=asc desc,optional" doc:"The direction to sort by"`
	FilterField      string      `query:"filterField" check:"optional" doc:"The field to filter by"`
	FilterValue      any         `query:"filterValue" check:"type=string|number|boolean|string[]|number[],optional" doc:"The value to filter by"`
	FilterOperator   string      `query:"filterOperator" check:"oneof=eq ne lt lte gt gte in not_in contains starts_with ends_with,optional" doc:"The operator to use for the filter"`
	OrganizationID   string      `query:"organizationId" check:"optional" doc:"The organization ID to list members for. If not provided, will default to the user's active organization. Eg: \"organization-id\""`
	OrganizationSlug string      `query:"organizationSlug" check:"optional" doc:"The organization slug to list members for. If not provided, will default to the user's active organization. Eg: \"organization-slug\""`
}

// ListMembersResult is the output of [API.ListMembers].
type ListMembersResult struct {
	Members []MemberWithUser `json:"members"`
	// Total counts all members that match the filter.
	Total int `json:"total"`
}

// ActiveMemberRoleInput is the input of [API.ActiveMemberRole].
type ActiveMemberRoleInput struct {
	UserID           string `query:"userId" check:"optional" doc:"The user ID to get the role for. If not provided, will default to the current user's"`
	OrganizationID   string `query:"organizationId" check:"optional" doc:"The organization ID to list members for. If not provided, will default to the user's active organization. Eg: \"organization-id\""`
	OrganizationSlug string `query:"organizationSlug" check:"optional" doc:"The organization slug to list members for. If not provided, will default to the user's active organization. Eg: \"organization-slug\""`
}

// MemberRoleResult is the output of [API.ActiveMemberRole].
type MemberRoleResult struct {
	Role string `json:"role"`
}

// HasPermissionInput is the question of [API.HasPermission]:
//
//	organization.HasPermissionInput{Requested: access.Request(organization.InvitationCreate)}
//
// In Go code [Membership.Allows] is simpler.
type HasPermissionInput struct {
	// OrganizationID defaults to the active organization.
	OrganizationID string `json:"organizationId" check:"optional"`
	access.Requested
}

func (p *Plugin) memberEndpoints() {
	post, get := []string{http.MethodPost}, []string{http.MethodGet}
	session := []betterauth.Middleware{betterauth.NeedSession}
	p.API.AddMember = betterauth.NewEndpoint(betterauth.Spec{
		Name: "addMember", Methods: post, Columns: input("", p.config.Tables.Member.Extra, false),
		Doc: betterauth.Doc{OperationID: "addOrganizationMember", Description: "Add a member to an organization"},
	}, p.addMember)
	p.API.RemoveMember = betterauth.NewEndpoint(betterauth.Spec{
		Name: "removeMember", Methods: post, Path: "/organization/remove-member", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "Remove a member from an organization"},
	}, p.removeMember)
	p.API.UpdateMemberRole = betterauth.NewEndpoint(betterauth.Spec{
		Name: "updateMemberRole", Methods: post, Path: "/organization/update-member-role", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{OperationID: "updateOrganizationMemberRole", Description: "Update the role of a member in an organization"},
	}, p.updateMemberRole)
	p.API.Leave = betterauth.NewEndpoint(betterauth.Spec{
		Name: "leaveOrganization", Methods: post, Path: "/organization/leave", NeedsHeader: true, Use: session,
	}, p.leaveOrganization)
	p.API.ListMembers = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listMembers", Methods: get, Path: "/organization/list-members", NeedsHeader: true, Use: session,
	}, p.listMembers)
	p.API.ActiveMember = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getActiveMember", Methods: get, Path: "/organization/get-active-member", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "Get the member details of the active organization"},
	}, p.getActiveMember)
	p.API.ActiveMemberRole = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getActiveMemberRole", Methods: get, Path: "/organization/get-active-member-role", NeedsHeader: true, Use: session,
	}, p.getActiveMemberRole)
	p.API.HasPermission = betterauth.NewEndpoint(betterauth.Spec{
		Name: "hasPermission", Methods: post, Path: "/organization/has-permission", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "Check if the user has permission"},
	}, p.hasPermission)
}

func (p *Plugin) addMember(ctx context.Context, r *betterauth.Request, in *AddMemberInput) (Member, error) {
	// A session only supplies defaults here, so one that cannot be loaded is
	// none.
	session, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		p.Auth().Logger().WarnContext(ctx, "failed to load the session", "error", err)
	}
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return Member{}, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	if in.TeamID != "" && !p.config.Teams.Enabled {
		return Member{}, betterauth.StatusError(http.StatusBadRequest, "Teams are not enabled")
	}
	user, err := optional(p.Auth().Users.Get(ctx, in.UserID))
	if err != nil {
		return Member{}, err
	}
	if user == nil {
		return Member{}, betterauth.ErrUserNotFound.WithStatus(http.StatusBadRequest)
	}
	if err := p.refuseMember(ctx, id, user.ID); err != nil {
		return Member{}, err
	}
	if in.TeamID != "" {
		if _, err := p.team(ctx, id, in.TeamID); err != nil {
			return Member{}, err
		}
	}
	o, err := p.organization(ctx, db.Eq("id", id))
	if err != nil {
		return Member{}, err
	}
	limit, err := p.memberLimit(ctx, user, o)
	if err != nil {
		return Member{}, err
	}
	if err := p.checkRoom(ctx, limit, id); err != nil {
		return Member{}, err
	}
	extra, err := parseExtra(p.config.Tables.Member.Extra, in.Extra, true)
	if err != nil {
		return Member{}, err
	}
	m := &Member{OrganizationID: id, UserID: user.ID, Role: JoinRoles(in.Role...), CreatedAt: js.Now(), Extra: extra}
	e := &MemberEvent{Member: m, User: user, Organization: o}
	if err := p.before(ctx, e, func(h *Hooks) Hook[MemberEvent] { return h.BeforeAddMember }); err != nil {
		return Member{}, err
	}
	seats := 0
	if in.TeamID != "" {
		if session == nil && p.config.Teams.MaxMembersFunc != nil {
			return Member{}, betterauth.StatusError(http.StatusUnauthorized, "")
		}
		if seats, err = p.seatLimit(ctx, id, in.TeamID, session); err != nil {
			return Member{}, err
		}
	}
	err = p.inOrganization(ctx, o, func(ctx context.Context) error {
		if err := p.refuseMember(ctx, id, user.ID); err != nil {
			return err
		}
		if err := p.checkRoom(ctx, limit, id); err != nil {
			return err
		}
		if err := p.insertMember(ctx, m); err != nil {
			return err
		}
		if in.TeamID == "" {
			return nil
		}
		_, err := p.joinTeam(ctx, seats, in.TeamID, user.ID)
		return p.undoWithoutTx(ctx, err, func(ctx context.Context) error {
			_, err := p.Auth().DB().Delete[Member](ctx, db.Eq("id", m.ID))
			return err
		})
	})
	if err != nil {
		return Member{}, err
	}
	if err := p.after(ctx, e, func(h *Hooks) Hook[MemberEvent] { return h.AfterAddMember }); err != nil {
		return Member{}, err
	}
	return *p.public(m, memberExtra), nil
}

// refuseMember returns an error if the user is a member already.
func (p *Plugin) refuseMember(ctx context.Context, organizationID, userID string) error {
	m, err := optional(p.Member(ctx, organizationID, userID))
	if m != nil {
		return ErrAlreadyMember.WithStatus(http.StatusBadRequest)
	}
	return err
}

// insertMember stores m. An empty role is allowed here and means no permissions,
// so the default of the column must not replace it.
func (p *Plugin) insertMember(ctx context.Context, m *Member) error {
	role := m.Role
	if err := p.Auth().DB().Insert(ctx, m); err != nil || m.Role == role {
		return err
	}
	stored, err := p.Auth().DB().Update[Member](ctx, db.Patch{"role": role}, db.Eq("id", m.ID))
	if err == nil {
		*m = *stored
	}
	return err
}

// undoWithoutTx runs undo after a failure. In a database with transactions this
// has no effect, since the transaction rolls back. In others it is all there is.
func (p *Plugin) undoWithoutTx(ctx context.Context, failure error, undo func(ctx context.Context) error) error {
	if failure != nil {
		if err := undo(ctx); err != nil {
			p.Auth().Logger().DebugContext(ctx, "could not undo a failed operation", "error", err)
		}
	}
	return failure
}

// byEmail returns the member with an address and their user, or nil.
func (p *Plugin) byEmail(ctx context.Context, organizationID, email string) (*Member, *betterauth.User, error) {
	m, u, err := p.Auth().DB().FirstJoin[Member, betterauth.User](ctx, db.On{Left: "userId", Right: "id"},
		db.Eq("organizationId", organizationID), db.Joined(db.Eq("email", js.ToLower(email))))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil, nil
	}
	return m, u, err
}

// creators counts the members with the creator role.
func (p *Plugin) creators(ctx context.Context, organizationID string) (int, error) {
	candidates, err := p.Auth().DB().Find[Member](ctx,
		db.Eq("organizationId", organizationID), db.Contains("role", p.config.CreatorRole), db.NoLimit())
	n := 0
	for i := range candidates {
		if p.isCreator(&candidates[i]) {
			n++
		}
	}
	return n, err
}

// lockCreators returns the number of creators and keeps it from changing until
// the transaction ends. Two owners who leave at the same time would otherwise
// each see the other one stay.
func (p *Plugin) lockCreators(ctx context.Context, organizationID string) (int, error) {
	_, err := p.Auth().DB().UpdateAll[Member](ctx, db.Patch{"organizationId": organizationID},
		db.Eq("organizationId", organizationID), db.Contains("role", p.config.CreatorRole))
	if err != nil {
		return 0, err
	}
	return p.creators(ctx, organizationID)
}

func (p *Plugin) removeMember(ctx context.Context, r *betterauth.Request, in *RemoveMemberInput) (RemoveMemberResult, error) {
	session := r.Session()
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return RemoveMemberResult{}, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	notFound := ErrMemberNotFound.WithStatus(http.StatusBadRequest)
	m, err := p.member(ctx, id, session.User.ID, notFound)
	if err != nil {
		return RemoveMemberResult{}, err
	}
	var target *Member
	var shown *MemberUser
	if strings.Contains(in.MemberIDOrEmail, "@") {
		var u *betterauth.User
		if target, u, err = p.byEmail(ctx, id, in.MemberIDOrEmail); u != nil {
			shown = memberUser(u)
		}
	} else {
		target, err = optional(p.Auth().DB().First[Member](ctx, db.Eq("id", in.MemberIDOrEmail)))
	}
	if err != nil {
		return RemoveMemberResult{}, err
	}
	if target == nil {
		return RemoveMemberResult{}, notFound
	}
	if p.isCreator(target) {
		n, err := p.creators(ctx, id)
		if err != nil {
			return RemoveMemberResult{}, err
		}
		if !p.isCreator(m) || n <= 1 {
			return RemoveMemberResult{}, ErrOnlyOwnerCannotLeave.WithStatus(http.StatusBadRequest)
		}
	}
	if err := p.require(ctx, m, MemberDelete, ErrNotAllowedToDeleteMember.WithStatus(http.StatusUnauthorized)); err != nil {
		return RemoveMemberResult{}, err
	}
	if target.OrganizationID != id {
		return RemoveMemberResult{}, notFound
	}
	o, err := p.organization(ctx, db.Eq("id", id))
	if err != nil {
		return RemoveMemberResult{}, err
	}
	user, err := p.user(ctx, target.UserID)
	if err != nil {
		return RemoveMemberResult{}, err
	}
	e := &MemberEvent{Member: target, User: user, Organization: o}
	if err := p.before(ctx, e, func(h *Hooks) Hook[MemberEvent] { return h.BeforeRemoveMember }); err != nil {
		return RemoveMemberResult{}, err
	}
	if err := p.removeFrom(ctx, r, target); err != nil {
		return RemoveMemberResult{}, err
	}
	if err := p.after(ctx, e, func(h *Hooks) Hook[MemberEvent] { return h.AfterRemoveMember }); err != nil {
		return RemoveMemberResult{}, err
	}
	return RemoveMemberResult{Member: MemberWithUser{*p.public(target, memberExtra), shown}}, nil
}

// user loads a user another member acts on.
func (p *Plugin) user(ctx context.Context, id string) (*betterauth.User, error) {
	u, err := p.Auth().Users.Get(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		return nil, betterauth.StatusError(http.StatusBadRequest, "User not found")
	}
	return u, err
}

// removeFrom deletes a membership and those in the teams of the organization.
// The current session leaves the organization if it is that of the member.
func (p *Plugin) removeFrom(ctx context.Context, r *betterauth.Request, m *Member) error {
	return p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		if p.isCreator(m) {
			if n, err := p.lockCreators(ctx, m.OrganizationID); err != nil {
				return err
			} else if n <= 1 {
				return ErrOnlyOwnerCannotLeave.WithStatus(http.StatusBadRequest)
			}
		}
		// By user, since other servers may have added them twice.
		if _, err := p.Auth().DB().Delete[Member](ctx, db.Eq("organizationId", m.OrganizationID), db.Eq("userId", m.UserID)); err != nil {
			return err
		}
		if p.config.Teams.Enabled {
			if err := p.leaveTeams(ctx, m.OrganizationID, m.UserID); err != nil {
				return err
			}
		}
		s := r.Session()
		if s.User.ID != m.UserID || ActiveOrganizationID(&s.Session) != m.OrganizationID {
			return nil
		}
		_, err := p.activate(ctx, r, db.Patch{activeOrganization: nil})
		return err
	})
}

func (p *Plugin) updateMemberRole(ctx context.Context, r *betterauth.Request, in *UpdateMemberRoleInput) (Member, error) {
	session := r.Session()
	roles := ParseRoles(in.Role...)
	if len(in.Role) == 1 && in.Role[0] == "" {
		return Member{}, betterauth.StatusError(http.StatusBadRequest, "")
	}
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return Member{}, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	if len(roles) == 0 {
		return Member{}, betterauth.StatusError(http.StatusBadRequest, "")
	}
	notFound := ErrMemberNotFound.WithStatus(http.StatusBadRequest)
	m, err := p.member(ctx, id, session.User.ID, notFound)
	if err != nil {
		return Member{}, err
	}
	target := m
	if in.MemberID != m.ID {
		if target, err = p.Auth().DB().First[Member](ctx, db.Eq("id", in.MemberID)); errors.Is(err, db.ErrNotFound) {
			return Member{}, notFound
		} else if err != nil {
			return Member{}, err
		}
	}
	refused := ErrNotAllowedToUpdateMember.WithStatus(http.StatusForbidden)
	keepsCreator := p.hasCreatorRole(roles)
	if target.OrganizationID != id || !p.isCreator(m) && (p.isCreator(target) || keepsCreator) {
		return Member{}, refused
	}
	// The creators can demote each other, but the last one stays. That is
	// checked again when the role is stored.
	abdicates := p.isCreator(target) && !keepsCreator
	if abdicates && target == m {
		if n, err := p.creators(ctx, id); err != nil {
			return Member{}, err
		} else if n <= 1 {
			return Member{}, ErrOwnerRequired.WithStatus(http.StatusBadRequest)
		}
	}
	if !p.isCreator(m) {
		if err := p.require(ctx, m, MemberUpdate, refused); err != nil {
			return Member{}, err
		}
	}
	if err := p.checkRoles(ctx, id, roles, ErrRoleNotFound.WithStatus(http.StatusBadRequest)); err != nil {
		return Member{}, err
	}
	o, err := p.organization(ctx, db.Eq("id", id))
	if err != nil {
		return Member{}, err
	}
	user, err := p.user(ctx, target.UserID)
	if err != nil {
		return Member{}, err
	}
	e := &MemberRoleEvent{MemberEvent: MemberEvent{Member: target, User: user, Organization: o}, PreviousRole: target.Role, NewRole: JoinRoles(roles...)}
	if err := p.before(ctx, e, func(h *Hooks) Hook[MemberRoleEvent] { return h.BeforeUpdateMemberRole }); err != nil {
		return Member{}, err
	}
	var updated *Member
	err = p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		if abdicates {
			if n, err := p.lockCreators(ctx, id); err != nil {
				return err
			} else if n <= 1 {
				return ErrOwnerRequired.WithStatus(http.StatusBadRequest)
			}
		}
		var err error
		updated, err = p.Auth().DB().Update[Member](ctx, db.Patch{"role": e.NewRole}, db.Eq("id", target.ID))
		return err
	})
	if errors.Is(err, db.ErrNotFound) {
		return Member{}, notFound
	}
	if err != nil {
		return Member{}, err
	}
	e.Member = updated
	if err := p.after(ctx, e, func(h *Hooks) Hook[MemberRoleEvent] { return h.AfterUpdateMemberRole }); err != nil {
		return Member{}, err
	}
	return *p.public(updated, memberExtra), nil
}

// checkRoles refuses names that neither the configuration nor the organization
// has as a role. The message lists them.
func (p *Plugin) checkRoles(ctx context.Context, organizationID string, names []string, refused *betterauth.Error) error {
	unknown := slices.DeleteFunc(slices.Clone(names), p.staticRole)
	if len(unknown) > 0 && p.config.DynamicRoles.Enabled {
		rows, err := p.Auth().DB().Find[DynamicRole](ctx, db.Eq("organizationId", organizationID), db.In("role", unknown), db.NoLimit())
		if err != nil {
			return err
		}
		unknown = slices.DeleteFunc(unknown, func(name string) bool {
			return slices.ContainsFunc(rows, func(r DynamicRole) bool { return r.Name == name })
		})
	}
	if len(unknown) == 0 {
		return nil
	}
	return refused.WithMessage(ErrRoleNotFound.Code + ": " + strings.Join(unknown, ", "))
}

func (p *Plugin) leaveOrganization(ctx context.Context, r *betterauth.Request, in *LeaveInput) (MemberWithUser, error) {
	m, u, err := p.withUser(ctx, in.OrganizationID, r.Session().User.ID)
	if err != nil {
		return MemberWithUser{}, err
	}
	if m == nil {
		return MemberWithUser{}, ErrMemberNotFound.WithStatus(http.StatusBadRequest)
	}
	if err := p.removeFrom(ctx, r, m); err != nil {
		return MemberWithUser{}, err
	}
	return MemberWithUser{*p.public(m, memberExtra), memberUser(u)}, nil
}

// withUser returns a membership and its user, or nil.
func (p *Plugin) withUser(ctx context.Context, organizationID, userID string) (*Member, *betterauth.User, error) {
	m, u, err := p.Auth().DB().FirstJoin[Member, betterauth.User](ctx, db.On{Left: "userId", Right: "id"},
		db.Eq("userId", userID), db.Eq("organizationId", organizationID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil, nil
	}
	return m, u, err
}

// addressed returns the id of the organization with the slug, if one is given,
// or else id or the active one.
func (p *Plugin) addressed(ctx context.Context, r *betterauth.Request, slug, id string) (string, error) {
	if slug != "" {
		o, err := p.organization(ctx, db.Eq("slug", slug))
		if err != nil {
			return "", err
		}
		return o.ID, nil
	}
	if id = orActive(r, id); id == "" {
		return "", ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	return id, nil
}

func (p *Plugin) listMembers(ctx context.Context, r *betterauth.Request, in *ListMembersInput) (ListMembersResult, error) {
	id, err := p.addressed(ctx, r, in.OrganizationSlug, in.OrganizationID)
	if err != nil {
		return ListMembersResult{}, err
	}
	if _, err := p.member(ctx, id, r.Session().User.ID, ErrNotMember.WithStatus(http.StatusForbidden)); err != nil {
		return ListMembersResult{}, err
	}
	where := []db.Query{db.Eq("organizationId", id)}
	if in.FilterField != "" {
		c, err := p.memberColumn(in.FilterField)
		if err != nil {
			return ListMembersResult{}, err
		}
		value := in.FilterValue
		if _, list := value.([]any); in.FilterOperator == "in" && !list {
			value = []any{value}
		}
		where = append(where, listing.Compare(c, in.FilterOperator, value))
	}
	limit := int(in.Limit)
	if limit <= 0 {
		// A function needs a user, which only somebody who joins is.
		limit = defaultMembers
		if p.config.MaxMembersFunc == nil && p.config.MaxMembers > 0 {
			limit = p.config.MaxMembers
		}
	}
	page := append(slices.Clip(where), db.Limit(limit), db.Offset(max(0, int(in.Offset))))
	if in.SortBy != "" {
		c, err := p.memberColumn(in.SortBy)
		if err != nil {
			return ListMembersResult{}, err
		}
		page = append(page, listing.Sort(c, in.SortDirection))
	}
	out := ListMembersResult{}
	g, ctx := group.WithContext(ctx)
	g.Go(func() (err error) {
		out.Total, err = p.Auth().DB().Count[Member](ctx, where...)
		return err
	})
	g.Go(func() error {
		members, err := p.Auth().DB().Find[Member](ctx, page...)
		if err != nil {
			return err
		}
		out.Members, err = p.withUsers(ctx, members)
		return err
	})
	err = g.Wait()
	if errors.Is(err, db.ErrInvalidValue) || errors.Is(err, db.ErrInvalidQuery) {
		return ListMembersResult{}, betterauth.StatusError(http.StatusBadRequest, "Invalid filter or sort order").Because(err)
	}
	if err != nil {
		return ListMembersResult{}, err
	}
	return out, nil
}

// memberColumn returns a column that clients may filter or sort by.
func (p *Plugin) memberColumn(name string) (*db.Column, error) {
	t, err := p.Auth().DB().Table[Member]()
	if err != nil {
		return nil, err
	}
	c := listing.Column(t.Columns, name)
	if c == nil {
		return nil, betterauth.StatusError(http.StatusBadRequest, "Unknown field")
	}
	return c, nil
}

func (p *Plugin) getActiveMember(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (MemberWithUser, error) {
	session := r.Session()
	id := ActiveOrganizationID(&session.Session)
	if id == "" {
		return MemberWithUser{}, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	m, u, err := p.withUser(ctx, id, session.User.ID)
	if err != nil {
		return MemberWithUser{}, err
	}
	if m == nil {
		return MemberWithUser{}, ErrMemberNotFound.WithStatus(http.StatusBadRequest)
	}
	return MemberWithUser{*p.public(m, memberExtra), memberUser(u)}, nil
}

func (p *Plugin) getActiveMemberRole(ctx context.Context, r *betterauth.Request, in *ActiveMemberRoleInput) (MemberRoleResult, error) {
	id, err := p.addressed(ctx, r, in.OrganizationSlug, in.OrganizationID)
	if err != nil {
		return MemberRoleResult{}, err
	}
	refused := ErrNotMember.WithStatus(http.StatusForbidden)
	m, err := p.member(ctx, id, r.Session().User.ID, refused)
	if err == nil && in.UserID != "" {
		m, err = p.member(ctx, id, in.UserID, refused)
	}
	if err != nil {
		return MemberRoleResult{}, err
	}
	return MemberRoleResult{Role: m.Role}, nil
}

func (p *Plugin) hasPermission(ctx context.Context, r *betterauth.Request, in *HasPermissionInput) (access.Answer, error) {
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return access.Answer{}, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	m, err := p.member(ctx, id, r.Session().User.ID, ErrUserNotMember.WithStatus(http.StatusUnauthorized))
	if err != nil {
		return access.Answer{}, err
	}
	if in.Permissions == nil {
		return access.Answer{}, nil
	}
	ok, err := p.allows(ctx, m, in.Permissions.Permissions)
	if err != nil {
		return access.Answer{}, err
	}
	return access.Answer{Success: ok}, nil
}
