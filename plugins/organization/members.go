package organization

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/sync/errgroup"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// AddMemberInput is the input of AddMember.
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

// RemoveMemberInput is the input of RemoveMember.
type RemoveMemberInput struct {
	MemberIDOrEmail string `json:"memberIdOrEmail" doc:"The ID or email of the member to remove"`
	OrganizationID  string `json:"organizationId" check:"optional" doc:"The ID of the organization to remove the member from. If not provided, the active organization will be used. Eg: \"org-id\""`
}

// RemoveMemberResult is the output of RemoveMember.
type RemoveMemberResult struct {
	// Member has a User only if it was named by its email address.
	Member MemberWithUser `json:"member"`
}

// UpdateMemberRoleInput is the input of UpdateMemberRole.
type UpdateMemberRoleInput struct {
	Role           []string `json:"role" check:"single" doc:"The new role to be applied. This can be a string or array of strings representing the roles. Eg: [\"admin\", \"sale\"]"`
	MemberID       string   `json:"memberId" doc:"The member id to apply the role update to. Eg: \"member-id\""`
	OrganizationID string   `json:"organizationId" check:"optional" doc:"An optional organization ID which the member is a part of to apply the role update. If not provided, you must provide session headers to get the active organization. Eg: \"organization-id\""`
}

// LeaveOrganizationInput is the input of LeaveOrganization.
type LeaveOrganizationInput struct {
	OrganizationID string `json:"organizationId" doc:"The organization Id for the member to leave. Eg: \"organization-id\""`
}

// ListMembersInput is the input of ListMembers. Limit and Offset are numbers or
// their text.
type ListMembersInput struct {
	Limit            any    `query:"limit" check:"type=string|number,optional" doc:"The number of users to return"`
	Offset           any    `query:"offset" check:"type=string|number,optional" doc:"The offset to start from"`
	SortBy           string `query:"sortBy" check:"optional" doc:"The field to sort by"`
	SortDirection    string `query:"sortDirection" check:"oneof=asc desc,optional" doc:"The direction to sort by"`
	FilterField      string `query:"filterField" check:"optional" doc:"The field to filter by"`
	FilterValue      any    `query:"filterValue" check:"type=string|number|boolean|string[]|number[],optional" doc:"The value to filter by"`
	FilterOperator   string `query:"filterOperator" check:"oneof=eq ne lt lte gt gte in not_in contains starts_with ends_with,optional" doc:"The operator to use for the filter"`
	OrganizationID   string `query:"organizationId" check:"optional" doc:"The organization ID to list members for. If not provided, will default to the user's active organization. Eg: \"organization-id\""`
	OrganizationSlug string `query:"organizationSlug" check:"optional" doc:"The organization slug to list members for. If not provided, will default to the user's active organization. Eg: \"organization-slug\""`
}

// ListMembersResult is the output of ListMembers.
type ListMembersResult struct {
	Members []MemberWithUser `json:"members"`
	// Total counts all members that match the filter.
	Total int `json:"total"`
}

// GetActiveMemberRoleInput is the input of GetActiveMemberRole.
type GetActiveMemberRoleInput struct {
	UserID           string `query:"userId" check:"optional" doc:"The user ID to get the role for. If not provided, will default to the current user's"`
	OrganizationID   string `query:"organizationId" check:"optional" doc:"The organization ID to list members for. If not provided, will default to the user's active organization. Eg: \"organization-id\""`
	OrganizationSlug string `query:"organizationSlug" check:"optional" doc:"The organization slug to list members for. If not provided, will default to the user's active organization. Eg: \"organization-slug\""`
}

// MemberRoleResult is the output of GetActiveMemberRole.
type MemberRoleResult struct {
	Role string `json:"role"`
}

// HasPermissionInput is the input of HasPermission. Create the check with
// [Permissions]:
//
//	org.HasPermission.Call(ctx, organization.HasPermissionInput{
//		PermissionCheck: organization.Permissions(organization.CanInvite),
//	}, betterauth.WithRequest(r))
type HasPermissionInput struct {
	// OrganizationID defaults to the active organization.
	OrganizationID string `json:"organizationId" check:"optional"`
	PermissionCheck
}

// PermissionCheck names permissions in one of two ways.
type PermissionCheck struct {
	_ struct{} `check:"xor"`
	// Deprecated is what old clients send. It is never granted.
	Deprecated *DeprecatedPermission
	Requested  *RequestedPermissions
}

// DeprecatedPermission is the old form of [RequestedPermissions].
type DeprecatedPermission struct {
	Permission access.Statements `json:"permission"`
}

// RequestedPermissions are permissions that one role of the member must have.
type RequestedPermissions struct {
	Permissions access.Statements `json:"permissions"`
}

// Permissions asks for all of the permissions.
func Permissions(sets ...access.Set) PermissionCheck {
	return PermissionCheck{Requested: &RequestedPermissions{Permissions: access.Of(sets...)}}
}

// HasPermissionResult is the output of HasPermission.
type HasPermissionResult struct {
	// Error is always nil. Clients expect the member.
	Error   *string `json:"error"`
	Success bool    `json:"success"`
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
	p.API.LeaveOrganization = betterauth.NewEndpoint(betterauth.Spec{
		Name: "leaveOrganization", Methods: post, Path: "/organization/leave", NeedsHeader: true, Use: session,
	}, p.leaveOrganization)
	p.API.ListMembers = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listMembers", Methods: get, Path: "/organization/list-members", NeedsHeader: true, Use: session,
	}, p.listMembers)
	p.API.GetActiveMember = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getActiveMember", Methods: get, Path: "/organization/get-active-member", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "Get the member details of the active organization"},
	}, p.getActiveMember)
	p.API.GetActiveMemberRole = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getActiveMemberRole", Methods: get, Path: "/organization/get-active-member-role", NeedsHeader: true, Use: session,
	}, p.getActiveMemberRole)
	p.API.HasPermission = betterauth.NewEndpoint(betterauth.Spec{
		Name: "hasPermission", Methods: post, Path: "/organization/has-permission", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "Check if the user has permission"},
	}, p.hasPermission)
}
func (p *Plugin) memberLimit(ctx context.Context, u *betterauth.User, o *Organization) (int, error) {
	if p.config.MemberLimit != nil {
		return p.config.MemberLimit(ctx, u, o)
	}
	return p.config.MaxMembers, nil
}

// checkRoom refuses another member in a full organization.
func (p *Plugin) checkRoom(ctx context.Context, u *betterauth.User, o *Organization) error {
	limit, err := p.memberLimit(ctx, u, o)
	if err != nil {
		return err
	}
	n, err := p.Auth().DB().Count[Member](ctx, db.Eq("organizationId", o.ID))
	if err == nil && n >= limit {
		return ErrMemberLimitReached.WithStatus(http.StatusForbidden)
	}
	return err
}

func (p *Plugin) addMember(ctx context.Context, r *betterauth.Request, in *AddMemberInput) (*Member, error) {
	// A session only supplies defaults here, so one that cannot be loaded is
	// none.
	session, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		p.Auth().Logger().WarnContext(ctx, "failed to load the session", "error", err)
	}
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return nil, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	if in.TeamID != "" && !p.config.Teams.Enabled {
		return nil, betterauth.StatusError(http.StatusBadRequest, "Teams are not enabled")
	}
	user, err := optional(p.Auth().Users.Get(ctx, in.UserID))
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, betterauth.ErrUserNotFound.WithStatus(http.StatusBadRequest)
	}
	if existing, err := optional(p.Member(ctx, id, user.ID)); err != nil {
		return nil, err
	} else if existing != nil {
		return nil, ErrAlreadyMember.WithStatus(http.StatusBadRequest)
	}
	if in.TeamID != "" {
		if _, err := p.team(ctx, id, in.TeamID); err != nil {
			return nil, err
		}
	}
	o, err := p.organization(ctx, db.Eq("id", id))
	if err != nil {
		return nil, err
	}
	if err := p.checkRoom(ctx, user, o); err != nil {
		return nil, err
	}
	extra, err := parseExtra(p.config.Tables.Member.Extra, in.Extra, true)
	if err != nil {
		return nil, err
	}
	m := &Member{OrganizationID: id, UserID: user.ID, Role: JoinRoles(in.Role...), CreatedAt: now(), Extra: extra}
	e := &MemberEvent{Member: m, User: user, Organization: o}
	if err := p.before(ctx, e, func(h *Hooks) Hook[MemberEvent] { return h.BeforeAddMember }); err != nil {
		return nil, err
	}
	err = p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		if err := p.insertMember(ctx, m); err != nil {
			return err
		}
		if in.TeamID == "" {
			return nil
		}
		if session == nil && p.config.Teams.MemberLimit != nil {
			return betterauth.StatusError(http.StatusUnauthorized, "")
		}
		_, err := p.joinTeam(ctx, id, in.TeamID, user.ID, session)
		return p.undoWithoutTx(ctx, err, func(ctx context.Context) error {
			_, err := p.Auth().DB().Delete[Member](ctx, db.Eq("id", m.ID))
			return err
		})
	})
	if err != nil {
		return nil, err
	}
	if err := p.after(ctx, e, func(h *Hooks) Hook[MemberEvent] { return h.AfterAddMember }); err != nil {
		return nil, err
	}
	return p.public(m, memberExtra), nil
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
		if p.IsCreator(&candidates[i]) {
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

func (p *Plugin) removeMember(ctx context.Context, r *betterauth.Request, in *RemoveMemberInput) (*RemoveMemberResult, error) {
	session := r.Session()
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return nil, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	notFound := ErrMemberNotFound.WithStatus(http.StatusBadRequest)
	m, err := p.member(ctx, id, session.User.ID, notFound)
	if err != nil {
		return nil, err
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
		return nil, err
	}
	if target == nil {
		return nil, notFound
	}
	if p.IsCreator(target) {
		n, err := p.creators(ctx, id)
		if err != nil {
			return nil, err
		}
		if !p.IsCreator(m) || n <= 1 {
			return nil, ErrOnlyOwnerCannotLeave.WithStatus(http.StatusBadRequest)
		}
	}
	if err := p.require(ctx, m, CanDeleteMembers, ErrNotAllowedToDeleteMember.WithStatus(http.StatusUnauthorized)); err != nil {
		return nil, err
	}
	if target.OrganizationID != id {
		return nil, notFound
	}
	o, err := p.organization(ctx, db.Eq("id", id))
	if err != nil {
		return nil, err
	}
	user, err := p.user(ctx, target.UserID)
	if err != nil {
		return nil, err
	}
	e := &MemberEvent{Member: target, User: user, Organization: o}
	if err := p.before(ctx, e, func(h *Hooks) Hook[MemberEvent] { return h.BeforeRemoveMember }); err != nil {
		return nil, err
	}
	if err := p.removeFrom(ctx, r, target); err != nil {
		return nil, err
	}
	if err := p.after(ctx, e, func(h *Hooks) Hook[MemberEvent] { return h.AfterRemoveMember }); err != nil {
		return nil, err
	}
	return &RemoveMemberResult{Member: MemberWithUser{*p.public(target, memberExtra), shown}}, nil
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
		if p.IsCreator(m) {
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

func (p *Plugin) updateMemberRole(ctx context.Context, r *betterauth.Request, in *UpdateMemberRoleInput) (*Member, error) {
	session := r.Session()
	roles := ParseRoles(in.Role...)
	if len(in.Role) == 1 && in.Role[0] == "" {
		return nil, betterauth.StatusError(http.StatusBadRequest, "")
	}
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return nil, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	if len(roles) == 0 {
		return nil, betterauth.StatusError(http.StatusBadRequest, "")
	}
	notFound := ErrMemberNotFound.WithStatus(http.StatusBadRequest)
	m, err := p.member(ctx, id, session.User.ID, notFound)
	if err != nil {
		return nil, err
	}
	target := m
	if in.MemberID != m.ID {
		if target, err = p.Auth().DB().First[Member](ctx, db.Eq("id", in.MemberID)); errors.Is(err, db.ErrNotFound) {
			return nil, notFound
		} else if err != nil {
			return nil, err
		}
	}
	refused := ErrNotAllowedToUpdateMember.WithStatus(http.StatusForbidden)
	keepsCreator := p.hasCreatorRole(roles)
	if target.OrganizationID != id || !p.IsCreator(m) && (p.IsCreator(target) || keepsCreator) {
		return nil, refused
	}
	// The creators can demote each other, but the last one stays. That is
	// checked again when the role is stored.
	abdicates := p.IsCreator(target) && !keepsCreator
	if abdicates && target == m {
		if n, err := p.creators(ctx, id); err != nil {
			return nil, err
		} else if n <= 1 {
			return nil, ErrOwnerRequired.WithStatus(http.StatusBadRequest)
		}
	}
	if !p.IsCreator(m) {
		if err := p.require(ctx, m, CanUpdateMembers, refused); err != nil {
			return nil, err
		}
	}
	if err := p.checkRoles(ctx, id, roles, ErrRoleNotFound.WithStatus(http.StatusBadRequest)); err != nil {
		return nil, err
	}
	o, err := p.organization(ctx, db.Eq("id", id))
	if err != nil {
		return nil, err
	}
	user, err := p.user(ctx, target.UserID)
	if err != nil {
		return nil, err
	}
	e := &MemberRoleEvent{MemberEvent: MemberEvent{Member: target, User: user, Organization: o}, PreviousRole: target.Role, NewRole: JoinRoles(roles...)}
	if err := p.before(ctx, e, func(h *Hooks) Hook[MemberRoleEvent] { return h.BeforeUpdateMemberRole }); err != nil {
		return nil, err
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
		return nil, notFound
	}
	if err != nil {
		return nil, err
	}
	e.Member = updated
	if err := p.after(ctx, e, func(h *Hooks) Hook[MemberRoleEvent] { return h.AfterUpdateMemberRole }); err != nil {
		return nil, err
	}
	return p.public(updated, memberExtra), nil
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

func (p *Plugin) leaveOrganization(ctx context.Context, r *betterauth.Request, in *LeaveOrganizationInput) (*MemberWithUser, error) {
	m, u, err := p.withUser(ctx, in.OrganizationID, r.Session().User.ID)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, ErrMemberNotFound.WithStatus(http.StatusBadRequest)
	}
	if err := p.removeFrom(ctx, r, m); err != nil {
		return nil, err
	}
	return &MemberWithUser{*p.public(m, memberExtra), memberUser(u)}, nil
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

var operators = map[string]db.Op{
	"": db.OpEq, "eq": db.OpEq, "ne": db.OpNe, "lt": db.OpLt, "lte": db.OpLte, "gt": db.OpGt, "gte": db.OpGte,
	"in": db.OpIn, "not_in": db.OpNotIn, "contains": db.OpContains, "starts_with": db.OpHasPrefix, "ends_with": db.OpHasSuffix,
}

func (p *Plugin) listMembers(ctx context.Context, r *betterauth.Request, in *ListMembersInput) (*ListMembersResult, error) {
	id, err := p.addressed(ctx, r, in.OrganizationSlug, in.OrganizationID)
	if err != nil {
		return nil, err
	}
	if _, err := p.member(ctx, id, r.Session().User.ID, ErrNotMember.WithStatus(http.StatusForbidden)); err != nil {
		return nil, err
	}
	where := []db.Query{db.Eq("organizationId", id)}
	if in.FilterField != "" {
		if err := p.checkMemberColumn(in.FilterField); err != nil {
			return nil, err
		}
		value := in.FilterValue
		op := operators[in.FilterOperator]
		if _, list := value.([]any); (op == db.OpIn || op == db.OpNotIn) && !list {
			value = []any{value}
		}
		where = append(where, db.Compare(op, in.FilterField, value))
	}
	limit := positive(in.Limit)
	if limit == 0 {
		// A function needs a user, which only somebody who joins is.
		limit = defaultMembers
		if p.config.MemberLimit == nil {
			limit = p.config.MaxMembers
		}
	}
	page := append(slices.Clip(where), db.Limit(limit), db.Offset(positive(in.Offset)))
	if in.SortBy != "" {
		if err := p.checkMemberColumn(in.SortBy); err != nil {
			return nil, err
		}
		order := db.OrderBy(in.SortBy)
		if in.SortDirection == "desc" {
			order = db.OrderByDesc(in.SortBy)
		}
		page = append(page, order)
	}
	out := &ListMembersResult{}
	g, ctx := errgroup.WithContext(ctx)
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
		return nil, betterauth.StatusError(http.StatusBadRequest, "Invalid filter or sort order").Because(err)
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// checkMemberColumn refuses to filter or sort by columns that are not there or
// hidden, whose content the answer would reveal.
func (p *Plugin) checkMemberColumn(name string) error {
	t, err := p.Auth().DB().Table[Member]()
	if err != nil {
		return err
	}
	if c := t.Column(name); c == nil || c.Hidden {
		return betterauth.StatusError(http.StatusBadRequest, "Unknown field")
	}
	return nil
}

func (p *Plugin) getActiveMember(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (*MemberWithUser, error) {
	session := r.Session()
	id := ActiveOrganizationID(&session.Session)
	if id == "" {
		return nil, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	m, u, err := p.withUser(ctx, id, session.User.ID)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, ErrMemberNotFound.WithStatus(http.StatusBadRequest)
	}
	return &MemberWithUser{*p.public(m, memberExtra), memberUser(u)}, nil
}

func (p *Plugin) getActiveMemberRole(ctx context.Context, r *betterauth.Request, in *GetActiveMemberRoleInput) (*MemberRoleResult, error) {
	id, err := p.addressed(ctx, r, in.OrganizationSlug, in.OrganizationID)
	if err != nil {
		return nil, err
	}
	refused := ErrNotMember.WithStatus(http.StatusForbidden)
	m, err := p.member(ctx, id, r.Session().User.ID, refused)
	if err == nil && in.UserID != "" {
		m, err = p.member(ctx, id, in.UserID, refused)
	}
	if err != nil {
		return nil, err
	}
	return &MemberRoleResult{Role: m.Role}, nil
}

func (p *Plugin) hasPermission(ctx context.Context, r *betterauth.Request, in *HasPermissionInput) (*HasPermissionResult, error) {
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return nil, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	m, err := p.member(ctx, id, r.Session().User.ID, ErrUserNotMember.WithStatus(http.StatusUnauthorized))
	if err != nil {
		return nil, err
	}
	if in.Requested == nil {
		return &HasPermissionResult{}, nil
	}
	ok, err := p.Can(ctx, m, in.Requested.Permissions)
	if err != nil {
		return nil, err
	}
	return &HasPermissionResult{Success: ok}, nil
}
