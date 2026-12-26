package organization

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// DynamicRole is a role that members have defined for their organization. One
// with the name of a role of the configuration adds permissions to it.
type DynamicRole struct {
	ID             string            `db:"id" json:"id"`
	OrganizationID string            `db:"organizationId,index,ref=organization.id" json:"organizationId"`
	Name           string            `db:"role,index" json:"role"`
	Permission     access.Statements `db:"permission,jsontext" json:"permission"`
	CreatedAt      time.Time         `db:"createdAt,default=now" json:"createdAt"`
	UpdatedAt      *time.Time        `db:"updatedAt,onupdate=now" json:"updatedAt"`
	Extra          db.Values         `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (DynamicRole) TableKey() string { return "organizationRole" }

// CreateRoleInput is the input of [API.CreateRole].
type CreateRoleInput struct {
	OrganizationID string `json:"organizationId" check:"optional" doc:"The id of the organization to create the role in. If not provided, the user's active organization will be used."`
	Role           string `json:"role" doc:"The name of the role to create"`
	// Permission must not exceed what the current member may do.
	Permission       access.Statements `json:"permission" doc:"The permission to assign to the role"`
	AdditionalFields AdditionalFields  `json:"additionalFields" check:"optional"`
}

// AdditionalFields holds values for additional columns.
type AdditionalFields struct {
	Extra map[string]any `json:",embed"`
}

// CreateRoleResult is the output of [API.CreateRole].
type CreateRoleResult struct {
	Success    bool              `json:"success"`
	RoleData   DynamicRole       `json:"roleData"`
	Statements access.Statements `json:"statements"`
}

// RoleRef names a role by its name or id, see [RoleNamed] and [RoleWithID].
type RoleRef struct {
	_    struct{} `check:"union"`
	Name *RoleName
	ID   *RoleID
}

// RoleName is one alternative of [RoleRef].
type RoleName struct {
	RoleName string `json:"roleName" check:"nonempty" doc:"The name of the role"`
}

// RoleID is one alternative of [RoleRef].
type RoleID struct {
	RoleID string `json:"roleId" check:"nonempty" doc:"The id of the role"`
}

// RoleNamed refers to a role by its name.
func RoleNamed(name string) RoleRef { return RoleRef{Name: &RoleName{name}} }

// RoleWithID refers to a role by its id.
func RoleWithID(id string) RoleRef { return RoleRef{ID: &RoleID{id}} }

func (ref *RoleRef) condition() db.Query {
	if ref.Name != nil {
		return db.Eq("role", ref.Name.RoleName)
	}
	return db.Eq("id", ref.ID.RoleID)
}

// UpdateRoleInput is the input of [API.UpdateRole].
type UpdateRoleInput struct {
	OrganizationID string      `json:"organizationId" check:"optional" doc:"The id of the organization to update the role in. If not provided, the user's active organization will be used."`
	Data           RoleChanges `json:"data"`
	RoleRef
}

// RoleChanges holds new values for a role. Fields that are not set stay as they
// are. Members with the role lose it when the name changes.
type RoleChanges struct {
	Permission access.Statements `json:"permission" check:"optional" doc:"The permission to update the role with"`
	RoleName   string            `json:"roleName" check:"optional" doc:"The name of the role to update"`
	// Extra holds values for additional columns.
	Extra map[string]any `json:",embed"`
}

// UpdateRoleResult is the output of [API.UpdateRole].
type UpdateRoleResult struct {
	Success  bool        `json:"success"`
	RoleData DynamicRole `json:"roleData"`
}

// DeleteRoleInput is the input of [API.DeleteRole].
type DeleteRoleInput struct {
	OrganizationID string `json:"organizationId" check:"optional" doc:"The id of the organization to create the role in. If not provided, the user's active organization will be used."`
	RoleRef
}

// GetRoleInput is the input of [API.GetRole].
type GetRoleInput struct {
	OrganizationID string `query:"organizationId" check:"optional" doc:"The id of the organization to read a role for. If not provided, the user's active organization will be used."`
	RoleRef        `query:",embed"`
}

// ListRolesInput is the input of [API.ListRoles].
type ListRolesInput struct {
	OrganizationID string `query:"organizationId" check:"optional" doc:"The id of the organization to list roles for. If not provided, the user's active organization will be used."`
}

func (p *Plugin) roleEndpoints() {
	post, get := []string{http.MethodPost}, []string{http.MethodGet}
	session := []betterauth.Middleware{betterauth.NeedSession}
	extra := p.config.Tables.DynamicRole.Extra
	p.API.CreateRole = betterauth.NewEndpoint(betterauth.Spec{
		Name: "createOrgRole", Methods: post, Path: "/organization/create-role", NeedsHeader: true, Use: session, Columns: input("additionalFields", extra, false),
	}, p.createRole)
	p.API.UpdateRole = betterauth.NewEndpoint(betterauth.Spec{
		Name: "updateOrgRole", Methods: post, Path: "/organization/update-role", NeedsHeader: true, Use: session, Columns: input("data", nullableExtras(p.config.Tables.DynamicRole).Extra, true),
	}, p.updateRole)
	p.API.DeleteRole = betterauth.NewEndpoint(betterauth.Spec{
		Name: "deleteOrgRole", Methods: post, Path: "/organization/delete-role", NeedsHeader: true, Use: session,
	}, p.deleteRole)
	p.API.GetRole = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getOrgRole", Methods: get, Path: "/organization/get-role", NeedsHeader: true, Use: session,
	}, p.getRole)
	p.API.ListRoles = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listOrgRoles", Methods: get, Path: "/organization/list-roles", NeedsHeader: true, Use: session,
	}, p.listRoles)
}

// requireControl reports a configuration without one, which only shows when
// somebody edits a role.
func (p *Plugin) requireControl(ctx context.Context) error {
	if p.config.Control != nil {
		return nil
	}
	p.Auth().Logger().ErrorContext(ctx, "dynamic roles need organization.Config.Control")
	return ErrMissingControl.WithStatus(http.StatusNotImplemented)
}

// roleName returns the stored form of a name. A name has to survive being part
// of a list of roles.
func roleName(name string) (string, error) {
	name = js.ToLower(js.TrimSpace(name))
	if list := ParseRoles(name); len(list) != 1 || list[0] != name {
		return "", ErrInvalidRoleName.WithStatus(http.StatusBadRequest)
	}
	return name, nil
}

var errNameTaken = ErrRoleNameTaken.WithStatus(http.StatusBadRequest)

func (p *Plugin) checkRoleName(ctx context.Context, organizationID, name string) error {
	existing, err := optional(p.Auth().DB().First[DynamicRole](ctx, db.Eq("organizationId", organizationID), db.Eq("role", name)))
	if err == nil && existing != nil {
		return errNameTaken
	}
	return err
}

// roleEditor returns the current member with what their roles allow, if that
// includes the permission.
func (p *Plugin) roleEditor(ctx context.Context, r *betterauth.Request, organizationID string, rule permission) (*Member, access.Roles, error) {
	m, err := p.member(ctx, organizationID, r.Session().User.ID, ErrNotMember.WithStatus(http.StatusForbidden))
	if err != nil {
		return nil, nil, err
	}
	roles, err := p.resolveRoles(ctx, organizationID, m.Roles())
	if err != nil {
		return nil, nil, err
	}
	if !roles.Allows(m.Roles(), rule.needed) {
		return nil, nil, rule.refused.WithStatus(http.StatusForbidden)
	}
	return m, roles, nil
}

// checkGrant keeps members from giving a role more than they have themselves.
func (p *Plugin) checkGrant(m *Member, roles access.Roles, granted access.Statements, refused *betterauth.Error) error {
	for resource := range granted {
		if !p.config.Control.HasResource(resource) {
			return ErrInvalidResource.WithStatus(http.StatusBadRequest)
		}
	}
	missing := []string{}
	for _, resource := range granted.Resources() {
		for _, action := range granted[resource] {
			if !roles.Allows(m.Roles(), access.Statements{resource: {action}}) {
				missing = append(missing, resource+":"+action)
			}
		}
	}
	if len(missing) > 0 {
		return refused.WithStatus(http.StatusForbidden).WithExtra("missingPermissions", missing)
	}
	return nil
}

func (p *Plugin) createRole(ctx context.Context, r *betterauth.Request, in *CreateRoleInput) (CreateRoleResult, error) {
	if err := p.requireControl(ctx); err != nil {
		return CreateRoleResult{}, err
	}
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return CreateRoleResult{}, ErrNoOrganizationForRole.WithStatus(http.StatusBadRequest)
	}
	name, err := roleName(in.Role)
	if err != nil {
		return CreateRoleResult{}, err
	}
	if p.reservedRole(name) {
		return CreateRoleResult{}, errNameTaken
	}
	m, roles, err := p.roleEditor(ctx, r, id, permission{RoleCreate, ErrNotAllowedToCreateRole})
	if err != nil {
		return CreateRoleResult{}, err
	}
	if err := p.checkRoleLimit(ctx, id); err != nil {
		return CreateRoleResult{}, err
	}
	if err := p.checkGrant(m, roles, in.Permission, ErrNotAllowedToCreateRole); err != nil {
		return CreateRoleResult{}, err
	}
	if err := p.checkRoleName(ctx, id, name); err != nil {
		return CreateRoleResult{}, err
	}
	extra, err := parseExtra(nullableExtras(p.config.Tables.DynamicRole).Extra, in.AdditionalFields.Extra, true)
	if err != nil {
		return CreateRoleResult{}, err
	}
	role := &DynamicRole{OrganizationID: id, Name: name, Permission: in.Permission, CreatedAt: js.Now(), Extra: extra}
	if err := p.Auth().DB().Insert(ctx, role); err != nil {
		return CreateRoleResult{}, err
	}
	return CreateRoleResult{Success: true, RoleData: *p.public(role, roleExtra), Statements: in.Permission}, nil
}

func (p *Plugin) checkRoleLimit(ctx context.Context, organizationID string) error {
	limit := p.config.DynamicRoles.Max
	if f := p.config.DynamicRoles.MaxFunc; f != nil {
		var err error
		if limit, err = f(ctx, organizationID); err != nil {
			return err
		}
	}
	if limit < 0 {
		return nil
	}
	n, err := p.Auth().DB().Count[DynamicRole](ctx, db.Eq("organizationId", organizationID))
	if err == nil && reached(limit, n) {
		return ErrTooManyRoles.WithStatus(http.StatusBadRequest)
	}
	return err
}

// role returns a role of the organization.
func (p *Plugin) role(ctx context.Context, organizationID string, ref *RoleRef) (*DynamicRole, error) {
	role, err := p.Auth().DB().First[DynamicRole](ctx, db.Eq("organizationId", organizationID), ref.condition())
	if errors.Is(err, db.ErrNotFound) {
		return nil, ErrRoleNotFound.WithStatus(http.StatusBadRequest)
	}
	return role, err
}

func (p *Plugin) updateRole(ctx context.Context, r *betterauth.Request, in *UpdateRoleInput) (UpdateRoleResult, error) {
	if err := p.requireControl(ctx); err != nil {
		return UpdateRoleResult{}, err
	}
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return UpdateRoleResult{}, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	m, roles, err := p.roleEditor(ctx, r, id, permission{RoleUpdate, ErrNotAllowedToUpdateRole})
	if err != nil {
		return UpdateRoleResult{}, err
	}
	role, err := p.role(ctx, id, &in.RoleRef)
	if err != nil {
		return UpdateRoleResult{}, err
	}
	extra, err := parseExtra(nullableExtras(p.config.Tables.DynamicRole).Extra, in.Data.Extra, false)
	if err != nil {
		return UpdateRoleResult{}, err
	}
	set := patch(extra, db.Patch{})
	if granted := in.Data.Permission; granted != nil {
		if err := p.checkGrant(m, roles, granted, ErrNotAllowedToUpdateRole); err != nil {
			return UpdateRoleResult{}, err
		}
		set["permission"], role.Permission = granted, granted
	}
	if in.Data.RoleName != "" {
		name, err := roleName(in.Data.RoleName)
		if err != nil {
			return UpdateRoleResult{}, err
		}
		if p.reservedRole(name) {
			return UpdateRoleResult{}, errNameTaken
		}
		if err := p.checkRoleName(ctx, id, name); err != nil {
			return UpdateRoleResult{}, err
		}
		set["role"], role.Name = name, name
	}
	if _, err := p.Auth().DB().UpdateAll[DynamicRole](ctx, set, db.Eq("organizationId", id), db.Eq("id", role.ID)); err != nil {
		return UpdateRoleResult{}, err
	}
	for name, v := range extra {
		role.Extra[name] = v
	}
	return UpdateRoleResult{Success: true, RoleData: *p.public(role, roleExtra)}, nil
}

func (p *Plugin) deleteRole(ctx context.Context, r *betterauth.Request, in *DeleteRoleInput) (betterauth.SuccessResult, error) {
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return betterauth.SuccessResult{}, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	if _, _, err := p.roleEditor(ctx, r, id, permission{RoleDelete, ErrNotAllowedToDeleteRole}); err != nil {
		return betterauth.SuccessResult{}, err
	}
	if in.Name != nil && p.reservedRole(in.Name.RoleName) {
		return betterauth.SuccessResult{}, ErrPredefinedRole.WithStatus(http.StatusBadRequest)
	}
	role, err := p.role(ctx, id, &in.RoleRef)
	if err != nil {
		return betterauth.SuccessResult{}, err
	}
	candidates, err := p.Auth().DB().Find[Member](ctx, db.Eq("organizationId", id), db.Contains("role", role.Name), db.NoLimit())
	if err != nil {
		return betterauth.SuccessResult{}, err
	}
	if slices.ContainsFunc(candidates, func(m Member) bool { return m.HasRole(role.Name) }) {
		return betterauth.SuccessResult{}, ErrRoleAssigned.WithStatus(http.StatusBadRequest)
	}
	_, err = p.Auth().DB().Delete[DynamicRole](ctx, db.Eq("organizationId", id), db.Eq("id", role.ID))
	return betterauth.SuccessResult{Success: true}, err
}

func (p *Plugin) getRole(ctx context.Context, r *betterauth.Request, in *GetRoleInput) (DynamicRole, error) {
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return DynamicRole{}, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	if _, _, err := p.roleEditor(ctx, r, id, permission{RoleRead, ErrNotAllowedToReadRole}); err != nil {
		return DynamicRole{}, err
	}
	role, err := p.role(ctx, id, &in.RoleRef)
	if err != nil {
		return DynamicRole{}, err
	}
	return *p.public(role, roleExtra), nil
}

func (p *Plugin) listRoles(ctx context.Context, r *betterauth.Request, in *ListRolesInput) ([]DynamicRole, error) {
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return nil, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	if _, _, err := p.roleEditor(ctx, r, id, permission{RoleRead, ErrNotAllowedToListRoles}); err != nil {
		return nil, err
	}
	roles, err := p.Auth().DB().Find[DynamicRole](ctx, db.Eq("organizationId", id))
	return p.publicAll(roles, roleExtra), err
}
