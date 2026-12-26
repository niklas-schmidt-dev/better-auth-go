package organization

import (
	"context"
	"slices"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// The permissions the plugin asks for.
const (
	CanUpdateOrganization access.Permission = "organization:update"
	CanDeleteOrganization access.Permission = "organization:delete"
	CanAddMembers         access.Permission = "member:create"
	CanUpdateMembers      access.Permission = "member:update"
	CanDeleteMembers      access.Permission = "member:delete"
	CanInvite             access.Permission = "invitation:create"
	CanCancelInvitations  access.Permission = "invitation:cancel"
	CanCreateTeams        access.Permission = "team:create"
	CanUpdateTeams        access.Permission = "team:update"
	CanDeleteTeams        access.Permission = "team:delete"
	CanCreateRoles        access.Permission = "ac:create"
	CanReadRoles          access.Permission = "ac:read"
	CanUpdateRoles        access.Permission = "ac:update"
	CanDeleteRoles        access.Permission = "ac:delete"
)

// The default permissions and roles. Extend them for Config.Control and
// Config.Roles:
//
//	const CreateProject access.Permission = "project:create"
//
//	control := access.New(organization.DefaultControl, CreateProject)
//	roles := access.Roles{
//		"owner":  control.MustRole(organization.OwnerRole, CreateProject),
//		"admin":  control.MustRole(organization.AdminRole, CreateProject),
//		"member": organization.MemberRole,
//	}
var (
	DefaultControl = access.New(
		CanUpdateOrganization, CanDeleteOrganization, CanAddMembers, CanUpdateMembers, CanDeleteMembers,
		CanInvite, CanCancelInvitations, CanCreateTeams, CanUpdateTeams, CanDeleteTeams,
		CanCreateRoles, CanReadRoles, CanUpdateRoles, CanDeleteRoles,
	)
	// OwnerRole may do everything.
	OwnerRole = DefaultControl.MustRole(DefaultControl)
	// AdminRole may do everything but delete the organization.
	AdminRole = DefaultControl.MustRole(
		CanUpdateOrganization, CanInvite, CanCancelInvitations, CanAddMembers, CanUpdateMembers, CanDeleteMembers,
		CanCreateTeams, CanUpdateTeams, CanDeleteTeams, CanCreateRoles, CanReadRoles, CanUpdateRoles, CanDeleteRoles,
	)
	// MemberRole may see the roles of the organization.
	MemberRole = DefaultControl.MustRole(
		access.Statements{"organization": {}, "member": {}, "invitation": {}, "team": {}}, CanReadRoles,
	)
)

// builtInRoles can always be given to members, also if Config.Roles replaces
// them.
var builtInRoles = access.Roles{"owner": OwnerRole, "admin": AdminRole, "member": MemberRole}

// staticRole reports whether the configuration knows the role.
func (p *Plugin) staticRole(name string) bool {
	_, builtIn := builtInRoles[name]
	_, configured := p.config.Roles[name]
	return builtIn || configured
}

// reservedRole reports whether a dynamic role must not have the name.
func (p *Plugin) reservedRole(name string) bool { _, ok := p.roles[name]; return ok }

// dynamic reports whether permissions may come from the database.
func (p *Plugin) dynamic() bool { return p.config.DynamicRoles.Enabled && p.config.Control != nil }

// resolveRoles returns those of the named roles that the organization has.
// Permissions in the database add to those of the configuration.
func (p *Plugin) resolveRoles(ctx context.Context, organizationID string, names []string) (access.Roles, error) {
	roles := access.Roles{}
	for _, name := range names {
		if role, ok := p.roles[name]; ok {
			roles[name] = role
		}
	}
	if !p.dynamic() || len(names) == 0 {
		return roles, nil
	}
	rows, err := p.Auth().DB().Find[DynamicRole](ctx, db.Eq("organizationId", organizationID), db.In("role", names), db.NoLimit())
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		roles[row.Name] = access.NewRole(roles[row.Name], row.Permission)
	}
	return roles, nil
}

// Can reports whether one of the member's roles satisfies the rule. Without
// dynamic roles it needs no query.
func (p *Plugin) Can(ctx context.Context, m *Member, rule access.Rule) (bool, error) {
	roles, err := p.resolveRoles(ctx, m.OrganizationID, m.Roles())
	if err != nil {
		return false, err
	}
	return roles.Allow(m.Roles(), rule), nil
}

// IsCreator reports whether the member has the role of organization creators,
// see Config.CreatorRole.
func (p *Plugin) IsCreator(m *Member) bool { return p.hasCreatorRole(m.Roles()) }

func (p *Plugin) hasCreatorRole(roles []string) bool {
	return slices.Contains(roles, p.config.CreatorRole)
}

// require returns refused unless the member may do it.
func (p *Plugin) require(ctx context.Context, m *Member, permission access.Permission, refused error) error {
	ok, err := p.Can(ctx, m, permission)
	if err == nil && !ok {
		return refused
	}
	return err
}

// permission pairs what an operation needs with the answer to those who lack it.
type permission struct {
	needed  access.Permission
	refused *betterauth.Error
}
