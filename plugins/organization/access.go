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
	Update           access.Permission = "organization:update"
	Delete           access.Permission = "organization:delete"
	MemberCreate     access.Permission = "member:create"
	MemberUpdate     access.Permission = "member:update"
	MemberDelete     access.Permission = "member:delete"
	InvitationCreate access.Permission = "invitation:create"
	InvitationCancel access.Permission = "invitation:cancel"
	TeamCreate       access.Permission = "team:create"
	TeamUpdate       access.Permission = "team:update"
	TeamDelete       access.Permission = "team:delete"
	RoleCreate       access.Permission = "ac:create"
	RoleRead         access.Permission = "ac:read"
	RoleUpdate       access.Permission = "ac:update"
	RoleDelete       access.Permission = "ac:delete"
)

// Statements returns all permissions of the plugin, to build an [access.Control]
// on. See the example of [Config].
func Statements() access.Statements { return access.Of(AdminRole(), Delete) }

// OwnerRole returns the default role "owner", which may do everything.
func OwnerRole() *access.Role { return access.NewRole(Statements()) }

// AdminRole returns the default role "admin": everything but [Delete].
func AdminRole() *access.Role {
	return access.NewRole(Update, InvitationCreate, InvitationCancel, MemberCreate, MemberUpdate, MemberDelete,
		TeamCreate, TeamUpdate, TeamDelete, RoleCreate, RoleRead, RoleUpdate, RoleDelete)
}

// MemberRole returns the default role "member", which may see the roles of the
// organization.
func MemberRole() *access.Role {
	return access.NewRole(access.Statements{"organization": {}, "member": {}, "invitation": {}, "team": {}}, RoleRead)
}

// builtInRoles can always be given to members, also if Config.Roles replaces
// them.
var builtInRoles = access.Roles{"owner": OwnerRole(), "admin": AdminRole(), "member": MemberRole()}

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

// allows reports whether one of the member's roles satisfies the rule. Without
// dynamic roles it needs no query.
func (p *Plugin) allows(ctx context.Context, m *Member, rule access.Rule) (bool, error) {
	roles, err := p.resolveRoles(ctx, m.OrganizationID, m.Roles())
	if err != nil {
		return false, err
	}
	return roles.Allows(m.Roles(), rule), nil
}

// isCreator reports whether the member has the role of organization creators, see
// Config.CreatorRole.
func (p *Plugin) isCreator(m *Member) bool { return p.hasCreatorRole(m.Roles()) }

func (p *Plugin) hasCreatorRole(roles []string) bool {
	return slices.Contains(roles, p.config.CreatorRole)
}

// require returns refused unless the member may do it.
func (p *Plugin) require(ctx context.Context, m *Member, permission access.Permission, refused error) error {
	ok, err := p.allows(ctx, m, permission)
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
