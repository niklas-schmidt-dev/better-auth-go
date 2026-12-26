package apikey

import (
	"context"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// Permissions of organization members on the keys of their organization. Add
// them to the roles of the organization plugin; its creator role has them
// anyway.
const (
	KeyCreate access.Permission = "apiKey:create"
	KeyRead   access.Permission = "apiKey:read"
	KeyUpdate access.Permission = "apiKey:update"
	KeyDelete access.Permission = "apiKey:delete"
)

// organizations is what this plugin needs from the organization plugin.
type organizations interface {
	betterauth.Plugin
	// AuthorizeMember reports whether the user is a member of the organization,
	// and whether one of the member's roles satisfies the rule.
	AuthorizeMember(ctx context.Context, organizationID, userID string, rule access.Rule) (member, allowed bool, err error)
}

// authorize checks what a user may do with the keys of an organization.
func (p *Plugin) authorize(ctx context.Context, organizationID, userID string, permission access.Permission) error {
	plugin, ok := p.Auth().Plugin[organizations]()
	if !ok {
		return ErrOrganizationsRequired.WithStatus(http.StatusInternalServerError)
	}
	member, allowed, err := plugin.AuthorizeMember(ctx, organizationID, userID, permission)
	switch {
	case err != nil:
		return err
	case !member:
		return ErrNotMember.WithStatus(http.StatusForbidden)
	case !allowed:
		return ErrInsufficientPermissions.WithStatus(http.StatusForbidden)
	}
	return nil
}
