package apikey

import (
	"context"
	"errors"
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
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

// authorize checks what a user may do with the keys of an organization.
func (p *Plugin) authorize(ctx context.Context, organizationID, userID string, permission access.Permission) error {
	plugin, ok := p.Auth().Plugin[*organization.Plugin]()
	if !ok {
		return ErrOrganizationsRequired.WithStatus(http.StatusInternalServerError)
	}
	m, err := plugin.Membership(ctx, organizationID, userID)
	switch {
	case errors.Is(err, organization.ErrNotMember):
		return ErrNotMember.WithStatus(http.StatusForbidden)
	case err != nil:
		return err
	case !m.IsCreator() && !m.Allows(permission):
		return ErrInsufficientPermissions.WithStatus(http.StatusForbidden)
	}
	return nil
}
