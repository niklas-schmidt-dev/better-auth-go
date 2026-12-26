package organization

import (
	"context"
	"errors"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// AuthorizeMember reports whether a user is a member of an organization, and
// whether one of the member's roles satisfies the rule. Members with the creator
// role may do everything. Plugins whose data belongs to organizations use it.
func (p *Plugin) AuthorizeMember(ctx context.Context, organizationID, userID string, rule access.Rule) (member, allowed bool, err error) {
	m, err := p.Member(ctx, organizationID, userID)
	if errors.Is(err, db.ErrNotFound) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if p.IsCreator(m) {
		return true, true, nil
	}
	allowed, err = p.Can(ctx, m, rule)
	return true, allowed, err
}
