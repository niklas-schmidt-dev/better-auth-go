package sso

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// This file is all that the plugin knows about organizations. It reads their
// tables, which exist if the organization plugin is registered, so that neither
// plugin needs the other.
type (
	organization struct {
		ID    string    `db:"id"`
		Slug  string    `db:"slug"`
		Extra db.Values `db:",extra"`
	}
	member struct {
		ID             string    `db:"id"`
		OrganizationID string    `db:"organizationId"`
		UserID         string    `db:"userId"`
		Role           string    `db:"role"`
		CreatedAt      time.Time `db:"createdAt"`
		Extra          db.Values `db:",extra"`
	}
	invitation struct {
		ID             string    `db:"id"`
		OrganizationID string    `db:"organizationId"`
		Email          string    `db:"email"`
		Status         string    `db:"status"`
		ExpiresAt      time.Time `db:"expiresAt"`
		Extra          db.Values `db:",extra"`
	}
)

func (organization) TableKey() string { return "organization" }
func (member) TableKey() string       { return "member" }
func (invitation) TableKey() string   { return "invitation" }

// manages reports whether the member may manage the providers of the
// organization.
func (m *member) manages() bool {
	for role := range strings.SplitSeq(m.Role, ",") {
		if role = js.TrimSpace(role); role == "owner" || role == "admin" {
			return true
		}
	}
	return false
}

var errNoOrganizations = errors.New("sso: organizations need the organization plugin")

// organizationBySlug returns an id, or "" if there is no such organization.
func (p *Plugin) organizationBySlug(ctx context.Context, slug string) (string, error) {
	if !p.organizations {
		return "", errNoOrganizations
	}
	o, err := p.Auth().DB().First[organization](ctx, db.Eq("slug", slug))
	if errors.Is(err, db.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return o.ID, nil
}

// membership returns the member, or nil.
func (p *Plugin) membership(ctx context.Context, organizationID, userID string) (*member, error) {
	if !p.organizations {
		return nil, errNoOrganizations
	}
	m, err := p.Auth().DB().First[member](ctx, db.Eq("organizationId", organizationID), db.Eq("userId", userID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return m, err
}

// managedOrganizations returns the ids of the organizations whose providers the
// user may manage.
func (p *Plugin) managedOrganizations(ctx context.Context, userID string) ([]string, error) {
	members, err := p.Auth().DB().Find[member](ctx, db.Eq("userId", userID), db.NoLimit())
	if err != nil {
		return nil, err
	}
	var ids []string
	for i := range members {
		if members[i].manages() {
			ids = append(ids, members[i].OrganizationID)
		}
	}
	return ids, nil
}

// joinOrganization makes the user of a sign-in a member of the organization of
// the provider.
func (p *Plugin) joinOrganization(ctx context.Context, in *Provisioning) error {
	c := &p.config.Organizations
	if c.Disabled || !p.organizations || in.Provider.OrganizationID == nil || *in.Provider.OrganizationID == "" {
		return nil
	}
	id, user := *in.Provider.OrganizationID, in.User
	if m, err := p.membership(ctx, id, user.ID); m != nil || err != nil {
		return err
	}
	// Whoever sent the invitation has chosen a role, which accepting it assigns.
	invited, err := p.Auth().DB().Count[invitation](ctx, db.Eq("organizationId", id), db.Eq("email", js.ToLower(user.Email)),
		db.Eq("status", "pending"), db.Gt("expiresAt", time.Now()))
	if invited > 0 || err != nil {
		return err
	}
	role := c.Role
	if c.RoleFunc != nil {
		if role, err = c.RoleFunc(ctx, in); err != nil {
			return err
		}
	}
	return p.Auth().DB().Insert(ctx, &member{OrganizationID: id, UserID: user.ID, Role: role, CreatedAt: time.Now()})
}

// joinByDomain does the same after a social sign-in, if the domain of the address
// belongs to a provider. That needs a proof on both sides: the domain has to be
// verified, or anybody could draw users into an organization, and so has the
// address.
func (p *Plugin) joinByDomain(ctx context.Context, r *betterauth.Request) error {
	s := r.NewSession()
	if s == nil || p.config.Organizations.Disabled || !p.organizations || !p.config.DomainVerification.Enabled {
		return nil
	}
	user, err := p.Auth().Users.Get(ctx, s.User.ID) // the session may be older than a verification
	if errors.Is(err, db.ErrNotFound) {
		p.Auth().Logger().ErrorContext(ctx, "cannot add a user to the organization of the email domain, since the user is gone", "user", s.User.ID)
		return nil
	}
	if err != nil {
		return err
	}
	domain := emailDomain(user.Email)
	if !user.EmailVerified || domain == "" {
		return nil
	}
	providers, err := p.byDomain(ctx, domain, db.Eq(verifiedColumn, true), db.Ne("organizationId", nil))
	if err != nil || len(providers) == 0 {
		return err
	}
	slices.SortFunc(providers, func(a, b Provider) int { return strings.Compare(a.ProviderID, b.ProviderID) })
	provider := &providers[0]
	for i := range providers {
		if *providers[i].OrganizationID != *provider.OrganizationID {
			p.Auth().Logger().WarnContext(ctx, "a verified domain belongs to several organizations, so the user is added to none", "domain", domain, "user", user.ID)
			return nil
		}
	}
	return p.joinOrganization(ctx, &Provisioning{User: user, UserInfo: map[string]any{}, Provider: provider})
}

// byDomain returns the providers that are responsible for a domain.
func (p *Plugin) byDomain(ctx context.Context, domain string, where ...db.Query) ([]Provider, error) {
	// The column may list several domains, so the database can only narrow down.
	var candidates []db.Query
	for rest := domain; ; {
		// Longer names match nothing. Anybody can send one with many labels.
		if len(rest) <= maxHostname {
			candidates = append(candidates, db.Fold(db.Contains("domain", rest)))
		}
		_, parent, ok := strings.Cut(rest, ".")
		if !ok {
			break
		}
		if !strings.Contains(parent, ".") {
			// Nearly every row contains "com".
			candidates = append(candidates, db.Fold(db.Eq("domain", parent)))
			break
		}
		rest = parent
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	var found []Provider
	for provider, err := range p.Auth().DB().All[Provider](ctx, append(where, db.Or(candidates...))...) {
		if err != nil {
			return nil, err
		}
		if matchesDomain(domain, provider.Domain) {
			found = append(found, *provider)
		}
	}
	return found, nil
}

// provision runs the callbacks after a sign-in.
func (p *Plugin) provision(ctx context.Context, in *Provisioning, created bool, attributes map[string]any) error {
	if p.config.ProvisionUser != nil && (created || p.config.ProvisionOnEverySignIn) {
		if err := p.config.ProvisionUser(ctx, in); err != nil {
			return err
		}
	}
	c := *in
	if attributes != nil {
		c.UserInfo = attributes
	}
	return p.joinOrganization(ctx, &c)
}
