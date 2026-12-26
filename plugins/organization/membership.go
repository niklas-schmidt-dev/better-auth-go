package organization

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// Membership is what a user may do in an organization at the time it was
// loaded.
type Membership struct {
	Organization *Organization
	Member       *Member

	roles   access.Roles
	creator bool
}

// Allows reports whether one of the member's roles satisfies all rules. Without
// rules it is true, since every member may do what needs no permission.
func (m *Membership) Allows(rules ...access.Rule) bool {
	return len(rules) == 0 || m.roles.Allows(m.Member.Roles(), rules...)
}

// IsCreator reports whether the member has Config.CreatorRole. Allows makes no
// exception for such members: they need the permissions as well.
func (m *Membership) IsCreator() bool { return m.creator }

// Membership loads an organization and the membership of a user with one query,
// and another for dynamic roles. The error is ErrNotMember if there is no such
// organization or the user is not in it.
func (p *Plugin) Membership(ctx context.Context, organizationID, userID string) (*Membership, error) {
	m, o, err := p.Auth().DB().FirstJoin[Member, Organization](ctx, db.On{Left: "organizationId", Right: "id"},
		db.Eq("userId", userID), db.Eq("organizationId", organizationID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, ErrNotMember.WithStatus(http.StatusForbidden)
	}
	if err != nil {
		return nil, err
	}
	roles, err := p.resolveRoles(ctx, organizationID, m.Roles())
	if err != nil {
		return nil, err
	}
	return &Membership{Organization: o, Member: m, roles: roles, creator: p.isCreator(m)}, nil
}

// Active returns the membership in the organization a session works in. The
// error is ErrNoActiveOrganization if there is none, and ErrNotMember if the
// user has been removed from it.
func (p *Plugin) Active(ctx context.Context, s *betterauth.SessionUser) (*Membership, error) {
	id := ActiveOrganizationID(&s.Session)
	if id == "" {
		return nil, ErrNoActiveOrganization.WithStatus(http.StatusBadRequest)
	}
	return p.Membership(ctx, id, s.User.ID)
}

type membershipContextKey struct{}

// MembershipFrom returns the membership that [Plugin.RequireMember],
// [Plugin.RequireMemberOf] or, in an endpoint, [NeedRole] has checked.
func MembershipFrom(ctx context.Context) (*Membership, bool) {
	m, ok := ctx.Value(membershipContextKey{}).(*Membership)
	if r, inside := betterauth.RequestFrom(ctx); !ok && inside {
		m, ok = r.Value(membershipContextKey{}).(*Membership)
	}
	return m, ok
}

// RequireMember returns net/http middleware for handlers that need a member of the
// active organization, whose role satisfies all rules:
//
//	mux.Handle("DELETE /projects/{id}", org.RequireMember(ProjectDelete)(deleteProject))
//
// Without rules every member may pass. It includes betterauth.Auth.RequireSession.
// Others are answered with 401, 400 without an active organization, or 403. The
// handler gets the membership from [MembershipFrom].
func (p *Plugin) RequireMember(rules ...access.Rule) func(http.Handler) http.Handler {
	return p.RequireMemberOf(nil, rules...)
}

// RequireMemberOf is [Plugin.RequireMember] for the organization with the id that
// the function finds in the request, for example in its path:
//
//	org.RequireMemberOf(func(r *http.Request) string { return r.PathValue("org") }, organization.InvitationCreate)
func (p *Plugin) RequireMemberOf(organizationID func(r *http.Request) string, rules ...access.Rule) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return p.Auth().RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s, _ := betterauth.SessionFrom(r.Context())
			var m *Membership
			var err error
			if organizationID == nil {
				m, err = p.Active(r.Context(), s)
			} else {
				m, err = p.Membership(r.Context(), organizationID(r), s.User.ID)
			}
			if err == nil && !m.Allows(rules...) {
				err = errForbidden
			}
			if err != nil {
				p.Auth().ServeError(w, r, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), membershipContextKey{}, m)))
		}))
	}
}

var errForbidden = &betterauth.Error{Status: http.StatusForbidden, Code: "FORBIDDEN", Message: "You are not allowed to do this in the organization"}

// NeedRole is middleware for endpoints of other plugins. The current user must be a
// member of the organization whose id the function returns and, if roles are given,
// have one of them. It needs session middleware in front:
//
//	Use: []betterauth.Middleware{betterauth.NeedSession, organization.NeedRole(
//		func(r *betterauth.Request) string { return r.Input().(*BillingInput).OrganizationID }, "owner", "billing",
//	)},
//
// The handler gets the membership from [MembershipFrom].
func NeedRole(organizationID func(r *betterauth.Request) string, roles ...string) betterauth.Middleware {
	return func(ctx context.Context, r *betterauth.Request) error {
		s := r.Session()
		if s == nil {
			return betterauth.StatusError(http.StatusUnauthorized, "")
		}
		p, ok := r.Auth().Plugin[*Plugin]()
		if !ok {
			return betterauth.StatusError(http.StatusBadRequest, "Organization plugin is required for org role authorization")
		}
		id := organizationID(r)
		if id == "" {
			return betterauth.StatusError(http.StatusBadRequest, "Missing required parameter: organizationId")
		}
		m, err := p.Membership(ctx, id, s.User.ID)
		if errors.Is(err, ErrNotMember) {
			return betterauth.StatusError(http.StatusForbidden, "Not a member of this organization")
		}
		if err != nil {
			return err
		}
		if len(roles) > 0 && !m.Member.HasRole(roles...) {
			return betterauth.StatusError(http.StatusForbidden, "Insufficient role for this operation")
		}
		r.SetValue(membershipContextKey{}, m)
		return nil
	}
}
