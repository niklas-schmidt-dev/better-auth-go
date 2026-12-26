package admin

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// Permissions the plugin checks.
const (
	UserCreate            access.Permission = "user:create"
	UserList              access.Permission = "user:list"
	UserSetRole           access.Permission = "user:set-role"
	UserBan               access.Permission = "user:ban"
	UserImpersonate       access.Permission = "user:impersonate"
	UserImpersonateAdmins access.Permission = "user:impersonate-admins"
	UserDelete            access.Permission = "user:delete"
	UserSetPassword       access.Permission = "user:set-password"
	UserSetEmail          access.Permission = "user:set-email"
	UserSetPhone          access.Permission = "user:set-phone"
	UserGet               access.Permission = "user:get"
	UserUpdate            access.Permission = "user:update"
	SessionList           access.Permission = "session:list"
	SessionRevoke         access.Permission = "session:revoke"
	SessionDelete         access.Permission = "session:delete"
)

// Statements returns all permissions of the plugin, to build an
// [access.Control] on.
func Statements() access.Statements { return access.Of(AdminRole(), UserImpersonateAdmins) }

// AdminRole returns the default role "admin": everything but
// [UserImpersonateAdmins].
func AdminRole() *access.Role {
	return access.NewRole(UserCreate, UserList, UserSetRole, UserBan, UserImpersonate, UserDelete, UserSetPassword,
		UserSetEmail, UserSetPhone, UserGet, UserUpdate, SessionList, SessionRevoke, SessionDelete)
}

// Roles returns the roles of a user.
func Roles(u *betterauth.User) []string {
	role, _ := u.Extra["role"].(string)
	if role == "" {
		return nil
	}
	return strings.Split(role, ",")
}

// Banned reports whether the user is banned. The ban may have expired, see
// [BanExpires].
func Banned(u *betterauth.User) bool { banned, _ := u.Extra["banned"].(bool); return banned }

// BanReason returns why the user is banned, or "".
func BanReason(u *betterauth.User) string { reason, _ := u.Extra["banReason"].(string); return reason }

// BanExpires returns when the ban ends, or nil if it does not.
func BanExpires(u *betterauth.User) *time.Time {
	if t, ok := u.Extra["banExpires"].(time.Time); ok {
		return &t
	}
	return nil
}

// ImpersonatedBy returns the id of the administrator who uses the session to act
// as its user, or "".
func ImpersonatedBy(s *betterauth.Session) string {
	id, _ := s.Extra["impersonatedBy"].(string)
	return id
}

// Allows reports whether one of the user's roles satisfies all rules by itself.
// Sessions may come from the cookie cache, whose user can have an outdated role.
func (p *Plugin) Allows(u *betterauth.User, rules ...access.Rule) bool {
	return p.allows(u.ID, Roles(u), access.All(rules...))
}

func (p *Plugin) allows(userID string, roles []string, rule access.Rule) bool {
	if userID != "" && slices.Contains(p.config.AdminUserIDs, userID) {
		return true
	}
	return p.config.Roles.Allow(p.orDefault(roles), rule)
}

func (p *Plugin) orDefault(roles []string) []string {
	if len(roles) == 0 {
		return strings.Split(p.config.DefaultRole, ",")
	}
	return roles
}

// isAdmin reports whether signing in as the user needs a permission of its own.
func (p *Plugin) isAdmin(u *betterauth.User) bool {
	return slices.Contains(p.config.AdminUserIDs, u.ID) ||
		slices.ContainsFunc(p.orDefault(Roles(u)), func(role string) bool {
			return slices.ContainsFunc(p.config.AdminRoles, func(name string) bool { return strings.TrimSpace(name) == role })
		})
}

// checkRoles refuses roles that are not configured.
func (p *Plugin) checkRoles(roles []string) error {
	if p.anyRole {
		return nil
	}
	for _, role := range roles {
		if p.config.Roles[role] == nil {
			return ErrUnknownRole.WithStatus(http.StatusBadRequest)
		}
	}
	return nil
}

// parseRoles reads the role member of open-ended user data.
func (p *Plugin) parseRoles(v any) ([]string, error) {
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	roles := make([]string, len(list))
	for i, item := range list {
		if roles[i], ok = item.(string); !ok {
			return nil, ErrInvalidRoleType.WithStatus(http.StatusBadRequest)
		}
		if err := p.checkRoles(roles[i : i+1]); err != nil {
			return nil, err
		}
	}
	return roles, nil
}

// SetRoleInput is the input of SetRole.
type SetRoleInput struct {
	UserID string   `json:"userId" check:"coerce" doc:"The user id"`
	Role   []string "json:\"role\" check:\"single\" doc:\"The role to set, this can be a string or an array of strings. Eg: `admin` or `[admin, user]`\""
}

func (p *Plugin) setRole(ctx context.Context, r *betterauth.Request, in *SetRoleInput) (*UserResult, error) {
	if err := p.require(r, UserSetRole, ErrNotAllowedToChangeRole); err != nil {
		return nil, err
	}
	if err := p.checkRoles(in.Role); err != nil {
		return nil, err
	}
	if _, err := p.user(ctx, in.UserID); err != nil {
		return nil, err
	}
	u, err := p.change(ctx, in.UserID, db.Patch{"role": strings.Join(in.Role, ",")})
	if err != nil {
		return nil, err
	}
	return &UserResult{u}, nil
}

// HasPermissionInput is the input of HasPermission.
type HasPermissionInput struct {
	// UserID and Role say whom to check if the call has no session. Role counts
	// if both are set.
	UserID string `json:"userId" check:"coerce,optional" doc:"The user id. Eg: \"user-id\""`
	Role   string `json:"role" check:"optional" doc:"The role to check permission for. Eg: \"admin\""`
	Requested
}

// Requested holds the permissions to check.
type Requested struct {
	_ struct{} `check:"xor"`
	// Legacy is what old clients send. It is refused.
	Legacy      *LegacyPermissions
	Permissions *Permissions
}

// LegacyPermissions has the member that Permissions replaced.
type LegacyPermissions struct {
	Permission access.Statements `json:"permission"`
}

// Permissions are the permissions to check, all of which the user must have.
type Permissions struct {
	Permissions access.Statements `json:"permissions"`
}

// HasPermissionResult is the output of HasPermission.
type HasPermissionResult struct {
	Error   *string `json:"error"` // always null
	Success bool    `json:"success"`
}

func (p *Plugin) hasPermission(ctx context.Context, r *betterauth.Request, in *HasPermissionInput) (*HasPermissionResult, error) {
	if in.Permissions == nil {
		return nil, betterauth.StatusError(http.StatusBadRequest, "invalid permission check. no permission(s) were passed.")
	}
	user, err := caller(ctx, r)
	if err != nil {
		return nil, err
	}
	id, roles := in.UserID, []string(nil)
	switch {
	case user != nil:
		id, roles = user.ID, Roles(user)
	case in.Role != "":
		roles = strings.Split(in.Role, ",")
	case id == "":
		return nil, betterauth.StatusError(http.StatusBadRequest, "user id or role is required")
	default:
		u, err := p.user(ctx, id)
		if err != nil {
			if errors.Is(err, betterauth.ErrUserNotFound) {
				err = betterauth.StatusError(http.StatusBadRequest, "user not found")
			}
			return nil, err
		}
		roles = Roles(u)
	}
	return &HasPermissionResult{Success: p.allows(id, roles, in.Permissions.Permissions)}, nil
}
