// Package admin lets administrators manage users: create, change, ban and
// remove them, sign in as them and end their sessions.
//
//	admins := admin.New(admin.Config{})
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{admins},
//		...
//	})
//
// Every user has one or more roles, "user" at first. What an administrator may do
// depends on the permissions of the role. By default the role "admin" may do
// everything but sign in as another administrator. Create the first one from Go:
//
//	res, err := admins.CreateUser.Call(ctx, admin.CreateUserInput{
//		Email: "root@example.com", Name: "Root", Password: password, Role: []string{"admin"},
//	})
//
// Applications add their own permissions and roles:
//
//	const ReportRead access.Permission = "report:read"
//
//	var control = access.New(admin.Statements(), ReportRead)
//
//	admin.New(admin.Config{Roles: access.Roles{
//		"admin":   control.MustRole(admin.AdminRole(), ReportRead),
//		"support": control.MustRole(admin.UserList, admin.UserGet, ReportRead),
//		"user":    control.MustRole(),
//	}})
//
//	if admins.Allows(&session.User, ReportRead) { ... }
package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// Config configures the plugin.
type Config struct {
	// Roles defines what each role may do. The default are "admin" with
	// [AdminRole] and "user" without permissions. If it is set, users can only be
	// given roles it contains.
	Roles access.Roles
	// DefaultRole is the role of new users, "user" by default.
	DefaultRole string
	// AdminRoles are the roles whose users count as administrators, which others
	// need [UserImpersonateAdmins] to sign in as. The default is "admin".
	AdminRoles []string
	// AdminUserIDs are users who may do everything, whatever their role.
	AdminUserIDs []string
	// AllowImpersonatingAdmins lets everybody with [UserImpersonate] sign in as
	// administrators. Prefer the permission [UserImpersonateAdmins].
	AllowImpersonatingAdmins bool
	// ImpersonationDuration is how long a session as another user lasts, 1 hour
	// by default.
	ImpersonationDuration time.Duration

	// DefaultBanReason is stored if a ban gives none, "No reason" by default.
	DefaultBanReason string
	// DefaultBanDuration ends bans that do not say how long they last. By
	// default they never end.
	DefaultBanDuration time.Duration
	// BannedMessage is what banned users see when they try to sign in.
	// BannedMessageFunc computes it for a user instead.
	BannedMessage     string
	BannedMessageFunc func(ctx context.Context, u *betterauth.User) (string, error)
}

// Plugin is the admin plugin. The fields are its endpoints. They check the
// permissions of the session that the call carries, see
// [betterauth.WithRequest].
type Plugin struct {
	// CreateUser may also be called without headers, which skips the check.
	CreateUser *betterauth.Endpoint[CreateUserInput, *UserResult]
	GetUser    *betterauth.Endpoint[GetUserInput, *betterauth.PublicUser]
	ListUsers  *betterauth.Endpoint[ListUsersInput, *ListUsersResult]
	UpdateUser *betterauth.Endpoint[UpdateUserInput, *betterauth.PublicUser]
	SetRole    *betterauth.Endpoint[SetRoleInput, *UserResult]
	// SetUserPassword also gives a password to a user without one.
	SetUserPassword *betterauth.Endpoint[SetUserPasswordInput, betterauth.StatusResult]
	RemoveUser      *betterauth.Endpoint[UserInput, betterauth.SuccessResult]

	// BanUser keeps a user from signing in and ends all of its sessions.
	BanUser   *betterauth.Endpoint[BanUserInput, *UserResult]
	UnbanUser *betterauth.Endpoint[UserInput, *UserResult]

	ListUserSessions   *betterauth.Endpoint[UserInput, *ListUserSessionsResult]
	RevokeUserSession  *betterauth.Endpoint[RevokeUserSessionInput, betterauth.SuccessResult]
	RevokeUserSessions *betterauth.Endpoint[UserInput, betterauth.SuccessResult]

	// ImpersonateUser signs the administrator in as another user, until
	// StopImpersonating returns to the session before.
	ImpersonateUser   *betterauth.Endpoint[UserInput, *SessionResult]
	StopImpersonating *betterauth.Endpoint[betterauth.None, *SessionResult]

	// HasPermission checks the current user or, when called without headers, any
	// user or role. In Go code [Plugin.Allows] is simpler.
	HasPermission *betterauth.Endpoint[HasPermissionInput, *HasPermissionResult]

	config  Config
	auth    *betterauth.Auth
	anyRole bool         // roles were not configured, so any name is accepted
	columns []*db.Column // of the user table, all of them writable
}

// New returns the plugin. A value belongs to one server.
func New(c Config) *Plugin { return &Plugin{config: c} }

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "admin" }

// MaxSessionLifetime implements betterauth.SessionLifetimer. Sessions of
// administrators as another user may outlive regular ones.
func (p *Plugin) MaxSessionLifetime() time.Duration { return p.config.ImpersonationDuration }

const defaultBannedMessage = "You have been banned from this application. Please contact support if you believe this is an error."

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	c := &p.config
	if c.Roles == nil {
		c.Roles = access.Roles{"admin": AdminRole(), "user": access.NewRole()}
		p.anyRole = true
	}
	if c.DefaultRole == "" {
		c.DefaultRole = "user"
	}
	if c.AdminRoles == nil {
		c.AdminRoles = []string{"admin"}
	} else if err := p.checkAdminRoles(); err != nil {
		return err
	}
	if c.ImpersonationDuration == 0 {
		c.ImpersonationDuration = time.Hour
	}
	if c.ImpersonationDuration < 0 || c.DefaultBanDuration < 0 {
		return errors.New("durations must not be negative")
	}
	if c.DefaultBanReason == "" {
		c.DefaultBanReason = "No reason"
	}
	if c.BannedMessage == "" {
		c.BannedMessage = defaultBannedMessage
	}
	p.auth = reg.Auth()

	reg.Tables(
		&db.Table{Key: "user", Columns: []*db.Column{
			{Name: "role", Kind: db.KindString, Nullable: true, ReadOnly: true},
			{Name: "banned", Kind: db.KindBool, Nullable: true, ReadOnly: true, Default: func() any { return false }, DefaultConst: true},
			{Name: "banReason", Kind: db.KindString, Nullable: true, ReadOnly: true},
			{Name: "banExpires", Kind: db.KindTime, Nullable: true, ReadOnly: true},
		}},
		&db.Table{Key: "session", Columns: []*db.Column{
			{Name: "impersonatedBy", Kind: db.KindString, Nullable: true, ReadOnly: true},
		}},
	)
	reg.DatabaseHooks(betterauth.DatabaseHooks{
		User:    betterauth.Hooks[betterauth.User]{BeforeCreate: p.assignRole},
		Session: betterauth.Hooks[betterauth.Session]{BeforeCreate: p.refuseBanned},
	})
	reg.After(betterauth.Paths("/list-sessions"), hideImpersonations)
	reg.Errors(errorCodes...)
	p.endpoints(reg)
	reg.OnInit(func(context.Context) error {
		for _, column := range p.auth.Schema().Table("user").Columns {
			c := *column
			// Rules for what users may write do not apply to administrators.
			c.ReadOnly, c.Validate = false, nil
			p.columns = append(p.columns, &c)
		}
		return nil
	})
	return nil
}

func (p *Plugin) checkAdminRoles() error {
	var unknown []string
	for _, name := range p.config.AdminRoles {
		known := false
		for role := range p.config.Roles {
			known = known || strings.EqualFold(role, name)
		}
		if !known {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("invalid admin roles: %s; they must be defined in Config.Roles", strings.Join(unknown, ", "))
	}
	return nil
}

func (p *Plugin) endpoints(reg *betterauth.Registry) {
	get, post := []string{http.MethodGet}, []string{http.MethodPost}
	protected := []betterauth.Middleware{requireSession}
	p.SetRole = betterauth.NewEndpoint(betterauth.Spec{
		Name: "setRole", Methods: post, Path: "/admin/set-role", NeedsHeader: true, Use: protected,
		Doc: betterauth.Doc{OperationID: "setUserRole", Description: "Set the role of a user"},
	}, p.setRole)
	p.GetUser = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getUser", Methods: get, Path: "/admin/get-user", Use: protected,
		Doc: betterauth.Doc{Description: "Get an existing user"},
	}, p.getUser)
	p.CreateUser = betterauth.NewEndpoint(betterauth.Spec{
		Name: "createUser", Methods: post, Path: "/admin/create-user",
		Doc: betterauth.Doc{Description: "Create a new user"},
	}, p.createUser)
	p.UpdateUser = betterauth.NewEndpoint(betterauth.Spec{
		Name: "adminUpdateUser", Methods: post, Path: "/admin/update-user", Use: protected,
		Doc: betterauth.Doc{Description: "Update a user's details"},
	}, p.updateUser)
	p.ListUsers = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listUsers", Methods: get, Path: "/admin/list-users", Use: protected,
		Doc: betterauth.Doc{Description: "List users"},
	}, p.listUsers)
	p.ListUserSessions = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listUserSessions", Methods: post, Path: "/admin/list-user-sessions", Use: protected,
		Doc: betterauth.Doc{OperationID: "adminListUserSessions", Description: "List user sessions"},
	}, p.listUserSessions)
	p.UnbanUser = betterauth.NewEndpoint(betterauth.Spec{
		Name: "unbanUser", Methods: post, Path: "/admin/unban-user", Use: protected,
		Doc: betterauth.Doc{Description: "Unban a user"},
	}, p.unbanUser)
	p.BanUser = betterauth.NewEndpoint(betterauth.Spec{
		Name: "banUser", Methods: post, Path: "/admin/ban-user", Use: protected,
		Doc: betterauth.Doc{Description: "Ban a user"},
	}, p.banUser)
	p.ImpersonateUser = betterauth.NewEndpoint(betterauth.Spec{
		Name: "impersonateUser", Methods: post, Path: "/admin/impersonate-user", Use: protected,
		Doc: betterauth.Doc{Description: "Impersonate a user"},
	}, p.impersonateUser)
	p.StopImpersonating = betterauth.NewEndpoint(betterauth.Spec{
		Name: "stopImpersonating", Methods: post, Path: "/admin/stop-impersonating", NeedsHeader: true,
	}, p.stopImpersonating)
	p.RevokeUserSession = betterauth.NewEndpoint(betterauth.Spec{
		Name: "revokeUserSession", Methods: post, Path: "/admin/revoke-user-session", Use: protected,
		Doc: betterauth.Doc{Description: "Revoke a user session"},
	}, p.revokeUserSession)
	p.RevokeUserSessions = betterauth.NewEndpoint(betterauth.Spec{
		Name: "revokeUserSessions", Methods: post, Path: "/admin/revoke-user-sessions", Use: protected,
		Doc: betterauth.Doc{Description: "Revoke all user sessions"},
	}, p.revokeUserSessions)
	p.RemoveUser = betterauth.NewEndpoint(betterauth.Spec{
		Name: "removeUser", Methods: post, Path: "/admin/remove-user", Use: protected,
		Doc: betterauth.Doc{Description: "Delete a user and all their sessions and accounts. Cannot be undone."},
	}, p.removeUser)
	p.SetUserPassword = betterauth.NewEndpoint(betterauth.Spec{
		Name: "setUserPassword", Methods: post, Path: "/admin/set-user-password", Use: protected,
		Doc: betterauth.Doc{Description: "Set a user's password"},
	}, p.setUserPassword)
	p.HasPermission = betterauth.NewEndpoint(betterauth.Spec{
		Name: "userHasPermission", Methods: post, Path: "/admin/has-permission",
		Doc: betterauth.Doc{Description: "Check if the user has permission"},
	}, p.hasPermission)
	reg.Endpoints(p.SetRole, p.GetUser, p.CreateUser, p.UpdateUser, p.ListUsers, p.ListUserSessions, p.UnbanUser, p.BanUser,
		p.ImpersonateUser, p.StopImpersonating, p.RevokeUserSession, p.RevokeUserSessions, p.RemoveUser, p.SetUserPassword, p.HasPermission)
}

// UserInput names a user.
type UserInput struct {
	UserID string `json:"userId" check:"coerce" doc:"The user id"`
}

// UserResult holds the user an operation changed. User is nil if a database hook
// canceled the change.
type UserResult struct {
	User *betterauth.PublicUser `json:"user"`
}

// requireSession asks the store for the session, since a cached one may still
// have the role of somebody who is no longer an administrator.
func requireSession(ctx context.Context, r *betterauth.Request) error {
	if err := betterauth.RequireStoredSession(ctx, r); err != nil {
		return betterauth.Status(http.StatusUnauthorized, "").Because(err)
	}
	return nil
}

// caller returns the current user, or nil for a call from Go without headers,
// which is trusted.
func caller(ctx context.Context, r *betterauth.Request) (*betterauth.User, error) {
	if r.HTTP == nil && r.Header == nil {
		return nil, nil
	}
	if err := requireSession(ctx, r); err != nil {
		return nil, err
	}
	return &r.Session().User, nil
}

// require returns refusal with status 403 unless the current user has the
// permission.
func (p *Plugin) require(r *betterauth.Request, permission access.Permission, refusal *betterauth.Error) error {
	return p.requireOf(&r.Session().User, permission, refusal)
}

func (p *Plugin) requireOf(u *betterauth.User, permission access.Permission, refusal *betterauth.Error) error {
	if !p.Allows(u, permission) {
		return refusal.With(http.StatusForbidden)
	}
	return nil
}

// user loads the user an operation is about.
func (p *Plugin) user(ctx context.Context, id string) (*betterauth.User, error) {
	u, err := p.auth.Users.Get(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		return nil, betterauth.ErrUserNotFound.With(http.StatusNotFound)
	}
	return u, err
}

// change updates a user. It returns nil if a hook cancels the update.
func (p *Plugin) change(ctx context.Context, id string, set db.Patch) (*betterauth.PublicUser, error) {
	u, err := p.auth.Users.Update(ctx, id, set)
	switch {
	case errors.Is(err, betterauth.ErrCancelWrite):
		return nil, nil
	case errors.Is(err, db.ErrNotFound): // removed in the meantime
		return nil, betterauth.ErrUserNotFound.With(http.StatusNotFound)
	case err != nil:
		return nil, err
	}
	return p.auth.PublicUser(u), nil
}

// assignRole gives new users the default role.
func (p *Plugin) assignRole(_ context.Context, u *betterauth.User) error {
	if _, ok := u.Extra["role"]; !ok {
		u.Extra["role"] = p.config.DefaultRole
	}
	return nil
}

// refuseBanned keeps banned users from getting a session, however they sign in.
func (p *Plugin) refuseBanned(ctx context.Context, s *betterauth.Session) error {
	u, err := p.auth.Users.Get(ctx, s.UserID)
	if errors.Is(err, db.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !Banned(u) {
		return nil
	}
	if ends := BanExpires(u); ends != nil && ends.Before(time.Now()) {
		// The guard keeps a new ban that arrives at the same time.
		_, err := p.auth.Users.Update(ctx, u.ID, notBanned(), db.Lt("banExpires", time.Now()))
		if errors.Is(err, betterauth.ErrCancelWrite) {
			return nil
		}
		if !errors.Is(err, db.ErrNotFound) {
			return err
		}
		if u, err = p.auth.Users.Get(ctx, s.UserID); errors.Is(err, db.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if !Banned(u) {
			return nil
		}
	}
	message := p.config.BannedMessage
	if p.config.BannedMessageFunc != nil {
		if message, err = p.config.BannedMessageFunc(ctx, u); err != nil {
			return err
		}
	}
	return ErrBannedUser.With(http.StatusForbidden).WithMessage(message)
}

// hideImpersonations keeps sessions of administrators out of the list a user
// sees.
func hideImpersonations(_ context.Context, r *betterauth.Request) error {
	if sessions, ok := r.Result().([]betterauth.PublicSession); ok {
		r.SetResult(slices.DeleteFunc(slices.Clone(sessions), func(s betterauth.PublicSession) bool { return ImpersonatedBy(&s.Session) != "" }))
	}
	return nil
}
