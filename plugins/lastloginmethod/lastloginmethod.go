// Package lastloginmethod remembers how a user signed in last, so that a sign-in
// page can point it out.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{lastloginmethod.New(lastloginmethod.Config{})},
//		...
//	})
//
// The method is in a cookie that scripts can read: "email", "passkey",
// "magic-link", the id of a social provider and so on. With Config.StoreInDatabase
// it is also a column of the user, see [Of].
package lastloginmethod

import (
	"context"
	"errors"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Config configures the plugin.
type Config struct {
	// CookieName is used as it is, without the prefix of other cookies. The
	// default is "better-auth.last_used_login_method", which the JavaScript
	// client looks for.
	CookieName string
	MaxAge     time.Duration // default 30 days
	// Method names the method of a sign-in in place of the plugin. It returns ""
	// to leave that to the plugin.
	Method func(r *betterauth.Request) string
	// AllowCookie decides whether the cookie may be set, for example depending on
	// consent. An error counts as a refusal and is logged.
	AllowCookie func(ctx context.Context, r *betterauth.Request, method string) (bool, error)
	// StoreInDatabase also stores the method in the column lastLoginMethod of the
	// user, which betterauth.Config.User.Table can rename.
	StoreInDatabase bool
}

const column = "lastLoginMethod"

// Of returns the method in the database, or "" if there is none.
func Of(u *betterauth.User) string { s, _ := u.Extra[column].(string); return s }

// Plugin is the last-login-method plugin. Create it with [New].
type Plugin struct {
	config Config
	auth   *betterauth.Auth
}

// New returns the plugin. A value belongs to one server.
func New(c Config) *Plugin {
	if c.CookieName == "" {
		c.CookieName = "better-auth.last_used_login_method"
	}
	if c.MaxAge == 0 {
		c.MaxAge = 30 * 24 * time.Hour
	}
	return &Plugin{config: c}
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "last-login-method" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.auth != nil {
		return errors.New("the plugin value already belongs to another server")
	}
	p.auth = reg.Auth()
	reg.After(betterauth.Always, p.setCookie)
	if p.config.StoreInDatabase {
		reg.Tables(&db.Table{Key: "user", Columns: []*db.Column{{Name: column, Kind: db.KindString, Nullable: true, ReadOnly: true}}})
		reg.DatabaseHooks(betterauth.DatabaseHooks{
			User:    betterauth.Hooks[betterauth.User]{BeforeCreate: p.markUser},
			Session: betterauth.Hooks[betterauth.Session]{AfterCreate: p.updateUser},
		})
	}
	return nil
}

func (p *Plugin) method(r *betterauth.Request) string {
	if p.config.Method != nil {
		if m := p.config.Method(r); m != "" {
			return m
		}
	}
	switch path := r.Path; {
	case strings.HasPrefix(path, "/callback/"):
		if id := r.Params["id"]; id != "" {
			return id
		}
		return path[strings.LastIndexByte(path, '/')+1:]
	case path == "/one-tap/callback":
		return "google"
	case path == "/sign-in/email", path == "/sign-up/email":
		return "email"
	case strings.Contains(path, "siwe"):
		return "siwe"
	case strings.Contains(path, "/passkey/verify-authentication"):
		return "passkey"
	case strings.HasPrefix(path, "/magic-link/verify"):
		return "magic-link"
	case path == "/sign-in/email-otp", path == "/sign-in/username", path == "/sign-in/phone-number":
		return strings.TrimPrefix(path, "/sign-in/")
	}
	return ""
}

// setCookie runs after every endpoint. The session cookie tells whether it has
// signed somebody in.
func (p *Plugin) setCookie(ctx context.Context, r *betterauth.Request) error {
	method := p.method(r)
	if method == "" {
		return nil
	}
	c := r.NewCookie("session_token", p.config.MaxAge)
	started := false
	for _, line := range r.ResponseHeader()["Set-Cookie"] {
		started = started || strings.Contains(line, c.Name)
	}
	if !started {
		return nil
	}
	if p.config.AllowCookie != nil {
		ok, err := p.config.AllowCookie(ctx, r, method)
		if err != nil {
			p.auth.Logger().ErrorContext(ctx, "the check whether the last login method may be stored failed", "error", err)
		}
		if !ok || err != nil {
			return nil
		}
	}
	c.Name, c.Value, c.MaxAge, c.HTTPOnly = p.config.CookieName, method, p.config.MaxAge, false
	return r.SetCookie(c)
}

func (p *Plugin) markUser(ctx context.Context, u *betterauth.User) error {
	if r, ok := betterauth.RequestFrom(ctx); ok {
		if method := p.method(r); method != "" {
			u.Extra[column] = method
		}
	}
	return nil
}

// updateUser runs when the session exists, so a failure must not reach the user.
func (p *Plugin) updateUser(ctx context.Context, s *betterauth.Session) error {
	r, ok := betterauth.RequestFrom(ctx)
	if !ok {
		return nil
	}
	method := p.method(r)
	if method == "" {
		return nil
	}
	if _, err := p.auth.Users.Update(ctx, s.UserID, db.Patch{column: method}); err != nil {
		p.auth.Logger().ErrorContext(ctx, "failed to update the last login method", "error", err)
	}
	return nil
}
