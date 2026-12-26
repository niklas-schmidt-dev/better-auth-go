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
// it is also a column of the user, see [Method].
package lastloginmethod

import (
	"cmp"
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
	ExpiresIn  time.Duration // of the cookie, default 30 days
	// ResolveMethod names the method of a sign-in in place of the plugin. It returns
	// "" to leave that to the plugin. An error is logged and has the same effect.
	ResolveMethod func(ctx context.Context) (string, error)
	// AllowCookie decides whether the cookie may be set, for example depending on
	// consent. An error counts as a refusal and is logged.
	AllowCookie func(ctx context.Context, method string) (bool, error)
	// StoreInDatabase also stores the method in the column lastLoginMethod of the
	// user, which betterauth.Config.User.Table can rename.
	StoreInDatabase bool
}

const column = "lastLoginMethod"

// Method returns the method in the database, or "" if there is none.
func Method(u *betterauth.User) string { s, _ := u.Extra[column].(string); return s }

// Plugin is the last-login-method plugin. Create it with [New].
type Plugin struct {
	betterauth.Base

	config Config
}

// New returns the plugin. A value belongs to one server.
func New(c Config) *Plugin {
	c.CookieName = cmp.Or(c.CookieName, "better-auth.last_used_login_method")
	c.ExpiresIn = cmp.Or(c.ExpiresIn, 30*24*time.Hour)
	return &Plugin{config: c}
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "last-login-method" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.config.ExpiresIn < 0 {
		return errors.New("ExpiresIn must be positive")
	}
	reg.After(betterauth.Always, p.setCookie)
	hooks := betterauth.DatabaseHooks{Session: betterauth.Hooks[betterauth.Session]{AfterCreate: p.record}}
	if p.config.StoreInDatabase {
		reg.Tables(&db.Table{Key: "user", Columns: []*db.Column{{Name: column, Kind: db.KindString, Nullable: true, ReadOnly: true}}})
		hooks.User.BeforeCreate = p.markUser
	}
	reg.DatabaseHooks(hooks)
	return nil
}

// methodKey stores the method of a sign-in in its request. The session may be gone
// at the end, for example because a second factor is missing.
type methodKey struct{}

// method returns the method of the write that ctx belongs to, or "".
func (p *Plugin) method(ctx context.Context, r *betterauth.Request) string {
	if p.config.ResolveMethod != nil {
		m, err := p.config.ResolveMethod(ctx)
		if err != nil {
			p.Auth().Logger().ErrorContext(ctx, "failed to resolve the login method", "error", err)
		} else if m != "" {
			return m
		}
	}
	src, ok := betterauth.SourceFrom(ctx)
	if !ok {
		return ""
	}
	switch src.Method {
	case betterauth.MethodEmailPassword:
		return "email"
	case betterauth.MethodOAuth:
		if r.Path == "/sign-in/social" {
			return "" // with an ID token, see below
		}
		return src.ProviderID
	case betterauth.MethodPhoneNumber:
		if !src.Password {
			return ""
		}
	case betterauth.MethodPasskey:
		if src.Action != betterauth.ActionSignIn {
			return ""
		}
	// The TypeScript plugin does not name these. Clients and servers in both
	// languages may share the value.
	case betterauth.MethodAnonymous, betterauth.MethodEmailVerification, betterauth.MethodTwoFactor,
		betterauth.MethodOIDC, betterauth.MethodSAML, betterauth.MethodAdmin, betterauth.MethodSCIM:
		return ""
	}
	return string(src.Method)
}

// setCookie runs after every endpoint. The session cookie tells whether it has
// signed somebody in.
func (p *Plugin) setCookie(ctx context.Context, r *betterauth.Request) error {
	method := p.method(ctx, r) // only what Config.ResolveMethod says, since ctx belongs to no write
	if recorded, ok := r.Value(methodKey{}).(string); ok && method == "" {
		method = recorded
	}
	if method == "" {
		return nil
	}
	c := r.NewCookie("session_token", p.config.ExpiresIn)
	started := false
	for _, line := range r.ResponseHeader()["Set-Cookie"] {
		started = started || strings.Contains(line, c.Name)
	}
	if !started {
		return nil
	}
	if p.config.AllowCookie != nil {
		ok, err := p.config.AllowCookie(ctx, method)
		if err != nil {
			p.Auth().Logger().ErrorContext(ctx, "the check whether the last login method may be stored failed", "error", err)
		}
		if !ok || err != nil {
			return nil
		}
	}
	c.Name, c.Value, c.MaxAge, c.HTTPOnly = p.config.CookieName, method, p.config.ExpiresIn, false
	return r.SetCookie(c)
}

func (p *Plugin) markUser(ctx context.Context, u *betterauth.User) error {
	if r, ok := betterauth.RequestFrom(ctx); ok {
		if method := p.method(ctx, r); method != "" {
			u.Extra[column] = method
		}
	}
	return nil
}

// record runs when the session exists, so a failure must not reach the user.
func (p *Plugin) record(ctx context.Context, s *betterauth.Session) error {
	r, ok := betterauth.RequestFrom(ctx)
	if !ok {
		return nil
	}
	method := p.method(ctx, r)
	if method == "" {
		return nil
	}
	r.SetValue(methodKey{}, method)
	if !p.config.StoreInDatabase {
		return nil
	}
	if _, err := p.Auth().Users.Update(ctx, s.UserID, db.Patch{column: method}); err != nil {
		p.Auth().Logger().ErrorContext(ctx, "failed to update the last login method", "error", err)
	}
	return nil
}
