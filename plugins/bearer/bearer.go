// Package bearer accepts the session token in the Authorization header, for
// clients that cannot keep cookies.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{bearer.New(bearer.Config{})},
//		...
//	})
//
// A response that starts a session has the token in the header set-auth-token.
// The client sends it back as "Authorization: Bearer <token>", to the auth server
// and to handlers behind betterauth.Auth.RequireSession.
//
// Scripts can read a token that is not in a cookie. Prefer cookies in browsers.
package bearer

import (
	"context"
	"net/url"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Config configures the plugin.
type Config struct {
	// RequireSignature accepts only the signed token of the header, not the bare
	// one that is also in response bodies and the database.
	RequireSignature bool
}

const header = "set-auth-token"

// Plugin is the bearer plugin. Create it with [New].
type Plugin struct {
	betterauth.Base

	config Config
}

// New returns the plugin.
func New(c Config) *Plugin { return &Plugin{config: c} }

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "bearer" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	reg.Before(func(r *betterauth.Request) bool { return r.Header.Get("Authorization") != "" }, p.accept)
	reg.After(betterauth.Always, announce)
	return nil
}

func sessionCookie(r *betterauth.Request) string { return r.NewCookie("session_token", 0).Name }

// accept turns a valid token into the session cookie. Any other value is left to
// the application, whose own tokens may use the same header.
func (p *Plugin) accept(_ context.Context, r *betterauth.Request) error {
	const scheme = "bearer "
	value := strings.Join(r.Header.Values("Authorization"), ", ")
	if len(value) < len(scheme) || !strings.EqualFold(value[:len(scheme)], scheme) {
		return nil
	}
	token := js.TrimSpace(value[len(scheme):])
	keys := r.Auth().Keys()
	switch {
	case token == "":
		return nil
	case !strings.Contains(token, "."):
		if p.config.RequireSignature {
			return nil
		}
		token = cookie.Sign(keys, token)
	default:
		// The header holds the token as it is in the cookie or decoded.
		if decoded, err := url.PathUnescape(token); err == nil {
			token = decoded
		}
		if _, ok := cookie.Verify(keys, token); !ok {
			return nil
		}
	}
	r.SetRequestCookie(sessionCookie(r), token)
	return nil
}

// announce copies the token of a new session to a header that scripts can read.
func announce(_ context.Context, r *betterauth.Request) error {
	name, token := sessionCookie(r), ""
	for _, line := range r.ResponseHeader()["Set-Cookie"] {
		for _, c := range cookie.ParseSetCookie(line) {
			if c.Name == name {
				token = c.Value
				if c.MaxAge < 0 {
					token = ""
				}
			}
		}
	}
	if token != "" {
		r.ResponseHeader().Set(header, token)
		r.ExposeHeaders(header)
	}
	return nil
}
