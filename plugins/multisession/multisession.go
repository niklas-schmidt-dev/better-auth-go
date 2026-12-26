// Package multisession keeps several users signed in in one browser and switches
// between them.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{multisession.New(multisession.Config{MaxSessions: 3})},
//		...
//	})
//
// Every sign-in adds a cookie for its session. One of the sessions is active: it
// is also in the regular session cookie. Signing out ends all of them.
package multisession

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Config configures the plugin.
type Config struct {
	// MaxSessions is the number of sessions a browser can hold, 5 by default. A
	// further one works, but cannot be switched to later.
	MaxSessions int
}

// ErrInvalidSessionToken refuses a token the browser has no cookie for.
var ErrInvalidSessionToken = betterauth.NewError("INVALID_SESSION_TOKEN", "Invalid session token")

// API holds the endpoints of the plugin.
type API struct {
	// List returns the sessions of the browser, one per user.
	List *betterauth.Endpoint[betterauth.None, []betterauth.GetSessionResult]
	// SetActive switches to another session.
	SetActive *betterauth.Endpoint[SessionInput, *betterauth.GetSessionResult]
	// Revoke ends a session. If it was the active one another one takes its place.
	Revoke *betterauth.Endpoint[SessionInput, betterauth.StatusResult]
}

// Plugin is the multi-session plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
}

// New returns the plugin. A value belongs to one server.
func New(c Config) *Plugin {
	if c.MaxSessions == 0 {
		c.MaxSessions = 5
	}
	p := &Plugin{config: c}
	p.API.List = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listDeviceSessions", Methods: []string{http.MethodGet}, Path: "/multi-session/list-device-sessions", NeedsHeader: true,
	}, p.list)
	p.API.SetActive = betterauth.NewEndpoint(betterauth.Spec{
		Name: "setActiveSession", Methods: []string{http.MethodPost}, Path: "/multi-session/set-active", NeedsHeader: true,
		Doc: betterauth.Doc{Description: "Set the active session"},
	}, p.setActive)
	p.API.Revoke = betterauth.NewEndpoint(betterauth.Spec{
		Name: "revokeDeviceSession", Methods: []string{http.MethodPost}, Path: "/multi-session/revoke", NeedsHeader: true,
		Use: []betterauth.Middleware{betterauth.NeedSession},
		Doc: betterauth.Doc{Description: "Revoke a device session"},
	}, p.revoke)
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "multi-session" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.config.MaxSessions < 0 {
		return errors.New("MaxSessions must be positive")
	}
	reg.Endpoints(&p.API)
	reg.Errors(ErrInvalidSessionToken)
	reg.After(betterauth.Always, p.remember)
	reg.After(betterauth.Paths("/sign-out"), p.signOut)
	return nil
}

// SessionInput names a session of the browser.
type SessionInput struct {
	SessionToken string `json:"sessionToken" doc:"The session token"`
}

const infix = "_multi-"

// newCookie returns the cookie for the session with a token.
func newCookie(r *betterauth.Request, token string) cookie.Cookie {
	c := r.NewCookie("session_token", r.Auth().Config().Session.ExpiresIn)
	c.Name += infix + js.ToLower(token)
	return c
}

// held is a session the browser has a cookie for.
type held struct{ cookie, token string }

// cookies returns the sessions with a valid signature, and how many cookies there
// are in total. Only the signed value counts: a client can send it under any
// name.
func cookies(r *betterauth.Request) (sessions []held, total int) {
	for name := range r.Cookies().All() {
		if !strings.Contains(name, infix) {
			continue
		}
		total++
		if token, ok := r.SignedCookie(name); ok {
			sessions = append(sessions, held{name, token})
		}
	}
	return sessions, total
}

func tokens(sessions []held) []string {
	out := make([]string, len(sessions))
	for i, s := range sessions {
		out[i] = s.token
	}
	return out
}

func (p *Plugin) result(s *betterauth.SessionUser) betterauth.GetSessionResult {
	return betterauth.GetSessionResult{Session: p.Auth().PublicSession(&s.Session), User: p.Auth().PublicUser(&s.User)}
}

func (p *Plugin) list(ctx context.Context, r *betterauth.Request, _ *betterauth.None) ([]betterauth.GetSessionResult, error) {
	mine, _ := cookies(r)
	sessions, err := p.Auth().Sessions.GetMany(ctx, tokens(mine))
	if err != nil {
		return nil, err
	}
	out := make([]betterauth.GetSessionResult, 0, len(sessions))
	for i := range sessions {
		s := &sessions[i]
		if !slices.ContainsFunc(out, func(o betterauth.GetSessionResult) bool { return o.User.ID == s.User.ID }) {
			out = append(out, p.result(s))
		}
	}
	return out, nil
}

// expire deletes a cookie of the plugin in the browser.
func expire(r *betterauth.Request, name string) error {
	c := newCookie(r, "")
	c.Name = name
	return r.ExpireCookie(c)
}

func (p *Plugin) setActive(ctx context.Context, r *betterauth.Request, in *SessionInput) (*betterauth.GetSessionResult, error) {
	invalid := ErrInvalidSessionToken.WithStatus(http.StatusUnauthorized)
	name := newCookie(r, in.SessionToken).Name
	token, ok := r.SignedCookie(name)
	if !ok {
		return nil, invalid
	}
	s, err := p.Auth().Sessions.Get(ctx, token)
	if errors.Is(err, db.ErrNotFound) || err == nil && s.Session.ExpiresAt.Before(time.Now()) {
		if err := expire(r, name); err != nil {
			return nil, err
		}
		return nil, invalid
	}
	if err != nil {
		return nil, err
	}
	if err := r.StartSession(ctx, s); err != nil {
		return nil, err
	}
	res := p.result(s)
	return &res, nil
}

func (p *Plugin) revoke(ctx context.Context, r *betterauth.Request, in *SessionInput) (betterauth.StatusResult, error) {
	name := newCookie(r, in.SessionToken).Name
	token, ok := r.SignedCookie(name)
	if !ok {
		return betterauth.StatusResult{}, ErrInvalidSessionToken.WithStatus(http.StatusUnauthorized)
	}
	if err := p.Auth().Sessions.Delete(ctx, token); err != nil {
		return betterauth.StatusResult{}, err
	}
	if err := expire(r, name); err != nil {
		return betterauth.StatusResult{}, err
	}
	done := betterauth.StatusResult{Status: true}
	if r.Session().Session.Token != token {
		return done, nil
	}
	mine, _ := cookies(r)
	left, err := p.Auth().Sessions.GetMany(ctx, tokens(mine))
	if err != nil {
		return betterauth.StatusResult{}, err
	}
	if len(left) == 0 {
		return done, r.EndSession()
	}
	return done, r.StartSession(ctx, &left[0])
}

// remember adds a cookie for a new session and replaces that of an earlier
// session of the same user.
func (p *Plugin) remember(ctx context.Context, r *betterauth.Request) error {
	s := r.NewSession()
	set := r.ResponseHeader()["Set-Cookie"]
	if s == nil || len(set) == 0 {
		return nil
	}
	c := newCookie(r, s.Session.Token)
	if r.Cookie(c.Name) != "" || cookie.Pending(r.ResponseHeader(), c.Name) {
		return nil
	}
	mine, count := cookies(r)
	var replaced []string
	for _, h := range mine {
		other, err := p.Auth().Sessions.Get(ctx, h.token)
		if errors.Is(err, db.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if other.User.ID != s.User.ID {
			continue
		}
		replaced = append(replaced, h.token)
		if err := expire(r, h.cookie); err != nil {
			return err
		}
	}
	if err := p.Auth().Sessions.Delete(ctx, replaced...); err != nil {
		return err
	}
	count -= len(replaced)
	active := r.NewCookie("session_token", 0).Name
	if slices.ContainsFunc(set, func(line string) bool { return strings.Contains(line, active) }) {
		count++
	}
	if count > p.config.MaxSessions {
		return nil
	}
	c.Value = s.Session.Token
	return r.SetSignedCookie(c)
}

// signOut ends the sessions that are not active as well.
func (p *Plugin) signOut(ctx context.Context, r *betterauth.Request) error {
	mine, _ := cookies(r)
	for _, h := range mine {
		if err := expire(r, h.cookie); err != nil {
			return err
		}
	}
	return p.Auth().Sessions.Delete(ctx, tokens(mine)...)
}
