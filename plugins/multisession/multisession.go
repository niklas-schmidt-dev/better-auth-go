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
	"cmp"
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
	// further one works, but cannot be switched to later. A negative number is no
	// limit.
	MaxSessions int
}

// ErrInvalidSessionToken refuses a token the browser has no cookie for.
var ErrInvalidSessionToken = betterauth.NewError("INVALID_SESSION_TOKEN", "Invalid session token")

// API holds the endpoints of the plugin.
type API struct {
	// List returns the sessions of the browser, one per user.
	List *betterauth.Endpoint[betterauth.None, []betterauth.GetSessionResult]
	// SetActive switches to another session.
	SetActive *betterauth.Endpoint[SessionInput, betterauth.GetSessionResult]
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
	c.MaxSessions = cmp.Or(c.MaxSessions, 5)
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
//
// It does not ask the request for one cookie after the other, which would search
// the header each time, and a client can send thousands.
func cookies(r *betterauth.Request) (sessions []held, total int) {
	values := signedValues(r.Header.Values("Cookie"))
	for name := range r.Cookies().All() {
		if !strings.Contains(name, infix) {
			continue
		}
		total++
		if token, ok := cookie.Verify(r.Auth().Keys(), values[name]); ok {
			sessions = append(sessions, held{name, token})
		}
	}
	return sessions, total
}

// signedValues returns the cookies of the plugin as [betterauth.Request.Cookie]
// reads them: the first one with a name counts.
func signedValues(headers []string) map[string]string {
	values := map[string]string{}
	for _, header := range headers {
		for part := range strings.SplitSeq(header, ";") {
			name, _, _ := strings.Cut(part, "=")
			name = strings.Trim(name, " \t\n\v\f\r")
			if _, known := values[name]; !known && strings.Contains(name, infix) {
				values[name] = cookie.Parse(part).Get(name)
			}
		}
	}
	return values
}

// tokens returns each token once.
func tokens(sessions []held) []string {
	out := make([]string, 0, len(sessions))
	known := make(map[string]bool, len(sessions))
	for _, s := range sessions {
		if !known[s.token] {
			known[s.token] = true
			out = append(out, s.token)
		}
	}
	return out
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
			out = append(out, p.Auth().PublicSessionUser(s))
		}
	}
	return out, nil
}

// expire deletes a cookie of the plugin in the browser. The response does not set
// it, so there is nothing to withdraw as with [betterauth.Request.ExpireCookie].
func expire(r *betterauth.Request, name string) error {
	c := newCookie(r, "")
	c.Name = name
	return r.SetCookie(c.Expired())
}

func (p *Plugin) setActive(ctx context.Context, r *betterauth.Request, in *SessionInput) (betterauth.GetSessionResult, error) {
	invalid := ErrInvalidSessionToken.WithStatus(http.StatusUnauthorized)
	name := newCookie(r, in.SessionToken).Name
	token, ok := r.SignedCookie(name)
	if !ok {
		return betterauth.GetSessionResult{}, invalid
	}
	s, err := p.Auth().Sessions.Get(ctx, token)
	if errors.Is(err, db.ErrNotFound) || err == nil && s.Session.ExpiresAt.Before(time.Now()) {
		if err := expire(r, name); err != nil {
			return betterauth.GetSessionResult{}, err
		}
		return betterauth.GetSessionResult{}, invalid
	}
	if err != nil {
		return betterauth.GetSessionResult{}, err
	}
	if err := r.StartSession(ctx, s); err != nil {
		return betterauth.GetSessionResult{}, err
	}
	return p.Auth().PublicSessionUser(s), nil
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

// remember adds a cookie for a new session and replaces those of earlier sessions
// of the same user.
func (p *Plugin) remember(ctx context.Context, r *betterauth.Request) error {
	s := r.NewSession()
	if s == nil {
		return nil
	}
	set := r.ResponseHeader()["Set-Cookie"]
	if len(set) == 0 {
		return nil
	}
	c := newCookie(r, s.Session.Token)
	if r.Cookie(c.Name) != "" || cookie.Pending(r.ResponseHeader(), c.Name) {
		return nil
	}
	mine, count := cookies(r)
	others := slices.DeleteFunc(tokens(mine), func(token string) bool { return token == s.Session.Token })
	earlier, err := p.ofUser(ctx, s.User.ID, others)
	if err != nil {
		return err
	}
	// The browser may have the new session under another name, for example from
	// before a change of the prefix. That cookie goes, and the session stays.
	replaced := map[string]bool{s.Session.Token: true}
	for _, token := range earlier {
		replaced[token] = true
	}
	for _, h := range mine {
		if !replaced[h.token] {
			continue
		}
		if err := expire(r, h.cookie); err != nil {
			return err
		}
		count--
	}
	if err := p.Auth().Sessions.Delete(ctx, earlier...); err != nil {
		return err
	}
	active := r.NewCookie("session_token", 0).Name
	if slices.ContainsFunc(set, func(line string) bool { return strings.Contains(line, active) }) {
		count++
	}
	if p.config.MaxSessions > 0 && count > p.config.MaxSessions {
		return nil
	}
	c.Value = s.Session.Token
	return r.SetSignedCookie(c)
}

// ofUser returns the tokens whose sessions belong to a user, also if they have
// expired.
func (p *Plugin) ofUser(ctx context.Context, userID string, tokens []string) ([]string, error) {
	if len(tokens) == 0 {
		return nil, nil
	}
	var out []string
	c := p.Auth().Config()
	if c.SecondaryStorage != nil && (!c.Session.StoreInDatabase || c.Session.PreserveInDatabase) {
		// Secondary storage decides which sessions exist, and keeps no expired ones.
		sessions, err := p.Auth().Sessions.GetMany(ctx, tokens)
		for i := range sessions {
			if sessions[i].User.ID == userID {
				out = append(out, sessions[i].Session.Token)
			}
		}
		return out, err
	}
	sessions, err := p.Auth().DB().Find[betterauth.Session](ctx, db.In("token", tokens), db.Eq("userId", userID), db.NoLimit())
	for i := range sessions {
		out = append(out, sessions[i].Token)
	}
	return out, err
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
