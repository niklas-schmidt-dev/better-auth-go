// Package customsession replaces the answer of /get-session with a value of the
// application's own type.
//
//	type Session struct {
//		User  *betterauth.PublicUser `json:"user"`
//		Roles []string               `json:"roles"`
//	}
//
//	sessions := customsession.New(customsession.Config[Session]{
//		Build: func(ctx context.Context, s *betterauth.GetSessionResult) (Session, error) {
//			roles, err := loadRoles(ctx, s.User.ID)
//			return Session{User: s.User, Roles: roles}, err
//		},
//	})
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{sessions},
//		...
//	})
//
// Clients get the JSON of a Session. The type also stays with the value in Go:
// handlers behind [Plugin.RequireSession] get it from [Plugin.From], and
// [API.Get] calls the endpoint.
//
//	mux.Handle("/api/", sessions.RequireSession(api))
//	...
//	s, _ := sessions.From(req.Context()) // *Session
//
// Build runs for every request that asks for the session. The cookie cache holds
// the regular session, not the result of Build.
package customsession

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// Config configures the plugin for sessions of type T, which has to encode to
// JSON.
type Config[T any] struct {
	// Build makes the session that clients see. s has no hidden columns. If T has
	// a member "needsRefresh", copy s.NeedsRefresh to it when
	// SessionConfig.DeferRefresh is on.
	Build func(ctx context.Context, s *betterauth.GetSessionResult) (T, error)
	// DeviceSessions also applies Build to the list of the multi-session plugin.
	DeviceSessions bool
}

// API holds the endpoints of the plugin.
type API[T any] struct {
	// Get is the endpoint getSession. It returns nil if the user is not signed
	// in.
	Get *betterauth.Endpoint[betterauth.GetSessionInput, *T]
}

// Plugin is the custom-session plugin. Create it with [New].
type Plugin[T any] struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API[T]

	config Config[T]
}

// New returns the plugin. A value belongs to one server.
func New[T any](c Config[T]) *Plugin[T] {
	p := &Plugin[T]{config: c}
	p.API.Get = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getSession", Methods: []string{http.MethodGet}, Path: "/get-session", NeedsHeader: true,
		Doc: betterauth.Doc{Description: "Get custom session data"},
	}, p.get)
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin[T]) ID() string { return "custom-session" }

// Register implements betterauth.Plugin.
func (p *Plugin[T]) Register(reg *betterauth.Registry) error {
	if p.config.Build == nil {
		return errors.New("Build is required")
	}
	reg.Endpoints(&p.API)
	if p.config.DeviceSessions {
		reg.After(betterauth.Paths("/multi-session/list-device-sessions"), p.buildList)
	}
	return nil
}

func (p *Plugin[T]) get(ctx context.Context, r *betterauth.Request, in *betterauth.GetSessionInput) (*T, error) {
	s, err := p.Auth().API.GetSession.Invoke(ctx, r, in)
	if err != nil {
		return nil, err
	}
	var out *T
	if s != nil {
		v, err := p.config.Build(ctx, s)
		if err != nil {
			return nil, err
		}
		out = &v
	}
	// After Build, which must not make a session cacheable.
	r.ResponseHeader().Set("Cache-Control", "no-store")
	r.ResponseHeader().Set("Pragma", "no-cache")
	return out, nil
}

func (p *Plugin[T]) buildList(ctx context.Context, r *betterauth.Request) error {
	sessions, ok := r.Result().([]betterauth.GetSessionResult)
	if !ok {
		return nil
	}
	out := make([]T, len(sessions))
	for i := range sessions {
		var err error
		if out[i], err = p.config.Build(ctx, &sessions[i]); err != nil {
			return err
		}
	}
	r.SetResult(out)
	return nil
}

// build turns the session of a request to the application into a T.
func (p *Plugin[T]) build(ctx context.Context, s *betterauth.SessionUser) (*T, error) {
	v, err := p.config.Build(ctx, &betterauth.GetSessionResult{Session: p.Auth().PublicSession(&s.Session), User: p.Auth().PublicUser(&s.User)})
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// Session is betterauth.Auth.Session with the type of the application. It returns
// nil if the user is not signed in.
func (p *Plugin[T]) Session(req *http.Request) (*T, error) {
	s, err := p.Auth().Session(req)
	if s == nil || err != nil {
		return nil, err
	}
	return p.build(req.Context(), s)
}

type sessionKey[T any] struct{}

// RequireSession is betterauth.Auth.RequireSession for handlers that get the
// session with [Plugin.From]. An error of Build is the answer.
func (p *Plugin[T]) RequireSession(next http.Handler) http.Handler {
	return p.Auth().RequireSession(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		s, _ := betterauth.SessionFrom(ctx)
		v, err := p.build(ctx, s)
		if err != nil {
			p.Auth().ServeError(w, req, err)
			return
		}
		next.ServeHTTP(w, req.WithContext(context.WithValue(ctx, sessionKey[T]{}, v)))
	}))
}

// From returns the session that [Plugin.RequireSession] put into ctx.
func (*Plugin[T]) From(ctx context.Context) (*T, bool) {
	v, ok := ctx.Value(sessionKey[T]{}).(*T)
	return v, ok
}
