package betterauth

import (
	"context"
	"net/http"
	"time"
)

// CachedSession is the content of the session cookie cache.
type CachedSession struct {
	Session   Session   `json:"session"`
	User      User      `json:"user"`
	UpdatedAt int64     `json:"updatedAt"`
	Version   string    `json:"version,omitzero"`
	ExpiresAt time.Time `json:"-"`
}

// AuthenticateOptions says how Request.Authenticate finds the session.
type AuthenticateOptions struct {
	// SkipCache asks the store even if the cookie cache is valid.
	SkipCache bool
	// SkipRefresh does not extend the session.
	SkipRefresh bool
}

// Authenticate returns the session of the request, or nil if there is none. The
// result is kept for later calls and [Request.Session].
func (r *Request) Authenticate(ctx context.Context, opts AuthenticateOptions) (*SessionUser, error) {
	return nil, errUnimplemented
}

// StartSession sets the session cookies for s and records it as the new session
// of the request. Without remember the choice of the current session is kept.
func (r *Request) StartSession(ctx context.Context, s *SessionUser, remember ...bool) error {
	return errUnimplemented
}

// EndSession deletes the session cookies. It does not touch the store.
func (r *Request) EndSession() error { return errUnimplemented }

// RequireSession is endpoint middleware that answers 401 without a session.
func RequireSession(ctx context.Context, r *Request) error { return errUnimplemented }

// RequireStoredSession is RequireSession without the cookie cache, for
// operations that must notice a revoked session.
func RequireStoredSession(ctx context.Context, r *Request) error { return errUnimplemented }

// RequireFreshSession also demands a recent sign-in, see SessionConfig.FreshAge.
func RequireFreshSession(ctx context.Context, r *Request) error { return errUnimplemented }

// RequireSessionOverHTTP is RequireSession for HTTP requests. Calls from Go
// without headers pass, since the application is trusted.
func RequireSessionOverHTTP(ctx context.Context, r *Request) error { return errUnimplemented }

// Session returns the session of an HTTP request to the application, or nil if
// the user is not signed in. It neither extends the session nor sets cookies.
func (a *Auth) Session(req *http.Request) (*SessionUser, error) { return nil, errUnimplemented }

// RequireSession is net/http middleware that answers 401 without a session.
// Handlers behind it get the session with [SessionFrom].
func (a *Auth) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
}

// SessionFrom returns the session [Auth.RequireSession] put into ctx.
func SessionFrom(ctx context.Context) (*SessionUser, bool) { return nil, false }
