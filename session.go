package betterauth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// AuthenticateOptions says how Request.Authenticate finds the session.
type AuthenticateOptions struct {
	// DisableCookieCache asks the store even if the cookie cache is valid.
	DisableCookieCache bool
	// DisableRefresh does not extend the session.
	DisableRefresh bool
}

// Authenticate returns the session of the request, or nil if there is none. The
// result is kept for later calls and [Request.Session]. An error means that the
// store failed, not that the user is signed out.
//
// Like the get-session endpoint it extends a session that is due and renews its
// cookies.
func (r *Request) Authenticate(ctx context.Context, opts AuthenticateOptions) (*SessionUser, error) {
	if r.session != nil {
		return r.session, nil
	}
	before := r.response["Set-Cookie"]
	// The query of any endpoint can make the check stricter, never weaker.
	res, err := r.lookupSession(ctx, sessionLookup{
		skipCache:   opts.DisableCookieCache || r.asks("disableCookieCache"),
		skipRefresh: opts.DisableRefresh || r.asks("disableRefresh"),
	})
	if err != nil {
		if before != nil {
			r.response["Set-Cookie"] = before
		} else {
			r.response.Del("Set-Cookie")
		}
		r.session = nil
		if errors.Is(err, ErrFailedToGetSession) {
			return nil, nil // revoked while it was being extended
		}
		return nil, err
	}
	r.session = res.session
	return r.session, nil
}

// asks reports whether the query has a flag, whatever its value.
func (r *Request) asks(name string) bool {
	return slices.ContainsFunc(r.Query[name], func(v string) bool { return v != "" })
}

// AuthenticateStored is Authenticate without the cookie cache, also if an
// earlier hook has used it, for operations that must notice a revoked session. In
// a stateless server the cookie is the store.
//
// A session set with [Request.SetTransientSession] is not found, since it is in
// no store. See [Request.IsTransient].
func (r *Request) AuthenticateStored(ctx context.Context) (*SessionUser, error) {
	if !r.auth.stateful {
		return r.Authenticate(ctx, AuthenticateOptions{})
	}
	r.session = nil
	return r.Authenticate(ctx, AuthenticateOptions{DisableCookieCache: true})
}

type sessionLookup struct {
	skipCache, skipRefresh bool
	// post allows writes although the session refresh is deferred.
	post bool
	// readOnly changes neither the store nor cookies.
	readOnly bool
}

type sessionResult struct {
	session *SessionUser // nil if the user is not signed in
	// needsRefresh is set if the refresh is deferred.
	needsRefresh *bool
}

// lookupSession finds the session of the cookies. The cache answers if it can,
// else the store. ErrFailedToGetSession reports a session that disappeared
// while it was being extended.
func (r *Request) lookupSession(ctx context.Context, o sessionLookup) (sessionResult, error) {
	a, none := r.auth, sessionResult{}
	c := &a.config.Session
	names := r.sessionCookies()
	token, signedIn := r.SignedCookie(names.token.Name)
	if !signedIn && c.CookieCache.Enabled {
		return none, nil
	}
	data := r.jar.GetChunked(names.data.Name)
	if data != "" && !c.CookieCache.Enabled && !o.readOnly {
		// Left over from a configuration with the cache.
		if err := r.setCookies(names.data.ExpireChunks(r.jar)); err != nil {
			return none, err
		}
	}
	if !signedIn {
		return none, nil
	}
	_, temporary := r.SignedCookie(names.remember.Name)

	if data != "" && c.CookieCache.Enabled && !o.skipCache {
		cached, err := a.openCachedSession(ctx, data)
		if err != nil {
			return none, err
		}
		var su *SessionUser
		if cached != nil && cached.Session.Token == token {
			if su, err = a.current(ctx, cached); err != nil {
				return none, err
			}
		}
		if su != nil {
			if c.CookieCache.Refresh == On && !o.readOnly && time.Until(cached.ExpiresAt) < c.CookieCache.RefreshAge {
				return sessionResult{session: su}, r.renewCachedSession(ctx, su, temporary)
			}
			return sessionResult{session: su}, nil
		}
		if !o.readOnly {
			if err := r.ExpireCookie(names.data); err != nil {
				return none, err
			}
		}
	}

	su, err := a.Sessions.Get(ctx, token)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return none, err
	}
	if su == nil || su.Session.ExpiresAt.Before(time.Now()) {
		if o.readOnly {
			return none, nil
		}
		if err := r.EndSession(); err != nil {
			return none, err
		}
		if su != nil && (!c.DeferRefresh || o.post) {
			return none, a.Sessions.Delete(ctx, token)
		}
		return none, nil
	}
	if temporary || o.skipRefresh || o.readOnly {
		return sessionResult{session: su}, nil
	}

	due := !c.DisableRefresh && !su.Session.ExpiresAt.Add(max(c.UpdateAge, 0)-c.ExpiresIn).After(time.Now())
	if c.DeferRefresh && !o.post {
		return sessionResult{su, &due}, r.CacheSession(ctx, su)
	}
	if !due {
		return sessionResult{session: su}, r.CacheSession(ctx, su)
	}
	t := now()
	updated, err := a.Sessions.Update(ctx, token, db.Patch{"expiresAt": t.Add(c.ExpiresIn), "updatedAt": t})
	if errors.Is(err, db.ErrNotFound) || errors.Is(err, ErrCancelWrite) {
		return none, ErrFailedToGetSession.WithStatus(http.StatusUnauthorized)
	}
	if err != nil {
		return none, err
	}
	su = &SessionUser{*updated, su.User}
	return sessionResult{session: su}, r.StartSession(ctx, su)
}

var errUnauthorized = &Error{Status: http.StatusUnauthorized, Code: "UNAUTHORIZED", Message: "Unauthorized"}

// authorize answers 401 for a missing session. A store that fails is logged and
// answered the same way, as clients expect.
func (r *Request) authorize(ctx context.Context, s *SessionUser, err error) error {
	if err != nil {
		r.auth.log.ErrorContext(ctx, "failed to load the session", "error", err)
		return errUnauthorized.Because(err)
	}
	if s == nil {
		return errUnauthorized
	}
	return nil
}

// NeedSession is endpoint middleware that answers 401 without a session.
func NeedSession(ctx context.Context, r *Request) error {
	s, err := r.Authenticate(ctx, AuthenticateOptions{})
	return r.authorize(ctx, s, err)
}

// NeedStoredSession is [NeedSession] without the cookie cache, for
// operations that must notice a revoked session.
func NeedStoredSession(ctx context.Context, r *Request) error {
	s, err := r.AuthenticateStored(ctx)
	return r.authorize(ctx, s, err)
}

// NeedFreshSession also demands a recent sign-in, see SessionConfig.FreshAge.
func NeedFreshSession(ctx context.Context, r *Request) error {
	if err := NeedSession(ctx, r); err != nil {
		return err
	}
	if !r.auth.fresh(&r.session.Session) {
		return ErrSessionNotFresh.WithStatus(http.StatusForbidden)
	}
	return nil
}

// fresh reports whether the user has signed in recently.
func (a *Auth) fresh(s *Session) bool {
	age := a.config.Session.FreshAge
	return age < 0 || time.Since(s.CreatedAt) < age
}

// NeedSessionOverHTTP is [NeedSession] for HTTP requests. Calls from Go
// without headers pass, since the application is trusted.
func NeedSessionOverHTTP(ctx context.Context, r *Request) error {
	s, err := r.Authenticate(ctx, AuthenticateOptions{})
	if s == nil && err == nil && r.Trusted() {
		return nil
	}
	return r.authorize(ctx, s, err)
}

type transientKey struct{}

// SetTransientSession sets a session that is not in the store because the
// request carries its credential, such as an API key. It gets no cookies, and
// checks that ask the store again must skip it.
func (r *Request) SetTransientSession(s *SessionUser) {
	r.session = s
	tokens, _ := r.Value(transientKey{}).(map[string]bool)
	if tokens == nil {
		tokens = map[string]bool{}
		r.SetValue(transientKey{}, tokens)
	}
	tokens[s.Session.Token] = true
}

// IsTransient reports whether s was set with [Request.SetTransientSession].
func (r *Request) IsTransient(s *Session) bool {
	tokens, _ := r.Value(transientKey{}).(map[string]bool)
	return tokens[s.Token]
}

// newRequest prepares the state for an HTTP request to the application itself.
// Before hooks see it as a call of get-session, so that plugins can translate
// other credentials.
func (a *Auth) newRequest(req *http.Request) (context.Context, *Request, error) {
	r := &Request{
		auth: a, endpoint: a.endpoints["getSession"], HTTP: req, Header: req.Header,
		Path: "/get-session", Method: http.MethodGet, jar: cookie.FromHeader(req.Header),
	}
	ctx := context.WithValue(req.Context(), requestKey{}, r)
	if len(a.before) == 0 {
		r.baseURL = a.foreignBaseURL(req) // the domain of cookies depends on it
		return ctx, r, nil
	}
	if err := a.resolve(ctx, r); err != nil {
		return nil, nil, err
	}
	for _, h := range a.before {
		if !h.match(r) {
			continue
		}
		if err := a.runHook(ctx, r, "before", h); err != nil {
			return nil, nil, err
		}
		if r.respond != nil {
			break
		}
	}
	return ctx, r, nil
}

// authenticate returns the session of a request to the application.
func (r *Request) authenticate(ctx context.Context, o sessionLookup) (*SessionUser, error) {
	if r.respond != nil {
		// A hook has answered get-session.
		switch v := (*r.respond).(type) {
		case *SessionUser:
			return v, nil
		case *GetSessionResult:
			if v != nil {
				return &SessionUser{v.Session.Session, v.User.User}, nil
			}
		}
		return r.session, nil
	}
	if r.session != nil {
		return r.session, nil
	}
	res, err := r.lookupSession(ctx, o)
	if errors.Is(err, ErrFailedToGetSession) {
		return nil, nil
	}
	return res.session, err
}

// Session returns the session of an HTTP request to the application, or nil if
// the user is not signed in. It neither extends the session nor sets cookies;
// see [Auth.RequireSession] for that.
//
// With the cookie cache a revoked session is found until its copy expires. Call
// [API.GetSession] with DisableCookieCache where that matters.
func (a *Auth) Session(req *http.Request) (*SessionUser, error) {
	ctx, r, err := a.newRequest(req)
	if err != nil {
		return nil, err
	}
	return r.authenticate(ctx, sessionLookup{readOnly: true})
}

// ServeError answers a request to the application with err, in the format of the
// server. An error that is no [*Error] is logged and becomes a 500 without
// details.
func (a *Auth) ServeError(w http.ResponseWriter, req *http.Request, err error) {
	a.report(req.Context(), err).ServeHTTP(w, req)
}

type sessionKey struct{}

// RequireSession is net/http middleware that answers 401 without a session.
// Handlers behind it get the session with [SessionFrom]. It extends sessions
// that are in use and renews their cookies, unless SessionConfig.DeferRefresh
// leaves that to the client.
func (a *Auth) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx, r, err := a.newRequest(req)
		var s *SessionUser
		if err == nil {
			s, err = r.authenticate(ctx, sessionLookup{readOnly: a.config.Session.DeferRefresh})
		}
		if err != nil {
			a.ServeError(w, req, err)
			return
		}
		mergeHeader(w.Header(), r.response)
		if s == nil {
			errUnauthorized.response().ServeHTTP(w, req)
			return
		}
		next.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), sessionKey{}, s)))
	})
}

// SessionFrom returns the session [Auth.RequireSession] put into ctx.
func SessionFrom(ctx context.Context) (*SessionUser, bool) {
	s, ok := ctx.Value(sessionKey{}).(*SessionUser)
	return s, ok
}
