package apikey

import (
	"context"
	"net/http"
	"net/url"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// sessionKey returns the key a request carries instead of a session, and the
// configuration that accepts it.
func (p *Plugin) sessionKey(r *betterauth.Request) (string, *configuration) {
	if r.Trusted() {
		return "", nil
	}
	req := r.HTTP
	for _, c := range p.all {
		if !c.EnableSessions {
			continue
		}
		if req == nil { // a call from Go that only has headers
			req = &http.Request{Method: r.Method, URL: &url.URL{Path: r.Path}, Header: r.Header}
		}
		if key := c.find(req); key != "" {
			return key, c
		}
	}
	return "", nil
}

// signIn is a before hook that lets a key act for its user.
func (p *Plugin) signIn(ctx context.Context, r *betterauth.Request) error {
	key, c := p.sessionKey(r)
	if js.Len(key) < c.KeyLength {
		return ErrInvalidKey.WithStatus(http.StatusForbidden)
	}
	if c.Validate != nil {
		ok, err := c.Validate(ctx, key)
		if err != nil {
			return err
		}
		if !ok {
			return ErrInvalidKey.WithStatus(http.StatusForbidden)
		}
	}
	k, _, err := p.use(ctx, key, c, demand{configID: c.ID, scoped: !c.only})
	if err != nil {
		return err
	}
	p.clean(ctx)
	if c.Owner != OwnerUser {
		return unauthorized(ErrInvalidReference)
	}
	u, err := p.Auth().Users.Get(ctx, k.ReferenceID)
	if err != nil {
		return orNotFound(err, ErrInvalidReference.WithStatus(http.StatusUnauthorized))
	}

	t := now()
	s := &betterauth.SessionUser{User: *u, Session: betterauth.Session{
		ID: k.ID, Token: key, UserID: u.ID, CreatedAt: t, UpdatedAt: t, ExpiresAt: t.Add(p.Auth().Config().Session.ExpiresIn),
	}}
	if k.ExpiresAt != nil {
		s.Session.ExpiresAt = *k.ExpiresAt
	}
	if r.HTTP != nil {
		if agent := r.Header.Get("User-Agent"); agent != "" {
			s.Session.UserAgent = &agent
		}
		if ip := r.ClientIP(); ip != "" {
			s.Session.IPAddress = &ip
		}
	}
	r.SetTransientSession(s)
	if r.Path == "/get-session" {
		r.Respond(&betterauth.GetSessionResult{Session: p.Auth().PublicSession(&s.Session), User: p.Auth().PublicUser(&s.User)})
	}
	return nil
}

type contextKey struct{}

// KeyFrom returns the key [Plugin.Require] put into ctx.
func KeyFrom(ctx context.Context) (*Key, bool) {
	k, ok := ctx.Value(contextKey{}).(*Key)
	return k, ok
}

// Require returns net/http middleware that only lets requests with a valid key
// pass, whose permissions satisfy the rules. The key is looked for where the
// configuration says, by default in the header x-api-key, and handlers get it
// with [KeyFrom]. Every request counts as a use of the key.
//
//	mux.Handle("GET /reports", keys.Require(ReportRead)(reports))
//
// Other requests are answered with 401, or with 429 and Retry-After if the key
// is used too often. With several configurations see [Plugin.RequireFor].
func (p *Plugin) Require(rules ...access.Rule) func(http.Handler) http.Handler {
	return p.RequireFor("", rules...)
}

// RequireFor is [Plugin.Require] for the keys of one configuration. An empty ID
// accepts keys of all configurations that store them like the default one.
func (p *Plugin) RequireFor(configID string, rules ...access.Rule) func(http.Handler) http.Handler {
	var rule access.Rule
	if len(rules) > 0 {
		rule = access.All(rules...)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			k, err := p.verify(r.Context(), p.carried(r, configID), configID, rule)
			if err != nil {
				if wait, ok := RetryAfter(err); ok {
					w.Header().Set("Retry-After", js.FormatNumber(max(1, float64((wait+time.Second-1)/time.Second))))
				}
				p.Auth().ServeError(w, r, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey{}, k)))
		})
	}
}

// carried returns the key in a request to the application, or "".
func (p *Plugin) carried(r *http.Request, configID string) string {
	for _, c := range p.all {
		if configID != "" && c.ID != configID {
			continue
		}
		if key := c.find(r); key != "" {
			return key
		}
	}
	return ""
}
