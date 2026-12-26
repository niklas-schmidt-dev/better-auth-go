package betterauth

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// sessionCookies are the cookies of a signed-in browser.
type sessionCookies struct {
	token    cookie.Cookie // signed session token
	data     cookie.Cookie // cached session
	remember cookie.Cookie // present if the session ends with the browser
	account  cookie.Cookie // encrypted account of the session
	state    cookie.Cookie // OAuth state, if it is kept in a cookie
}

func (a *Auth) newSessionCookies(s cookie.Scheme) *sessionCookies {
	c := &a.config.Session
	return &sessionCookies{
		token: s.New("session_token", c.ExpiresIn), data: s.New("session_data", c.CookieCache.ExpiresIn),
		remember: s.New("dont_remember", 0), account: s.New("account_data", c.CookieCache.ExpiresIn),
		state: s.New("oauth_state", 0),
	}
}

// cookieScheme returns the scheme of the request. Only a server with a dynamic
// base URL that shares cookies with subdomains has several.
func (r *Request) cookieScheme() (cookie.Scheme, bool) {
	a := r.auth
	cc := &a.config.Advanced.Cookies
	if !cc.CrossSubDomain || !a.base.Dynamic() || r.baseURL == "" {
		return a.cookies, false
	}
	s := a.cookies
	if cc.Secure == Auto {
		s.Secure = strings.HasPrefix(r.baseURL, "https://")
	}
	if cc.Domain == "" {
		if u, err := netx.ParseURL(r.baseURL); err == nil {
			s.Domain = u.Hostname
		}
	}
	return s, true
}

func (r *Request) sessionCookies() *sessionCookies {
	if s, dynamic := r.cookieScheme(); dynamic {
		return r.auth.newSessionCookies(s)
	}
	return r.auth.sessionCookies
}

// NewCookie is [Auth.NewCookie] with the domain that applies to this request.
func (r *Request) NewCookie(key string, maxAge time.Duration) cookie.Cookie {
	s, _ := r.cookieScheme()
	return s.New(key, maxAge)
}

func (r *Request) setCookies(cookies []cookie.Cookie) error {
	for _, c := range cookies {
		if err := r.SetCookie(c); err != nil {
			return err
		}
	}
	return nil
}

// Temporary reports whether the current session ends with the browser, because
// the user did not want to be remembered.
func (r *Request) Temporary() bool {
	return r.temporary.Or(r.remembersNot())
}

// SetTemporary replaces the choice whether to remember the user for the cookies
// that are set from here on.
func (r *Request) SetTemporary(temporary bool) { r.temporary = SwitchOf(temporary) }

// remembersNot reports whether the browser has the cookie of a temporary session.
func (r *Request) remembersNot() bool {
	_, temporary := r.SignedCookie(r.sessionCookies().remember.Name)
	return temporary
}

// StartSession gives a session to the browser: it sets the session cookies and
// records it as the [Request.NewSession]. That is the last step of a sign-in whose
// session [Sessions.Create] or [OAuthFlow.SignIn] has stored. It also renews the
// cookies when the current session or its user has changed.
func (r *Request) StartSession(ctx context.Context, s *SessionUser) error {
	if r.IsTransient(&s.Session) {
		return nil
	}
	c := r.sessionCookies()
	temporary := r.signInOf(s.Session.Token).Temporary.Or(r.Temporary())
	token := c.token
	token.Value, token.MaxAge = s.Session.Token, r.auth.config.Session.ExpiresIn
	if temporary {
		token.MaxAge = 0
	}
	if err := r.SetSignedCookie(token); err != nil {
		return err
	}
	if temporary {
		marker := c.remember
		marker.Value = "true"
		if err := r.SetSignedCookie(marker); err != nil {
			return err
		}
	} else if r.remembersNot() {
		// It would keep the new session from being extended.
		if err := r.ExpireCookie(c.remember); err != nil {
			return err
		}
	}
	if err := r.cacheSession(ctx, s, temporary); err != nil {
		return err
	}
	r.SetNewSession(s)
	return nil
}

// EndSession deletes the session cookies. It does not touch the store.
func (r *Request) EndSession() error {
	if err := r.expireSession(); err != nil {
		return err
	}
	return r.ExpireCookie(r.sessionCookies().remember)
}

// SuspendSession takes back the session that this request has created, because the
// sign-in needs another step. It deletes the session cookies, but keeps the choice
// whether to remember the user. NewSession is nil from then on, and PendingUser
// returns the user. The session itself has to be deleted by the caller.
func (r *Request) SuspendSession() error {
	if r.fresh != nil {
		r.pending, r.fresh = r.fresh.User.ID, nil
	}
	return r.expireSession()
}

func (r *Request) expireSession() error {
	c := r.sessionCookies()
	errs := []error{r.ExpireCookie(c.token), r.ExpireCookie(c.data)}
	if r.auth.config.Account.StoreInCookie {
		errs = append(errs, r.expireAccountCookie())
	}
	if r.auth.config.Account.StoreStateInCookie {
		errs = append(errs, r.ExpireCookie(c.state))
	}
	return errors.Join(append(errs, r.setCookies(c.data.ExpireChunks(r.jar)))...)
}

// CachedSession is the content of the session cookie cache.
type CachedSession struct {
	Session   Session   `json:"session"`
	User      User      `json:"user"`
	UpdatedAt int64     `json:"updatedAt"`
	Version   string    `json:"version,omitzero"`
	ExpiresAt time.Time `json:"-"`
}

// valid reports whether the members that every version writes are there.
func (c *CachedSession) valid() bool {
	return c.Session.ID != "" && c.Session.Token != "" && c.Session.UserID != "" && !c.Session.ExpiresAt.IsZero() && c.User.ID != "" && c.UpdatedAt != 0
}

const (
	defaultCacheVersion = "1"
	// Lifetimes of the content if the cookie itself has none.
	compactCacheTTL = time.Minute
	tokenCacheTTL   = 5 * time.Minute
)

// CacheSession updates the cookie cache after the session or its user has
// changed. It does nothing if the cache is off.
func (r *Request) CacheSession(ctx context.Context, s *SessionUser) error {
	return r.cacheSession(ctx, s, r.Temporary())
}

func (r *Request) cacheSession(ctx context.Context, s *SessionUser, temporary bool) error {
	a := r.auth
	if !a.config.Session.CookieCache.Enabled || r.IsTransient(&s.Session) {
		return nil
	}
	c := r.sessionCookies().data
	if temporary {
		c.MaxAge = 0
	}
	var err error
	if c.Value, err = a.sealSession(ctx, s, c.MaxAge); err != nil {
		return err
	}
	if err := r.setSplit("session", c); err != nil {
		return err
	}
	return r.syncAccountCookie(s.User.ID)
}

// setSplit sets a cookie of any size. One that is too large is left out, since
// it only holds a copy.
func (r *Request) setSplit(what string, c cookie.Cookie) error {
	cookies, err := c.Split(r.jar)
	if errors.Is(err, cookie.ErrTooLarge) {
		r.auth.log.Warn("the "+what+" cookie is too large even after splitting it and was not set; store less data in it", "size", len(c.Value))
	} else if err != nil {
		return err
	}
	return r.setCookies(cookies)
}

// renewCachedSession extends a session that only lives in cookies.
func (r *Request) renewCachedSession(ctx context.Context, s *SessionUser, temporary bool) error {
	if err := r.cacheSession(ctx, s, false); err != nil {
		return err
	}
	token := r.sessionCookies().token
	token.Value, token.MaxAge = s.Session.Token, r.auth.config.Session.ExpiresIn
	if temporary {
		token.MaxAge = 0
	}
	return r.SetSignedCookie(token)
}

func (a *Auth) cacheVersion(ctx context.Context, s *SessionUser) (string, error) {
	c := &a.config.Session.CookieCache
	if c.VersionFunc != nil {
		return c.VersionFunc(ctx, s)
	}
	return cmp.Or(c.Version, defaultCacheVersion), nil
}

// sealSession encodes a session for the cookie cache. A ttl of 0 belongs to a
// cookie that ends with the browser.
func (a *Auth) sealSession(ctx context.Context, s *SessionUser, ttl time.Duration) (string, error) {
	version, err := a.cacheVersion(ctx, s)
	if err != nil {
		return "", err
	}
	p := &CachedSession{
		Session: a.PublicSession(&s.Session).Session, User: a.PublicUser(&s.User).User,
		UpdatedAt: time.Now().UnixMilli(), Version: version,
	}
	strategy := a.config.Session.CookieCache.Strategy
	if strategy == CacheJWT && a.cacheSigner != nil {
		return a.cacheSigner.Sign(ctx, p, cmp.Or(ttl, tokenCacheTTL))
	}
	raw, err := jsonx.Marshal(p)
	if err != nil {
		return "", err
	}
	switch strategy {
	case CacheJWE:
		return a.sessionSealer.Seal(jsontext.Value(raw), cmp.Or(ttl, tokenCacheTTL))
	case CacheJWT:
		return jose.SignFor(a.cacheKey, jsontext.Value(raw), cmp.Or(ttl, tokenCacheTTL))
	}
	if a.jsonColumns {
		// The signature covers the text after a round trip through JavaScript,
		// which reorders members with numeric names.
		if raw, err = jsonx.Normalize(raw); err != nil {
			return "", err
		}
	}
	return cookie.SealCompact(a.keys, jsontext.Value(raw), time.Now().Add(cmp.Or(ttl, compactCacheTTL)))
}

// cacheClaims is a cached session in a token.
type cacheClaims struct {
	CachedSession
	Expiry jose.NumericDate `json:"exp"`
}

// openCachedSession returns nil for a value that is not valid. It may have
// expired.
func (a *Auth) openCachedSession(ctx context.Context, value string) (*CachedSession, error) {
	var p *CachedSession
	strategy := a.config.Session.CookieCache.Strategy
	if strategy == CacheJWT && a.cacheSigner != nil {
		var err error
		if p, err = a.cacheSigner.Verify(ctx, value); err != nil {
			return nil, err
		}
	} else {
		p = openWithSecret(ctx, value, strategy, a.keys, a.cacheKey, a.sessionSealer)
	}
	if p == nil {
		return nil, nil
	}
	if !p.valid() {
		a.log.WarnContext(ctx, "the session cookie cache is signed but incomplete and was ignored")
		return nil, nil
	}
	p.Session.Extra.Restore(a.sessionColumns)
	p.User.Extra.Restore(a.Users.columns)
	p.Session.Extra = visible(a.sessionColumns, p.Session.Extra)
	p.User.Extra = visible(a.Users.columns, p.User.Extra)
	return p, nil
}

// current returns the session in c, or nil if it has expired or belongs to
// another version.
func (a *Auth) current(ctx context.Context, c *CachedSession) (*SessionUser, error) {
	t := time.Now()
	if c.ExpiresAt.Before(t) || c.Session.ExpiresAt.Before(t) {
		return nil, nil
	}
	s := &SessionUser{c.Session, c.User}
	want, err := a.cacheVersion(ctx, s)
	if err != nil || cmp.Or(c.Version, defaultCacheVersion) != want {
		return nil, err
	}
	return s, nil
}

// accountCookie is the content of the account cookie: an account with its
// tokens, which Account keeps out of JSON.
type accountCookie struct {
	Account
	AccessToken           *string    `json:"accessToken"`
	RefreshToken          *string    `json:"refreshToken"`
	IDToken               *string    `json:"idToken"`
	AccessTokenExpiresAt  *time.Time `json:"accessTokenExpiresAt"`
	RefreshTokenExpiresAt *time.Time `json:"refreshTokenExpiresAt"`
	Password              *string    `json:"password"`
}

// SetAccountCookie keeps the account of the current session in an encrypted
// cookie. It does nothing unless AccountConfig.StoreInCookie is set.
func (f OAuthFlow) SetAccountCookie(acc *Account) error {
	r := f.r
	if !r.auth.config.Account.StoreInCookie {
		return nil
	}
	raw, err := jsonx.Marshal(&accountCookie{*acc, acc.AccessToken, acc.RefreshToken, acc.IDToken, acc.AccessTokenExpiresAt, acc.RefreshTokenExpiresAt, nil})
	if err != nil {
		return err
	}
	if !r.auth.hasDatabase {
		// Without a database there are no columns, and what has no value is absent.
		var members map[string]any
		if err := jsonx.Unmarshal(raw, &members); err != nil {
			return err
		}
		maps.DeleteFunc(members, func(_ string, v any) bool { return v == nil })
		if raw, err = jsonx.Marshal(members); err != nil {
			return err
		}
	}
	c := r.sessionCookies().account
	if c.Value, err = r.auth.accountSealer.Seal(jsontext.Value(raw), cmp.Or(c.MaxAge, tokenCacheTTL)); err != nil {
		return err
	}
	return r.setSplit("account", c)
}

// AccountCookie returns the account that [OAuthFlow.SetAccountCookie] stored, or
// nil if there is none. The caller checks that it belongs to the user.
func (f OAuthFlow) AccountCookie() *Account {
	r := f.r
	value := r.jar.GetChunked(r.sessionCookies().account.Name)
	if value == "" {
		return nil
	}
	t, err := r.auth.accountSealer.Open[accountCookie](value)
	if err != nil {
		return nil
	}
	c := &t.Claims
	acc := &c.Account
	acc.AccessToken, acc.RefreshToken, acc.IDToken = c.AccessToken, c.RefreshToken, c.IDToken
	acc.AccessTokenExpiresAt, acc.RefreshTokenExpiresAt = c.AccessTokenExpiresAt, c.RefreshTokenExpiresAt
	columns := r.auth.Accounts.columns
	acc.Extra.Restore(columns)
	for name := range acc.Extra { // iat, exp and jti of the token
		if !slices.ContainsFunc(columns, func(c *db.Column) bool { return c.Name == name }) {
			delete(acc.Extra, name)
		}
	}
	return acc
}

func (r *Request) expireAccountCookie() error {
	c := r.sessionCookies().account
	return errors.Join(r.ExpireCookie(c), r.setCookies(c.ExpireChunks(r.jar)))
}

// syncAccountCookie renews the account cookie together with the cached session.
// One that belongs to somebody else goes, unless there is no database that
// could tell. One that this response has set already is newer than the
// request's.
func (r *Request) syncAccountCookie(userID string) error {
	if !r.auth.config.Account.StoreInCookie || cookie.Pending(r.response, r.sessionCookies().account.Name) {
		return nil
	}
	acc := r.OAuth().AccountCookie()
	if acc == nil {
		return nil
	}
	if r.auth.hasDatabase && acc.UserID != userID {
		return r.expireAccountCookie()
	}
	return r.OAuth().SetAccountCookie(acc)
}
