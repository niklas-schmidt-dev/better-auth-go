package betterauth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Header and audience of cached sessions that a [CookieCacheSigner] signs with a
// published key, which tell them from its other tokens.
const (
	SessionCacheTokenType = "better-auth.session-cache+jwt"
	SessionCacheAudience  = "better-auth:session-cache"
)

// SessionReader reads sessions from the cookie cache in a service that does not
// run the server itself, such as a gateway. It asks no store, so a session stays
// valid there until its cached copy expires, also if it was revoked. It is safe
// for concurrent use.
type SessionReader struct {
	config SessionReaderConfig
	name   string // of the cookie
	keys   *secret.Keyring
	key    *jose.Key
	sealer *jose.Sealer
}

// SessionReaderConfig configures a [SessionReader]. It must match the
// configuration of the server.
type SessionReaderConfig struct {
	// Secret is the server's. It is not needed with Keys.
	Secret string
	// Keys verifies CacheJWT cookies that the jwt plugin has signed, usually a
	// jose.RemoteKeySet of the server.
	Keys jose.KeySource
	// Issuer is checked with Keys if it is not empty. Audience defaults to
	// SessionCacheAudience.
	Issuer, Audience string

	Strategy CacheStrategy // default CacheCompact
	// Prefix is CookieConfig.Prefix, and Name replaces the whole name after it
	// if CookieConfig.Customize does.
	Prefix, Name string
	// Secure is set for a server with an https URL.
	Secure bool
	// Version and VersionFunc are those of the CookieCache. Without them any
	// version is accepted.
	Version     string
	VersionFunc func(ctx context.Context, s *SessionUser) (string, error)
}

// NewSessionReader returns a reader for the cookies of a server.
func NewSessionReader(c SessionReaderConfig) (*SessionReader, error) {
	c.Audience = cmp.Or(c.Audience, SessionCacheAudience)
	c.Strategy = cmp.Or(c.Strategy, CacheCompact)
	r := &SessionReader{config: c, name: cmp.Or(c.Prefix, "better-auth") + "." + cmp.Or(c.Name, "session_data")}
	if c.Secure {
		r.name = cookie.SecurePrefix + r.name
	}
	if c.Keys != nil {
		if c.Strategy != CacheJWT {
			return nil, errors.New("betterauth: SessionReaderConfig.Keys are for the strategy CacheJWT")
		}
		return r, nil
	}
	if c.Secret == "" {
		return nil, errors.New("betterauth: a SessionReader needs the Secret of the server")
	}
	var err error
	if r.keys, err = secret.New(c.Secret); err != nil {
		return nil, fmt.Errorf("betterauth: %w", err)
	}
	r.key, r.sealer = jose.SecretKey(r.keys), jose.NewSealer(r.keys, sessionSealSalt)
	return r, nil
}

// Read returns the cached session of a request, or nil if there is no valid one.
// An error means that VersionFunc failed.
//
// Additional columns have the types of JSON values: times are strings and
// numbers float64.
func (r *SessionReader) Read(req *http.Request) (*CachedSession, error) {
	ctx, c := req.Context(), &r.config
	value := cookie.FromHeader(req.Header).GetChunked(r.name)
	if value == "" {
		return nil, nil
	}
	var p *CachedSession
	if c.Keys != nil {
		p = r.verify(ctx, value)
	} else {
		p = openWithSecret(ctx, value, c.Strategy, r.keys, r.key, r.sealer)
	}
	t := time.Now()
	if p == nil || !p.valid() || p.ExpiresAt.Before(t) || p.Session.ExpiresAt.Before(t) {
		return nil, nil
	}
	want := c.Version
	if c.VersionFunc != nil {
		var err error
		if want, err = c.VersionFunc(ctx, &SessionUser{p.Session, p.User}); err != nil {
			return nil, err
		}
	}
	if want != "" && cmp.Or(p.Version, defaultCacheVersion) != want {
		return nil, nil
	}
	return p, nil
}

func (r *SessionReader) verify(ctx context.Context, value string) *CachedSession {
	want := jose.Expect{Type: SessionCacheTokenType, Audiences: []string{r.config.Audience}, Leeway: 15 * time.Second}
	if r.config.Issuer != "" {
		want.Issuers = []string{r.config.Issuer}
	}
	p, err := VerifySessionToken(ctx, value, r.config.Keys, want)
	if err != nil {
		return nil
	}
	return p
}

// VerifySessionToken checks a cached session that a [CookieCacheSigner] has
// signed with a key of its own: signature, claims, and that the token was issued
// for the session it contains. The error says what is wrong with the token.
func VerifySessionToken(ctx context.Context, token string, keys jose.KeySource, want jose.Expect) (*CachedSession, error) {
	header, err := jose.ParseHeader(token)
	if err != nil {
		return nil, err
	}
	if header.KeyID == "" {
		return nil, jose.ErrNoKey
	}
	t, err := jose.Verify[struct {
		cacheClaims
		Issuer    string `json:"iss"`
		Subject   string `json:"sub"`
		SessionID string `json:"sid"`
	}](ctx, token, keys, want)
	if err != nil {
		return nil, err
	}
	c := &t.Claims
	if c.Issuer == "" || c.Subject != c.User.ID || c.SessionID != c.Session.Token || !c.valid() {
		return nil, jose.ErrInvalidClaim
	}
	c.CachedSession.ExpiresAt = c.Expiry.Time
	return &c.CachedSession, nil
}

// openWithSecret opens a cached session that is protected with the server
// secret. It returns nil if that fails.
func openWithSecret(ctx context.Context, value string, strategy CacheStrategy, keys *secret.Keyring, key *jose.Key, sealer *jose.Sealer) *CachedSession {
	var claims *cacheClaims
	switch strategy {
	case CacheJWT:
		t, err := jose.Verify[cacheClaims](ctx, value, key, jose.Expect{})
		if err != nil {
			return nil
		}
		claims = &t.Claims
	case CacheJWE:
		t, err := sealer.Open[cacheClaims](value)
		if err != nil {
			return nil
		}
		claims = &t.Claims
	default:
		p, expires, ok := cookie.OpenCompact[CachedSession](keys, value)
		if !ok {
			return nil
		}
		p.ExpiresAt = expires
		return p
	}
	claims.CachedSession.ExpiresAt = claims.Expiry.Time
	return &claims.CachedSession
}

const sessionSealSalt = "better-auth-session"

// SessionToken returns the signed session token of a request, or "", for a cheap
// check whether the user may be signed in, such as before a redirect to the
// sign-in page. It proves nothing; see [Auth.Session] and [SessionReader].
// The prefix is CookieConfig.Prefix and may be empty.
func SessionToken(req *http.Request, prefix string) string {
	return cookie.FindSession(cookie.FromHeader(req.Header), prefix, "")
}

// CachedSession is [SessionReader.Read] with the configuration of the server.
func (a *Auth) CachedSession(req *http.Request) (*CachedSession, error) {
	value := cookie.FromHeader(req.Header).GetChunked(a.sessionCookies.data.Name)
	if value == "" {
		return nil, nil
	}
	c, err := a.openCachedSession(req.Context(), value)
	if c == nil || err != nil {
		return nil, err
	}
	if s, err := a.current(req.Context(), c); s == nil || err != nil {
		return nil, err
	}
	return c, nil
}
