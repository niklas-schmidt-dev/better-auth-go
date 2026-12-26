package betterauth

import (
	"cmp"
	"context"
	"errors"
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
// valid there until its cached copy expires, also if it was revoked.
//
//	reader := betterauth.SessionReader{Secret: os.Getenv("BETTER_AUTH_SECRET"), Secure: true}
//	s, err := reader.Read(req)
//
// The fields must match the configuration of the server.
type SessionReader struct {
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

// Read returns the cached session of a request, or nil if there is no valid one.
// An error means that the reader is not configured correctly or that VersionFunc
// failed.
//
// Additional columns have the types of JSON values: times are strings and
// numbers float64.
func (r *SessionReader) Read(req *http.Request) (*CachedSession, error) {
	ctx := req.Context()
	name := cmp.Or(r.Prefix, "better-auth") + "." + cmp.Or(r.Name, "session_data")
	if r.Secure {
		name = cookie.SecurePrefix + name
	}
	value := cookie.FromHeader(req.Header).GetChunked(name)
	if value == "" {
		return nil, nil
	}
	var p *CachedSession
	if r.Strategy == CacheJWT && r.Keys != nil {
		p = r.verify(ctx, value)
	} else {
		if r.Secret == "" {
			return nil, errors.New("betterauth: SessionReader needs the Secret of the server")
		}
		keys, err := secret.New(r.Secret)
		if err != nil {
			return nil, err
		}
		p = openWithSecret(ctx, value, r.Strategy, keys, jose.SecretKey(keys), nil)
	}
	t := time.Now()
	if p == nil || !p.valid() || p.ExpiresAt.Before(t) || p.Session.ExpiresAt.Before(t) {
		return nil, nil
	}
	want := r.Version
	if r.VersionFunc != nil {
		var err error
		if want, err = r.VersionFunc(ctx, &SessionUser{p.Session, p.User}); err != nil {
			return nil, err
		}
	}
	if want != "" && cmp.Or(p.Version, defaultCacheVersion) != want {
		return nil, nil
	}
	return p, nil
}

func (r *SessionReader) verify(ctx context.Context, value string) *CachedSession {
	want := jose.Expect{Type: SessionCacheTokenType, Audiences: []string{cmp.Or(r.Audience, SessionCacheAudience)}, Leeway: 15 * time.Second}
	if r.Issuer != "" {
		want.Issuers = []string{r.Issuer}
	}
	p, err := VerifySessionToken(ctx, value, r.Keys, want)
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
// secret. It returns nil if that fails. The sealer may be nil.
func openWithSecret(ctx context.Context, value string, strategy CacheStrategy, keys *secret.Keyring, key *jose.Key, sealer *jose.Sealer) *CachedSession {
	var claims cacheClaims
	switch strategy {
	case CacheJWT:
		t, err := jose.Verify[cacheClaims](ctx, value, key, jose.Expect{})
		if err != nil {
			return nil
		}
		claims = t.Claims
	case CacheJWE:
		if sealer == nil {
			sealer = jose.NewSealer(keys, sessionSealSalt)
		}
		t, err := sealer.Open[cacheClaims](value)
		if err != nil {
			return nil
		}
		claims = t.Claims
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
