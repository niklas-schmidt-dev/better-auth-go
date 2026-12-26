package jwt

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

func (p *Plugin) useForSessionCache(reg *betterauth.Registry) error {
	cache := &reg.Config().Session.CookieCache
	if cache.Strategy != betterauth.CacheJWT {
		return errors.New("SignSessionCache needs Session.CookieCache.Strategy to be betterauth.CacheJWT")
	}
	if p.config.Signer != nil {
		return errors.New("SignSessionCache needs stored keys and does not work with a Signer")
	}
	if grace := p.config.Keys.GracePeriod; cache.ExpiresIn > grace {
		p.Auth().Logger().Warn("Session.CookieCache.ExpiresIn is longer than Keys.GracePeriod of the jwt plugin, so a cached session may outlive the key that verifies it", "maxAge", cache.ExpiresIn, "gracePeriod", grace)
	}
	reg.CookieCacheSigner(sessionCache{p})
	return nil
}

// sessionCache implements betterauth.CookieCacheSigner.
type sessionCache struct{ p *Plugin }

// cacheToken is what betterauth.VerifySessionToken reads.
type cacheToken struct {
	betterauth.CachedSession
	jose.Claims
	SessionID string `json:"sid"`
}

func (c sessionCache) issuer(ctx context.Context) string {
	base := c.p.Auth().BaseURL()
	if base != "" {
		base = c.p.origin(ctx)
	} else if r, ok := betterauth.RequestFrom(ctx); ok {
		base = r.BaseURL()
		if c.p.Auth().Config().DynamicBaseURL == nil {
			base = c.p.origin(ctx)
		}
	}
	return cmp.Or(base, betterauth.SessionCacheAudience)
}

func (c sessionCache) Sign(ctx context.Context, s *betterauth.CachedSession, ttl time.Duration) (string, error) {
	key, err := c.p.keys.signing(ctx, KeySelector{})
	if err != nil {
		return "", err
	}
	now := time.Now()
	payload, err := jsonx.Marshal(&cacheToken{
		CachedSession: *s,
		SessionID:     s.Session.Token,
		Claims: jose.Claims{
			Issuer: c.issuer(ctx), Audience: jose.Audience{betterauth.SessionCacheAudience}, Subject: s.User.ID,
			IssuedAt: jose.At(now), ExpiresAt: jose.At(now.Add(ttl)),
		},
	})
	if err != nil {
		return "", err
	}
	return jose.Sign(key, jose.Header{Type: betterauth.SessionCacheTokenType}, jsontext.Value(payload))
}

func (c sessionCache) Verify(ctx context.Context, token string) (*betterauth.CachedSession, error) {
	s, err := betterauth.VerifySessionToken(ctx, token, c.p.StoredKeys(), jose.Expect{
		Type: betterauth.SessionCacheTokenType, Audiences: []string{betterauth.SessionCacheAudience},
		Issuers: []string{c.issuer(ctx)}, Leeway: 15 * time.Second,
	})
	if err != nil {
		// The session itself is in the store, so nothing is lost.
		c.p.Auth().Logger().DebugContext(ctx, "a cached session was refused", "error", err)
		return nil, nil
	}
	return s, nil
}
