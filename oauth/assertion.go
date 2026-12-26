package oauth

import (
	"context"
	"errors"
	"time"
	"uuid"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

const defaultAssertionLifetime = 2 * time.Minute

// SignedAssertion returns a [PrivateKeyJWT] that signs a new RFC 7523 JWT with
// key for every token request. A zero lifetime means two minutes. The key must
// be a private key of an asymmetric algorithm; its id becomes the kid header.
func SignedAssertion(key *jose.Key, lifetime time.Duration) (PrivateKeyJWT, error) {
	switch {
	case key == nil:
		return nil, errors.New("oauth: private_key_jwt requires a private key")
	case key.Algorithm().Symmetric():
		return nil, errors.New("oauth: unsupported private_key_jwt signing algorithm: " + string(key.Algorithm()))
	case !key.CanSign():
		return nil, errors.New("oauth: private_key_jwt requires a private key, not a public one")
	}
	if lifetime <= 0 {
		lifetime = defaultAssertionLifetime
	}
	return func(_ context.Context, r AssertionRequest) (string, error) {
		now := time.Now()
		return jose.Sign(key, jose.Header{Type: "JWT"}, jose.Claims{
			Issuer:    r.ClientID,
			Subject:   r.ClientID,
			Audience:  jose.Audience{r.TokenEndpoint},
			IssuedAt:  jose.At(now),
			ExpiresAt: jose.At(now.Add(lifetime)),
			ID:        uuid.New().String(),
		})
	}, nil
}
