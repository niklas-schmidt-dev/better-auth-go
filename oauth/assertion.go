package oauth

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

const (
	defaultAssertionLifetime = 2 * time.Minute
	// clientAuthenticationType tells the server that the assertion is only for its
	// issuer (RFC 10070 §4). Some refuse any other audience then.
	clientAuthenticationType = "client-authentication+jwt"
)

// AssertionAudience says whom a client assertion is for. The zero value is the
// issuer if it is known, else the token endpoint.
type AssertionAudience string

const (
	// AudienceIssuer names the issuer of the authorization server, as RFC 10070 and
	// FAPI 2.0 demand. Without a known issuer no assertion is made.
	AudienceIssuer AssertionAudience = "issuer"
	// AudienceTokenEndpoint names the token endpoint, for servers that accept
	// nothing else.
	AudienceTokenEndpoint AssertionAudience = "token_endpoint"
)

// AssertionOptions are the options of [SignedAssertion].
type AssertionOptions struct {
	// Lifetime is two minutes by default.
	Lifetime time.Duration
	Audience AssertionAudience
}

// SignedAssertion returns a [PrivateKeyJWT] that signs a new RFC 7523 JWT with
// key for every request. The key must be a private key of an asymmetric
// algorithm; its id becomes the kid header.
func SignedAssertion(key *jose.Key, o AssertionOptions) (PrivateKeyJWT, error) {
	switch {
	case key == nil:
		return nil, errors.New("oauth: private_key_jwt requires a private key")
	case key.Algorithm().Symmetric():
		return nil, errors.New("oauth: unsupported private_key_jwt signing algorithm: " + string(key.Algorithm()))
	case !key.CanSign():
		return nil, errors.New("oauth: private_key_jwt requires a private key, not a public one")
	}
	switch o.Audience {
	case "", AudienceIssuer, AudienceTokenEndpoint:
	default:
		return nil, fmt.Errorf("oauth: unsupported private_key_jwt audience %q", string(o.Audience))
	}
	if o.Lifetime <= 0 {
		o.Lifetime = defaultAssertionLifetime
	}
	return func(_ context.Context, r AssertionRequest) (string, error) {
		audience := r.Issuer
		switch {
		case o.Audience == AudienceIssuer && r.Issuer == "":
			return "", errors.New("the issuer of the authorization server is not known, which the audience of the assertion has to name")
		case o.Audience == AudienceTokenEndpoint || r.Issuer == "":
			audience = r.TokenURL
		}
		header := jose.Header{Type: "JWT"}
		if audience == r.Issuer {
			header.Type = clientAuthenticationType
		}
		now := time.Now()
		return jose.Sign(key, header, jose.Claims{
			Issuer:    r.ClientID,
			Subject:   r.ClientID,
			Audience:  jose.Audience{audience},
			IssuedAt:  jose.At(now),
			ExpiresAt: jose.At(now.Add(o.Lifetime)),
			ID:        uuid.New().String(),
		})
	}, nil
}
