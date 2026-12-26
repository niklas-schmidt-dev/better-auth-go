package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

// idTokenLeeway is the clock skew allowed on exp, nbf and iat.
const idTokenLeeway = 30 * time.Second

// ErrIDTokenNotSupported is returned for providers that accept no directly
// posted ID tokens.
var ErrIDTokenNotSupported = errors.New("oauth: provider does not support ID token sign-in")

// IDTokenRules say what an ID token of a provider has to look like. Every token
// needs the claims iss, sub, aud, exp and iat.
type IDTokenRules struct {
	// Keys verify the signature.
	Keys jose.KeySource
	// Issuers are the accepted iss values. Leave it empty only when Check
	// verifies the issuer.
	Issuers []string
	// Audiences are the accepted client ids. Without one every token fails.
	Audiences []string
	// Algorithms are the ones the provider signs with. When empty, the key
	// decides.
	Algorithms []jose.Algorithm
	// MaxAge limits the time since the token was issued, if set.
	MaxAge time.Duration
	// HashedNonce also accepts a nonce claim holding the hex SHA-256 of the
	// expected nonce.
	HashedNonce bool
	// Check validates further claims once everything else is valid.
	Check func(claims map[string]any) error
}

// Verify checks a token and returns its claims. The nonce is compared unless it
// is empty.
func (r *IDTokenRules) Verify(ctx context.Context, token, nonce string) (map[string]any, error) {
	if !slices.ContainsFunc(r.Audiences, func(s string) bool { return s != "" }) {
		return nil, errors.New("oauth: ID token audience is not configured")
	}
	expect := jose.Expect{
		Audiences: r.Audiences,
		Required:  []string{"iss", "sub", "aud", "exp", "iat"},
		MaxAge:    r.MaxAge,
		Leeway:    idTokenLeeway,
	}
	if len(r.Issuers) > 0 {
		expect.Issuers = r.Issuers
	}
	if len(r.Algorithms) > 0 {
		expect.Algorithms = r.Algorithms
	}
	verified, err := jose.Verify[map[string]any](ctx, token, r.Keys, expect)
	if err != nil {
		return nil, fmt.Errorf("oauth: ID token: %w", err)
	}
	if nonce != "" && !r.nonceMatches(verified.Claims["nonce"], nonce) {
		return nil, errors.New("oauth: ID token nonce does not match")
	}
	if r.Check != nil {
		if err := r.Check(verified.Claims); err != nil {
			return nil, fmt.Errorf("oauth: ID token claims were rejected: %w", err)
		}
	}
	return verified.Claims, nil
}

func (r *IDTokenRules) nonceMatches(claim any, nonce string) bool {
	got, ok := claim.(string)
	if !ok {
		return false
	}
	if equal(got, nonce) {
		return true
	}
	if !r.HashedNonce {
		return false
	}
	sum := sha256.Sum256([]byte(nonce))
	return equal(got, hex.EncodeToString(sum[:]))
}

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// SupportsIDToken reports whether users can sign in at p with a directly posted
// ID token.
func SupportsIDToken(p Provider) bool {
	_, ok := p.(IDTokenVerifier)
	return ok && !p.Policy().DisableIDTokenSignIn
}

// VerifyIDToken checks a directly posted ID token with the provider it claims to
// come from. A provider that cannot verify ID tokens rejects all of them.
func VerifyIDToken(ctx context.Context, p Provider, token, nonce string) error {
	if !SupportsIDToken(p) {
		return ErrIDTokenNotSupported
	}
	return p.(IDTokenVerifier).VerifyIDToken(ctx, token, nonce)
}
