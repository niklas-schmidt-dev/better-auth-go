package oauthprovider

import (
	"context"
	"errors"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

// ownToken is a token that this server has issued. One of the fields is set.
type ownToken struct {
	// jwt are the claims of a JWT access token. Its signature, issuer and type are
	// verified, and it was not revoked. Its audience and client are not checked.
	jwt     Introspection
	opaque  *AccessToken
	refresh *RefreshToken
}

// clientID returns the client that the token was issued to.
func (t *ownToken) clientID() string {
	switch {
	case t.jwt != nil:
		return t.jwt.Text("azp")
	case t.opaque != nil:
		return t.opaque.ClientID
	}
	return t.refresh.ClientID
}

// findToken looks for a token of any kind. The hint only says where to begin (RFC 7009
// §2.1). It returns nil for a token that is unknown, forged, or a JWT that is no longer
// valid.
func (p *Plugin) findToken(ctx context.Context, r *betterauth.Request, token string, hint TokenKind) (*ownToken, error) {
	refresh := func() (*ownToken, error) {
		t, err := p.findRefreshToken(ctx, token)
		if t == nil || err != nil {
			return nil, err
		}
		return &ownToken{refresh: t}, nil
	}
	if hint == KindRefreshToken {
		if t, err := refresh(); t != nil || err != nil {
			return t, err
		}
		return p.findAccessToken(ctx, r, token)
	}
	t, err := p.identifyAccessToken(ctx, r, token)
	switch {
	case errors.Is(err, errInactive):
		return nil, nil
	case t != nil || err != nil:
		return t, err
	}
	return refresh()
}

// findAccessToken is findToken for access tokens only.
func (p *Plugin) findAccessToken(ctx context.Context, r *betterauth.Request, token string) (*ownToken, error) {
	t, err := p.identifyAccessToken(ctx, r, token)
	if errors.Is(err, errInactive) {
		return nil, nil
	}
	return t, err
}

// errInactive stands for a JWT access token of this server that is not valid any more.
// It cannot be a token of another kind.
var errInactive = errors.New("oauthprovider: the access token is not valid any more")

func (p *Plugin) identifyAccessToken(ctx context.Context, r *betterauth.Request, token string) (*ownToken, error) {
	claims, err := p.verifyJWT(ctx, r, token)
	if err != nil {
		return nil, err
	}
	if claims != nil {
		revoked, err := p.revokedJWT(ctx, claims)
		if err == nil && revoked {
			err = errInactive
		}
		if err != nil {
			return nil, err
		}
		return &ownToken{jwt: claims}, nil
	}
	t, err := p.findOpaqueToken(ctx, token)
	if t == nil || err != nil {
		return nil, err
	}
	return &ownToken{opaque: t}, nil
}

// verifyJWT returns the claims of a JWT access token, or nil if it is anything else.
// Other tokens that the jwt plugin signs with the same keys have no type, or no client
// in azp (RFC 9068 §4).
func (p *Plugin) verifyJWT(ctx context.Context, r *betterauth.Request, token string) (Introspection, error) {
	// Something with more parts, such as an encrypted refresh token, must not wait for
	// the keys.
	if p.config.OpaqueTokens || strings.Count(token, ".") != 2 {
		return nil, nil
	}
	t, err := jose.Verify[map[string]any](ctx, token, p.jwt.PublishedKeys(), jose.Expect{Issuers: p.acceptedIssuers(r), Type: accessTokenType})
	if err != nil {
		wrong, ok := errors.AsType[*jose.ClaimError](err)
		switch {
		case !ok && isInvalidJWT(err), ok && wrong.Claim == "typ":
			return nil, nil
		case !ok:
			return nil, err
		}
		// The claims are checked after the signature, so these are genuine.
		if unverified, err := jose.DecodeUnverified[map[string]any](token); err == nil && Introspection(unverified.Claims).Text("azp") != "" {
			return nil, errInactive
		}
		return nil, nil
	}
	if claims := Introspection(t.Claims); claims.Text("azp") != "" {
		return claims, nil
	}
	return nil, nil
}

// findOpaqueToken returns nil for an unknown token.
func (p *Plugin) findOpaqueToken(ctx context.Context, token string) (*AccessToken, error) {
	plain, ok := strings.CutPrefix(token, p.config.Prefix.AccessToken)
	if !ok {
		return nil, nil
	}
	stored, err := p.StoredToken(ctx, Token{KindAccessToken, plain})
	if err != nil {
		return nil, err
	}
	t, err := p.Auth().DB().First[AccessToken](ctx, db.Eq("token", stored))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return t, err
}
