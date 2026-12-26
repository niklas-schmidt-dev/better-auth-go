package oauthprovider

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// revoke ends a token (RFC 7009). A JWT access token cannot be revoked, which
// the client gets to know instead of a success.
func (p *Plugin) revoke(ctx context.Context, r *betterauth.Request, in *TokenActionInput) (any, error) {
	client, token, err := p.tokenClient(ctx, r, in, pathRevoke, true)
	if err != nil {
		return nil, err
	}
	err = p.revokeToken(ctx, r, in, client.ClientID, token)
	switch {
	case errors.Is(err, errNothingRevoked):
		return nil, nil // the body is null then
	case err == nil:
		return betterauth.None{}, nil
	case !isAnswer(err):
		p.Auth().Logger().ErrorContext(ctx, "OAuth revocation failed", "error", err)
		err = bare(http.StatusInternalServerError)
	}
	return nil, err
}

// errNothingRevoked stands for a token that is not valid any more or belongs to
// another client. The client does not learn which.
var errNothingRevoked = errors.New("oauthprovider: nothing to revoke")

func (p *Plugin) revokeToken(ctx context.Context, r *betterauth.Request, in *TokenActionInput, clientID, token string) error {
	if !in.hinted(KindRefreshToken) {
		found, err := p.revokeAccessToken(ctx, r, clientID, token)
		if found || err != nil {
			return err
		}
		if in.hinted(KindAccessToken) {
			return badRequest(codeInvalidRequest, invalidAccessToken)
		}
	}
	err := p.revokeRefreshToken(ctx, clientID, token)
	if err != nil && isAnswer(err) && !in.hinted(KindRefreshToken) {
		return badRequest(codeInvalidRequest, "token not found")
	}
	return err
}

func (p *Plugin) revokeAccessToken(ctx context.Context, r *betterauth.Request, clientID, token string) (found bool, err error) {
	claims, err := p.jwtAccessToken(ctx, r, token)
	switch {
	case errors.Is(err, errNotJWT):
	case err != nil:
		return false, err
	case claims.Text("azp") == "":
		return true, errNothingRevoked
	default:
		return true, badRequest(codeUnsupportedTokenType, "JWT access tokens are self-contained and cannot be revoked server-side")
	}
	t, err := p.findOpaqueToken(ctx, token)
	if t == nil || err != nil {
		return false, err
	}
	if t.ClientID != clientID {
		return true, errNothingRevoked
	}
	_, err = p.Auth().DB().Delete[AccessToken](ctx, db.Eq("id", t.ID))
	return true, err
}

func (p *Plugin) revokeRefreshToken(ctx context.Context, clientID, token string) error {
	plain, err := p.decodeRefreshToken(ctx, token)
	if err != nil {
		return err
	}
	t, err := p.findRefreshToken(ctx, plain)
	if err != nil {
		return err
	}
	revoked := badRequest(codeInvalidRequest, "refresh token revoked")
	switch {
	case t == nil:
		return badRequest(codeInvalidRequest, "token not found")
	case t.RevokedAt != nil:
		// Only its owner can reuse a token. Another client must not end its own
		// grants with a token it has found.
		if t.ClientID == clientID {
			if err := p.endGrants(ctx, clientID, t.UserID); err != nil {
				return err
			}
		}
		return revoked
	case t.ClientID != clientID:
		return errNothingRevoked
	}
	conn := p.Auth().DB()
	_, err = conn.Update[RefreshToken](ctx, db.Patch{"revoked": seconds()}, db.Eq("id", t.ID), db.Eq("revoked", nil))
	if errors.Is(err, db.ErrNotFound) {
		// It was rotated in the meantime, so its successor has to go as well.
		if err := p.endGrants(ctx, clientID, t.UserID); err != nil {
			return err
		}
		return revoked
	}
	if err != nil {
		return err
	}
	_, err = conn.Delete[AccessToken](ctx, db.Eq("refreshId", t.ID))
	return err
}
