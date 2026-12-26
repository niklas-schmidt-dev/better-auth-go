package oauthprovider

import (
	"context"
	"errors"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// revoke ends a token (RFC 7009). A token that this server does not find cannot be used
// anyway, so that is a success. The body of the answer is null.
func (p *Plugin) revoke(ctx context.Context, r *betterauth.Request, in *TokenActionInput) (any, error) {
	client, token, err := p.tokenClient(ctx, r, in, pathRevoke, true)
	if err != nil {
		return nil, err
	}
	err = p.revokeToken(ctx, r, client, token, TokenKind(text(in.Hint)))
	if err != nil && !isAnswer(err) {
		p.Auth().Logger().ErrorContext(ctx, "OAuth revocation failed", "error", err)
		err = bare(http.StatusInternalServerError)
	}
	return nil, err
}

func (p *Plugin) revokeToken(ctx context.Context, r *betterauth.Request, client *Client, token string, hint TokenKind) error {
	if db.InTransaction(ctx) {
		return errRunningTx
	}
	t, err := p.findToken(ctx, r, token, hint)
	if t == nil || err != nil {
		return err
	}
	if t.clientID() != client.ClientID {
		if client.Public() {
			return nil // anybody can claim to be this client, and must not learn which tokens exist
		}
		return badRequest(codeInvalidRequest, "client is not authorized to revoke the presented token")
	}
	switch {
	case t.jwt != nil:
		return p.revokeJWT(ctx, r, t.jwt)
	case t.opaque != nil:
		return p.revokeOpaqueToken(ctx, t.opaque)
	}
	return p.revokeRefreshToken(ctx, t.refresh)
}

// revokeJWT marks a JWT access token as revoked. Without Config.RevocableJWTs the
// client gets to know that this is not possible.
func (p *Plugin) revokeJWT(ctx context.Context, r *betterauth.Request, claims Introspection) error {
	if ok, err := p.audienceExists(ctx, audienceOf(claims["aud"]), p.userInfoURL(r)); !ok || err != nil {
		return err // not valid any more
	}
	id := claims.Text("jti")
	exp, ok := claims["exp"].(float64)
	if !p.config.RevocableJWTs || id == "" || !ok {
		return badRequest(codeUnsupportedTokenType, "JWT access tokens are self-contained and cannot be revoked server-side")
	}
	until := time.UnixMilli(int64((exp + 1) * 1000)).UTC() // see revocationEnd
	clientID := claims.Text("azp")
	if err := p.mark(ctx, revokedToken+id, clientID, until); err != nil {
		return err
	}
	p.tokenRevoked(ctx, RevokedToken{Kind: KindAccessToken, ClientID: clientID, TokenID: id, ExpiresAt: until})
	return nil
}

func (p *Plugin) revokeOpaqueToken(ctx context.Context, t *AccessToken) error {
	if _, err := p.Auth().DB().Delete[AccessToken](ctx, db.Eq("id", t.ID)); err != nil {
		return err
	}
	if t.RevokedAt == nil && t.ExpiresAt.After(time.Now()) {
		p.tokenRevoked(ctx, RevokedToken{Kind: KindAccessToken, ClientID: t.ClientID, ExpiresAt: t.ExpiresAt})
	}
	return nil
}

// revokeRefreshToken ends the grant of a refresh token.
func (p *Plugin) revokeRefreshToken(ctx context.Context, t *RefreshToken) error {
	if t.RevokedAt != nil {
		// Only one that was rotated is used a second time. Others were revoked before,
		// or have ended with their session.
		return p.endGrant(ctx, t, t.RotatedAt != nil)
	}
	id := text(t.GrantID)
	if id != "" {
		// First, so that a failure leaves the token as it is and the client can try again.
		if err := p.mark(ctx, revokedGrant+id, t.ClientID, p.revocationEnd()); err != nil {
			return err
		}
	}
	conn := p.Auth().DB()
	_, err := conn.Update[RefreshToken](ctx, db.Patch{"revoked": seconds()}, db.Eq("id", t.ID), db.Eq("revoked", nil))
	if errors.Is(err, db.ErrNotFound) {
		// It was rotated in the meantime, so its successor has to go as well. The rotation
		// gives a token of an older version its grant id.
		if id == "" {
			switch latest, err := conn.First[RefreshToken](ctx, db.Eq("id", t.ID)); {
			case err == nil:
				t = latest
			case !errors.Is(err, db.ErrNotFound):
				return err
			}
		}
		return p.endGrant(ctx, t, false)
	}
	if err != nil {
		return err
	}
	access := db.Eq("refreshId", t.ID)
	if id != "" {
		access = db.Eq("grantId", id) // also those of the tokens that were replaced
	}
	if err := p.deleteTokens(ctx, selection{access: []db.Query{access}}); err != nil {
		return err
	}
	p.tokenRevoked(ctx, RevokedToken{Kind: KindRefreshToken, ClientID: t.ClientID, UserID: t.UserID, GrantID: id})
	return nil
}
