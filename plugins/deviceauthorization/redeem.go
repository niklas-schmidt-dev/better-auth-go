package deviceauthorization

import (
	"context"
	"errors"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Redemption is an approved code that a device exchanges for tokens. It comes from
// [Plugin.PrepareRedemption].
type Redemption struct {
	Code DeviceCode
	User *betterauth.User

	plugin *Plugin
	owned  db.Query
}

// PrepareRedemption applies the rules of RFC 8628 to a poll. Every issuer of tokens
// has to go through it, and then:
//
//   - check whatever else can refuse the request, since the code stays usable until
//   - [Redemption.Claim] uses it up,
//   - issue the tokens.
//
// authorize checks that the code belongs to the client that asks, before the client
// learns anything about the state of the code. It returns a condition on the row that
// has to hold when the code is used up as well, such as db.Eq("clientId", id).
//
// Refusals are errors in the format of OAuth, such as authorization_pending and
// slow_down.
func (p *Plugin) PrepareRedemption(ctx context.Context, deviceCode string, authorize func(ctx context.Context, code *DeviceCode) (db.Query, error)) (*Redemption, error) {
	conn := p.Auth().DB()
	code, err := conn.First[DeviceCode](ctx, db.Eq("deviceCode", deviceCode))
	if errors.Is(err, db.ErrNotFound) {
		return nil, badRequest("invalid_grant", ErrInvalidDeviceCode)
	}
	if err != nil {
		return nil, err
	}
	owned, err := authorize(ctx, code)
	if err != nil {
		return nil, err
	}
	now, byID := js.Now(), db.Eq("id", code.ID)
	// Waiting does not help an expired code, so this comes before slow_down.
	if code.ExpiresAt.Before(now) {
		if _, err := conn.Delete[DeviceCode](ctx, byID); err != nil {
			return nil, err
		}
		return nil, badRequest("expired_token", ErrExpiredDeviceCode)
	}
	if code.LastPolledAt != nil && code.PollingInterval != nil && now.Sub(*code.LastPolledAt).Milliseconds() < *code.PollingInterval {
		return nil, badRequest("slow_down", ErrPollingTooFrequently)
	}
	_, err = conn.Update[DeviceCode](ctx, db.Patch{"lastPolledAt": now}, byID)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return nil, err
	}

	switch {
	case code.Status == Pending:
		return nil, badRequest("authorization_pending", ErrAuthorizationPending)
	case code.Status == Denied:
		if _, err := conn.Delete[DeviceCode](ctx, byID); err != nil {
			return nil, err
		}
		return nil, badRequest("access_denied", ErrAccessDenied)
	case code.Status != Approved || !code.claimed():
		return nil, serverError(ErrInvalidStatus)
	}

	user, err := p.Auth().Users.Get(ctx, *code.UserID)
	if errors.Is(err, db.ErrNotFound) {
		return nil, serverError(betterauth.ErrUserNotFound)
	}
	if err != nil {
		return nil, err
	}
	return &Redemption{Code: *code, User: user, plugin: p, owned: owned}, nil
}

// Claim uses the code up. Of concurrent calls for one code a single one succeeds. The
// error is invalid_grant for the others, and expired_token if the code has expired
// since.
func (rd *Redemption) Claim(ctx context.Context) error {
	now := js.Now()
	taken, err := rd.plugin.Auth().DB().Take[DeviceCode](ctx, db.Eq("id", rd.Code.ID), rd.owned, db.Eq("status", Approved), db.Gt("expiresAt", now))
	switch {
	case errors.Is(err, db.ErrNotFound) && !rd.Code.ExpiresAt.After(now):
		return badRequest("expired_token", ErrExpiredDeviceCode)
	case errors.Is(err, db.ErrNotFound) || err == nil && !taken.ownedBy(rd.User.ID):
		return badRequest("invalid_grant", ErrInvalidDeviceCode)
	case err != nil:
		return err
	}
	rd.Code = *taken
	return nil
}

// TokenInput is a poll of a device.
type TokenInput struct {
	GrantType  string `json:"grant_type" check:"oneof=urn:ietf:params:oauth:grant-type:device_code" doc:"The grant type for device flow"`
	DeviceCode string `json:"device_code" doc:"The device verification code"`
	ClientID   string `json:"client_id" doc:"The client ID of the application"`
}

// TokenResult holds the token of a session, for the bearer plugin.
type TokenResult struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
}

func (p *Plugin) token(ctx context.Context, r *betterauth.Request, in *TokenInput) (TokenResult, error) {
	if err := p.validateClient(ctx, in.ClientID); err != nil {
		return TokenResult{}, err
	}
	rd, err := p.PrepareRedemption(ctx, in.DeviceCode, func(ctx context.Context, code *DeviceCode) (db.Query, error) {
		owned := db.Eq("clientId", in.ClientID)
		if code.ClientID != nil && *code.ClientID != "" && *code.ClientID != in.ClientID {
			return owned, protocolError(http.StatusBadRequest, "invalid_grant", "Client ID mismatch")
		}
		if g := p.config.Grant; g != nil && g.CheckSession != nil {
			return owned, g.CheckSession(ctx, code)
		}
		return owned, nil
	})
	if err != nil {
		return TokenResult{}, err
	}
	if err := rd.Claim(ctx); err != nil {
		return TokenResult{}, err
	}
	s, err := p.Auth().Sessions.Create(ctx, betterauth.SessionParams{UserID: rd.User.ID})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return TokenResult{}, serverError(betterauth.ErrFailedToCreateSession)
	}
	if err != nil {
		return TokenResult{}, err
	}
	// The device keeps the token itself, so there are no cookies.
	r.SetNewSession(&betterauth.SessionUser{Session: *s, User: *rd.User})
	scope := ""
	if rd.Code.Scope != nil {
		scope = *rd.Code.Scope
	}
	return TokenResult{AccessToken: s.Token, TokenType: "Bearer", ExpiresIn: int(time.Until(s.ExpiresAt) / time.Second), Scope: scope}, nil
}
