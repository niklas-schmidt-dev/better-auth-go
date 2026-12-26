package deviceauthorization

import (
	"context"
	"errors"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Redemption is an attempt to exchange a device code for tokens.
type Redemption struct {
	DeviceCode string
	// Authorize checks that the code belongs to the client that asks, and
	// returns a condition on the row that is checked again when the code is used
	// up, such as db.Eq("clientId", id). It runs before the client learns
	// anything about the state of the code.
	Authorize func(ctx context.Context, code *DeviceCode) (db.Query, error)
	// Prepare checks everything else that can fail. An error leaves an approved
	// code usable. It may be nil.
	Prepare func(ctx context.Context, code *DeviceCode) error
}

// Redeemed is an approved code that has been used up.
type Redeemed struct {
	Code DeviceCode
	User *betterauth.User
}

// Redeem applies the rules of RFC 8628 to a poll and uses an approved code up.
// Every issuer of tokens has to go through it. Of concurrent calls for one code a
// single one succeeds. Issue the tokens after it has returned.
//
// Refusals are errors in the format of OAuth, such as authorization_pending and
// slow_down.
func (p *Plugin) Redeem(ctx context.Context, rd Redemption) (*Redeemed, error) {
	conn := p.Auth().DB()
	code, err := conn.First[DeviceCode](ctx, db.Eq("deviceCode", rd.DeviceCode))
	if errors.Is(err, db.ErrNotFound) {
		return nil, badRequest("invalid_grant", ErrInvalidDeviceCode)
	}
	if err != nil {
		return nil, err
	}
	owned, err := rd.Authorize(ctx, code)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if code.LastPolledAt != nil && code.PollingInterval != nil && now.Sub(*code.LastPolledAt).Milliseconds() < *code.PollingInterval {
		return nil, badRequest("slow_down", ErrPollingTooFrequently)
	}
	byID := db.Eq("id", code.ID)
	_, err = conn.Update[DeviceCode](ctx, db.Patch{"lastPolledAt": now.UTC().Truncate(time.Millisecond)}, byID)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return nil, err
	}

	switch {
	case code.ExpiresAt.Before(now):
		if _, err := conn.Delete[DeviceCode](ctx, byID); err != nil {
			return nil, err
		}
		return nil, badRequest("expired_token", ErrExpiredDeviceCode)
	case code.Status == Pending:
		return nil, badRequest("authorization_pending", ErrAuthorizationPending)
	case code.Status == Denied:
		if _, err := conn.Delete[DeviceCode](ctx, byID); err != nil {
			return nil, err
		}
		return nil, badRequest("access_denied", ErrAccessDenied)
	case code.Status != Approved || code.UserID == nil || *code.UserID == "":
		return nil, serverError(ErrInvalidStatus)
	}

	// Everything that can fail comes before the code is gone.
	if rd.Prepare != nil {
		if err := rd.Prepare(ctx, code); err != nil {
			return nil, err
		}
	}
	user, err := p.Auth().Users.Get(ctx, *code.UserID)
	if errors.Is(err, db.ErrNotFound) {
		return nil, serverError(betterauth.ErrUserNotFound)
	}
	if err != nil {
		return nil, err
	}
	taken, err := conn.Take[DeviceCode](ctx, byID, owned, db.Eq("status", Approved))
	if errors.Is(err, db.ErrNotFound) || err == nil && !taken.ownedBy(user.ID) {
		return nil, badRequest("invalid_grant", ErrInvalidDeviceCode)
	}
	if err != nil {
		return nil, err
	}
	return &Redeemed{Code: *taken, User: user}, nil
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
	res, err := p.Redeem(ctx, Redemption{
		DeviceCode: in.DeviceCode,
		Authorize: func(ctx context.Context, code *DeviceCode) (db.Query, error) {
			owned := db.Eq("clientId", in.ClientID)
			if code.ClientID != nil && *code.ClientID != "" && *code.ClientID != in.ClientID {
				return owned, protocolError(http.StatusBadRequest, "invalid_grant", "Client ID mismatch")
			}
			if g := p.config.Grant; g != nil && g.CheckSession != nil {
				return owned, g.CheckSession(ctx, code)
			}
			return owned, nil
		},
	})
	if err != nil {
		return TokenResult{}, err
	}
	s, err := p.Auth().Sessions.Create(ctx, betterauth.SessionParams{UserID: res.User.ID})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return TokenResult{}, serverError(betterauth.ErrFailedToCreateSession)
	}
	if err != nil {
		return TokenResult{}, err
	}
	// The device keeps the token itself, so there are no cookies.
	r.SetNewSession(&betterauth.SessionUser{Session: *s, User: *res.User})
	scope := ""
	if res.Code.Scope != nil {
		scope = *res.Code.Scope
	}
	return TokenResult{AccessToken: s.Token, TokenType: "Bearer", ExpiresIn: int(time.Until(s.ExpiresAt) / time.Second), Scope: scope}, nil
}
