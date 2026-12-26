package passkey

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// VerifyAuthenticationInput is the input of [API.VerifyAuthentication].
type VerifyAuthenticationInput struct {
	// Response is the credential in its JSON form.
	Response map[string]any `json:"response"`
}

func (p *Plugin) verifyAuthentication(ctx context.Context, r *betterauth.Request, in *VerifyAuthenticationInput) (betterauth.GetSessionResult, error) {
	failed := ErrAuthenticationFailed.WithStatus(http.StatusBadRequest)
	origins, err := p.origins(r, reportedOrigin(in.Response))
	if err != nil {
		return betterauth.GetSessionResult{}, err
	}
	if len(origins) == 0 {
		return betterauth.GetSessionResult{}, failed
	}
	c, err := p.take(ctx, r, authenticating)
	if err != nil {
		return betterauth.GetSessionResult{}, err
	}
	id, _ := in.Response["id"].(string)
	pk, err := p.Auth().DB().First[Passkey](ctx, db.Eq("credentialID", id))
	if errors.Is(err, db.ErrNotFound) {
		return betterauth.GetSessionResult{}, ErrNotFound.WithStatus(http.StatusUnauthorized)
	}
	if err != nil {
		return betterauth.GetSessionResult{}, err
	}

	s, err := p.signIn(ctx, r, in.Response, pk, p.expectation(r, c, origins))
	if errors.Is(err, errSignature) {
		return betterauth.GetSessionResult{}, ErrAuthenticationFailed.WithStatus(http.StatusUnauthorized)
	}
	if _, public := errors.AsType[*betterauth.Error](err); err != nil && !public {
		p.Auth().Logger().ErrorContext(ctx, "failed to verify a passkey", "error", err)
		return betterauth.GetSessionResult{}, failed.Because(err)
	}
	if err != nil {
		return betterauth.GetSessionResult{}, err
	}
	return p.Auth().PublicSessionUser(s), nil
}

func (p *Plugin) signIn(ctx context.Context, r *betterauth.Request, response map[string]any, pk *Passkey, want *expectation) (*betterauth.SessionUser, error) {
	data, err := checkAuthentication(response, want, pk)
	if err != nil {
		return nil, err
	}
	if after := p.config.Authentication.AfterVerify; after != nil {
		if err := after(ctx, VerifiedAuthentication{Passkey: *pk, Counter: data.Counter, UserVerified: data.Flags.HasUserVerified(), Response: response}); err != nil {
			return nil, err
		}
	}
	// The condition makes the counter grow also if a passkey and its clone sign at
	// the same time, and finds a passkey that was deleted in the meantime.
	smaller := db.Lt("counter", int64(data.Counter))
	if data.Counter == 0 {
		smaller = db.Eq("counter", 0)
	}
	if _, err := p.Auth().DB().Update[Passkey](ctx, db.Patch{"counter": int64(data.Counter)}, db.Eq("id", pk.ID), smaller); err != nil {
		return nil, err
	}
	u, err := p.Auth().Users.Get(ctx, pk.UserID)
	if errors.Is(err, db.ErrNotFound) {
		return nil, betterauth.StatusError(http.StatusInternalServerError, "User not found")
	}
	if err != nil {
		return nil, err
	}
	s, err := p.newSession(ctx, u, betterauth.MethodPasskey)
	if err != nil {
		return nil, err
	}
	return s, r.StartSession(ctx, s)
}
