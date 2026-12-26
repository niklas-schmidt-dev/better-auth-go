package twofactor

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/otp"
)

// SendOTPInput is the input of [API.SendOTP]. The body may be missing.
type SendOTPInput struct {
	_ struct{} `check:"optional"`
	// TrustDevice has no effect here. It belongs to the verification.
	TrustInput
}

func codeFor(key string) string { return "2fa-otp-" + key }

func (p *Plugin) sendOTP(ctx context.Context, r *betterauth.Request, _ *SendOTPInput) (betterauth.StatusResult, error) {
	send := p.config.OTP.Send
	if send == nil {
		return betterauth.StatusResult{}, ErrOTPNotConfigured.WithStatus(http.StatusBadRequest).WithMessage("otp isn't configured")
	}
	v, err := p.identify(ctx, r)
	if err != nil {
		return betterauth.StatusResult{}, err
	}
	m := Message{User: v.user, Code: otp.Digits(p.config.OTP.Digits)}
	err = p.codes.Store(ctx, codeFor(v.key()), m.Code)
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return betterauth.StatusResult{}, betterauth.ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
	}
	if err != nil {
		return betterauth.StatusResult{}, err
	}
	p.Auth().Background(ctx, "two-factor code", func(ctx context.Context) error { return send(ctx, m) })
	return betterauth.StatusResult{Status: true}, nil
}

func (p *Plugin) verifyOTP(ctx context.Context, r *betterauth.Request, in *VerifyInput) (VerifyResult, error) {
	v, err := p.identify(ctx, r)
	if err != nil {
		return VerifyResult{}, err
	}
	var f *Factor // what counts wrong guesses, or nil
	if v.signingIn() {
		if f, err = p.factor(ctx, v.user.ID); f == nil && err == nil {
			f, err = p.counter(ctx, v.user.ID)
		}
		if err != nil {
			return VerifyResult{}, err
		}
	}
	if f != nil {
		if err := p.checkLock(ctx, f); err != nil {
			return VerifyResult{}, err
		}
	}
	switch err := p.codes.Spend(ctx, codeFor(v.key()), in.Code); {
	case errors.Is(err, otp.ErrNotFound), errors.Is(err, otp.ErrExpired), errors.Is(err, otp.ErrTaken):
		return VerifyResult{}, ErrCodeExpired.WithStatus(http.StatusBadRequest)
	case errors.Is(err, otp.ErrTooManyAttempts):
		return VerifyResult{}, ErrTooManyAttempts.WithStatus(http.StatusBadRequest)
	case errors.Is(err, otp.ErrWrong):
		if v.signingIn() {
			if err := p.countFailure(ctx, v.user.ID, f); err != nil {
				return VerifyResult{}, err
			}
		}
		return VerifyResult{}, ErrInvalidCode.WithStatus(http.StatusUnauthorized)
	case err != nil:
		return VerifyResult{}, err
	}
	if f != nil {
		if err := p.unlock(ctx, f); err != nil {
			return VerifyResult{}, err
		}
	}
	if Enabled(v.user) {
		return v.finish(ctx, in.TrustDevice)
	}
	if v.signingIn() { // turned off since the sign-in began
		return VerifyResult{}, betterauth.ErrFailedToCreateSession.WithStatus(http.StatusBadRequest)
	}
	s, err := p.setEnabled(ctx, r, &betterauth.SessionUser{Session: *v.session, User: *v.user}, true, nil)
	if err != nil {
		return VerifyResult{}, err
	}
	return VerifyResult{Token: s.Session.Token, User: p.Auth().PublicUser(&s.User)}, nil
}
