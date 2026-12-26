package emailotp

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/otp"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// SendCodeInput is the input of [API.SendCode] and [API.CreateCode].
type SendCodeInput struct {
	Email string `json:"email" doc:"Email address to send the OTP"`
	// Purpose cannot be ChangeEmail in SendCode; see [API.RequestEmailChange].
	Purpose Purpose `json:"type" check:"oneof=email-verification sign-in forget-password change-email" doc:"Type of the OTP"`
}

// GetCodeInput is the input of [API.GetCode].
type GetCodeInput struct {
	Email   string  `query:"email" doc:"Email address the OTP was sent to"`
	Purpose Purpose `query:"type" check:"oneof=email-verification sign-in forget-password change-email" doc:"Type of the OTP"`
}

// GetCodeResult is the output of [API.GetCode].
type GetCodeResult struct {
	// Code is nil if there is none that is still valid.
	Code *string `json:"otp" doc:"The stored OTP, or null if not found or expired"`
}

// CheckCodeInput is the input of [API.CheckCode].
type CheckCodeInput struct {
	Email   string  `json:"email" doc:"Email address the OTP was sent to"`
	Purpose Purpose `json:"type" check:"oneof=email-verification sign-in forget-password change-email" doc:"Type of the OTP"`
	Code    string  `json:"otp" doc:"OTP to verify"`
}

// identifier returns the key of a code. For ChangeEmail the subject is not only
// the address, see changeSubject.
func identifier(purpose Purpose, subject string) string { return string(purpose) + "-otp-" + subject }

// parseEmail returns the canonical form of an address.
func parseEmail(email string) (string, error) {
	email = js.ToLower(email)
	if !netx.IsEmail(email) {
		return "", betterauth.ErrInvalidEmail.WithStatus(http.StatusBadRequest)
	}
	return email, nil
}

// newCode generates a code for an address.
func (p *Plugin) newCode(ctx context.Context, email string, purpose Purpose) (string, error) {
	if p.config.GenerateCode != nil {
		if code, err := p.config.GenerateCode(ctx, CodeRequest{Email: email, Purpose: purpose}); code != "" || err != nil {
			return code, err
		}
	}
	return otp.Digits(p.config.Digits), nil
}

// issue stores a new code under the subject. It returns "" if a hook refuses
// that; the code must not be mailed then.
func (p *Plugin) issue(ctx context.Context, email, subject string, purpose Purpose) (string, error) {
	code, err := p.newCode(ctx, email, purpose)
	if err != nil {
		return "", err
	}
	code, err = p.codes.Issue(ctx, identifier(purpose, subject), code)
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return "", nil
	}
	return code, err
}

// resolve returns the code to mail: a new one or, with Config.Reuse, the current
// one.
func (p *Plugin) resolve(ctx context.Context, email string, purpose Purpose) (string, error) {
	if p.config.Reuse {
		if code, err := p.codes.Reuse(ctx, identifier(purpose, email)); code != "" || err != nil {
			return code, err
		}
	}
	return p.issue(ctx, email, email, purpose)
}

// spend uses a code up. check also accepts it, but leaves it for spend.
func (p *Plugin) spend(ctx context.Context, purpose Purpose, subject, code string) error {
	return refusal(p.codes.Spend(ctx, identifier(purpose, subject), code))
}

func (p *Plugin) check(ctx context.Context, purpose Purpose, subject, code string) error {
	err := p.codes.Check(ctx, identifier(purpose, subject), code)
	if errors.Is(err, betterauth.ErrCancelWrite) {
		// The code is gone, so the request it is meant for would fail.
		return betterauth.StatusError(http.StatusInternalServerError, "Unable to complete OTP verification")
	}
	return refusal(err)
}

func refusal(err error) error {
	switch {
	case errors.Is(err, otp.ErrExpired):
		return ErrCodeExpired.WithStatus(http.StatusBadRequest)
	case errors.Is(err, otp.ErrTooManyAttempts):
		return ErrTooManyAttempts.WithStatus(http.StatusForbidden)
	case errors.Is(err, otp.ErrNotFound), errors.Is(err, otp.ErrTaken), errors.Is(err, otp.ErrWrong):
		return ErrInvalidCode.WithStatus(http.StatusBadRequest)
	}
	return err
}

// mail sends a code once the transaction of ctx has committed.
func (p *Plugin) mail(ctx context.Context, m Mail) {
	if p.config.Send == nil {
		p.Auth().Logger().ErrorContext(ctx, "a code was not mailed, set emailotp.Config.Send")
		return
	}
	p.Auth().AfterCommit(ctx, "one-time code mail", func(ctx context.Context) error { return p.config.Send(ctx, m) })
}

// sendTo mails a code to an address. Unless strangers may sign up with it, an
// unknown address gets none, and the caller must not learn that: a code is
// created first in any case, so that both take as long.
func (p *Plugin) sendTo(ctx context.Context, email string, purpose Purpose) error {
	code, err := p.resolve(ctx, email, purpose)
	if err != nil {
		return err
	}
	open := purpose == SignIn && !p.config.DisableSignUp
	to := email
	user, err := p.Auth().Users.ByEmail(ctx, email)
	switch {
	case errors.Is(err, db.ErrNotFound) && !open:
		return p.Auth().Verifications.Delete(ctx, identifier(purpose, email))
	case err == nil:
		// The address on the account may be written differently.
		to = user.Email
	case !errors.Is(err, db.ErrNotFound):
		return err
	}
	if code == "" {
		if open {
			return betterauth.ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
		}
		return nil
	}
	p.mail(ctx, Mail{Email: to, Code: code, Purpose: purpose})
	return nil
}

func (p *Plugin) sendCode(ctx context.Context, _ *betterauth.Request, in *SendCodeInput) (betterauth.SuccessResult, error) {
	none := betterauth.SuccessResult{}
	log := p.Auth().Logger()
	if p.config.Send == nil {
		log.ErrorContext(ctx, "send email verification is not implemented, set emailotp.Config.Send")
		return none, betterauth.StatusError(http.StatusBadRequest, "send email verification is not implemented")
	}
	email, err := parseEmail(in.Email)
	if err != nil {
		return none, err
	}
	if in.Purpose == ChangeEmail {
		log.ErrorContext(ctx, "Use the /email-otp/request-email-change endpoint to send OTP for changing email")
		return none, betterauth.StatusError(http.StatusBadRequest, "Invalid OTP type")
	}
	err = p.sendTo(ctx, email, in.Purpose)
	return betterauth.SuccessResult{Success: err == nil}, err
}

// sendInsteadOfLink is EmailVerification.Send with
// Config.OverrideEmailVerification.
func (p *Plugin) sendInsteadOfLink(ctx context.Context, m betterauth.VerificationMail) error {
	p.Auth().Background(ctx, "email verification code", func(ctx context.Context) error {
		email, err := parseEmail(m.User.Email)
		if err != nil {
			return err
		}
		return p.sendTo(ctx, email, VerifyEmail)
	})
	return nil
}

// sendAfterSignUp mails a code to the address of a successful sign-up. If a hook
// refuses the code the sign-up still succeeds, since the user can ask for
// another one.
func (p *Plugin) sendAfterSignUp(ctx context.Context, r *betterauth.Request) error {
	res, ok := r.Result().(betterauth.SignUpEmailResult)
	if !ok || r.Err() != nil || res.User == nil {
		return nil
	}
	email := res.User.Email
	code, err := p.issue(ctx, email, email, VerifyEmail)
	if err != nil {
		return err
	}
	if code == "" {
		p.Auth().Logger().ErrorContext(ctx, "Email OTP: a verification hook vetoed the sign-up verification code")
		return nil
	}
	p.mail(ctx, Mail{Email: email, Code: code, Purpose: VerifyEmail})
	return nil
}

func (p *Plugin) createCode(ctx context.Context, _ *betterauth.Request, in *SendCodeInput) (string, error) {
	email := js.ToLower(in.Email)
	code, err := p.issue(ctx, email, email, in.Purpose)
	if err == nil && code == "" {
		err = betterauth.ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
	}
	return code, err
}

func (p *Plugin) getCode(ctx context.Context, _ *betterauth.Request, in *GetCodeInput) (GetCodeResult, error) {
	code, err := p.codes.Peek(ctx, identifier(in.Purpose, js.ToLower(in.Email)))
	switch {
	case errors.Is(err, otp.ErrNotFound):
		return GetCodeResult{}, nil
	case errors.Is(err, secret.ErrOneWay):
		return GetCodeResult{}, betterauth.StatusError(http.StatusBadRequest, "OTP is hashed, cannot return the plain text OTP")
	case err != nil:
		return GetCodeResult{}, err
	}
	return GetCodeResult{Code: &code}, nil
}

func (p *Plugin) checkCode(ctx context.Context, _ *betterauth.Request, in *CheckCodeInput) (betterauth.SuccessResult, error) {
	email, err := parseEmail(in.Email)
	if err != nil {
		return betterauth.SuccessResult{}, err
	}
	if err := p.check(ctx, in.Purpose, email, in.Code); err != nil {
		return betterauth.SuccessResult{}, err
	}
	// Whoever has the code owns the address and may know whether it has an
	// account.
	_, err = p.user(ctx, email)
	return betterauth.SuccessResult{Success: err == nil}, err
}

// user returns the user with an address for a caller who has proved to own it.
func (p *Plugin) user(ctx context.Context, email string) (*betterauth.User, error) {
	u, err := p.Auth().Users.ByEmail(ctx, email)
	if errors.Is(err, db.ErrNotFound) {
		return nil, betterauth.ErrUserNotFound.WithStatus(http.StatusBadRequest)
	}
	return u, err
}
