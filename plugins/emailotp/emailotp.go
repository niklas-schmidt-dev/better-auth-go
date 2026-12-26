// Package emailotp mails one-time codes to sign in, to verify an address, to
// reset a password and to change the address.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{emailotp.New(emailotp.Config{
//			Send: func(ctx context.Context, m emailotp.Mail) error {
//				return mailer.Send(ctx, m.Email, "Your code", m.Code)
//			},
//		})},
//		...
//	})
//
// A code works once and only for its [Purpose]. After Config.MaxAttempts wrong
// guesses it is void, also if they arrive at the same time.
package emailotp

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/otp"
)

// Purpose is what a code is for.
type Purpose string

// The purposes of codes.
const (
	SignIn        Purpose = "sign-in"
	VerifyEmail   Purpose = "email-verification"
	ResetPassword Purpose = "forget-password"
	ChangeEmail   Purpose = "change-email"
)

// Config configures the plugin.
type Config struct {
	// Send mails a code. Errors are logged and not shown to the client. By
	// default the response waits for it, which tells an address with an account
	// from others by the time it takes; set Advanced.RunInBackground.
	Send func(ctx context.Context, m Mail) error

	Digits    int           // of a code, default 6
	ExpiresIn time.Duration // default 5 minutes
	// Generate replaces the random codes. For "" one is generated.
	Generate func(ctx context.Context, email string, purpose Purpose) (string, error)
	// MaxAttempts is the number of wrong guesses after which a code is void, 3 by
	// default.
	MaxAttempts int
	// Storage is how codes are stored. The zero value keeps them as they are.
	Storage Storage
	// Reuse sends the current code again, and extends its life, instead of
	// replacing it. It has no effect if codes are hashed.
	Reuse bool

	// DisableSignUp does not create users who sign in with an unknown address.
	DisableSignUp bool
	// SendOnSignUp mails a code to verify the address after /sign-up/email.
	SendOnSignUp bool
	// OverrideEmailVerification mails a code wherever the server would mail a
	// verification link. It has no effect if EmailVerification.Send is set.
	OverrideEmailVerification bool
	// AllowEmailChange enables the endpoints that change the address, and
	// VerifyCurrentEmail also asks for a code from the current one.
	AllowEmailChange   bool
	VerifyCurrentEmail bool

	// RateLimitMax requests per RateLimitWindow are allowed for each endpoint, 3
	// per minute by default.
	RateLimitMax    int
	RateLimitWindow time.Duration
}

// Mail is a request to mail a code.
type Mail struct {
	Email   string
	Code    string
	Purpose Purpose
}

// Storage is the form in which codes are stored. At most one of the forms may be
// chosen. Codes that are hashed cannot be read again, see Config.Reuse and
// Plugin.GetCode.
type Storage struct {
	// Hashed stores the SHA-256 hash.
	Hashed bool
	// Encrypted encrypts with the server secret.
	Encrypted bool
	// Hash is a custom one-way function.
	Hash func(ctx context.Context, code string) (string, error)
	// Encrypt and Decrypt are a custom cipher.
	Encrypt, Decrypt func(ctx context.Context, value string) (string, error)
}

// Errors of this plugin.
var (
	ErrExpired         = betterauth.NewError("OTP_EXPIRED", "OTP expired")
	ErrInvalid         = betterauth.NewError("INVALID_OTP", "Invalid OTP")
	ErrTooManyAttempts = betterauth.NewError("TOO_MANY_ATTEMPTS", "Too many attempts")
)

// Plugin is the email OTP plugin. Its fields are the endpoints. Those of codes
// that were not mailed, CreateCode and GetCode, are only available in Go.
type Plugin struct {
	// SendCode is the operation sendVerificationOTP.
	SendCode *betterauth.Endpoint[SendCodeInput, betterauth.SuccessResult]
	// CreateCode is the operation createVerificationOTP. It returns a new code
	// for the application to deliver.
	CreateCode *betterauth.Endpoint[SendCodeInput, string]
	// GetCode is the operation getVerificationOTP. It returns the current code.
	GetCode *betterauth.Endpoint[GetCodeInput, GetCodeResult]
	// CheckCode is the operation checkVerificationOTP. A right code stays valid
	// for the request it is meant for, a wrong one counts as an attempt.
	CheckCode *betterauth.Endpoint[CheckCodeInput, betterauth.SuccessResult]
	// VerifyEmail is the operation verifyEmailOTP.
	VerifyEmail *betterauth.Endpoint[VerifyEmailInput, *VerifyEmailResult]
	// SignIn is the operation signInEmailOTP.
	SignIn *betterauth.Endpoint[SignInInput, *SignInResult]
	// RequestPasswordReset is the operation requestPasswordResetEmailOTP.
	RequestPasswordReset *betterauth.Endpoint[RequestPasswordResetInput, betterauth.SuccessResult]
	// ForgetPassword is the operation forgetPasswordEmailOTP, the former name of
	// RequestPasswordReset.
	//
	// Deprecated: use RequestPasswordReset.
	ForgetPassword *betterauth.Endpoint[RequestPasswordResetInput, betterauth.SuccessResult]
	// ResetPassword is the operation resetPasswordEmailOTP.
	ResetPassword *betterauth.Endpoint[ResetPasswordInput, betterauth.SuccessResult]
	// RequestEmailChange is the operation requestEmailChangeEmailOTP.
	RequestEmailChange *betterauth.Endpoint[RequestEmailChangeInput, betterauth.SuccessResult]
	// ChangeEmail is the operation changeEmailEmailOTP.
	ChangeEmail *betterauth.Endpoint[ChangeEmailInput, betterauth.SuccessResult]

	config         Config
	auth           *betterauth.Auth
	codes          otp.Codes
	warnDeprecated sync.Once
}

// New creates the plugin.
func New(c Config) *Plugin {
	c.Digits = cmp.Or(c.Digits, 6)
	c.ExpiresIn = cmp.Or(c.ExpiresIn, 5*time.Minute)
	c.MaxAttempts = cmp.Or(c.MaxAttempts, 3)
	c.RateLimitMax = cmp.Or(c.RateLimitMax, 3)
	c.RateLimitWindow = cmp.Or(c.RateLimitWindow, time.Minute)
	p := &Plugin{config: c}
	post := []string{http.MethodPost}
	signedIn := []betterauth.Middleware{betterauth.RequireStoredSession}
	p.SendCode = betterauth.NewEndpoint(betterauth.Spec{
		Name: "sendVerificationOTP", Methods: post, Path: "/email-otp/send-verification-otp",
		Use: []betterauth.Middleware{betterauth.CheckFormOrigin},
		Doc: betterauth.Doc{OperationID: "sendEmailVerificationOTP", Description: "Send a verification OTP to an email"},
	}, p.sendCode)
	p.CreateCode = betterauth.NewEndpoint(betterauth.Spec{
		Name: "createVerificationOTP", Methods: post,
		Doc: betterauth.Doc{OperationID: "createEmailVerificationOTP", Description: "Create a verification OTP for an email"},
	}, p.createCode)
	p.GetCode = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getVerificationOTP", Methods: []string{http.MethodGet},
		Doc: betterauth.Doc{OperationID: "getEmailVerificationOTP", Description: "Get a verification OTP for an email"},
	}, p.getCode)
	p.CheckCode = betterauth.NewEndpoint(betterauth.Spec{
		Name: "checkVerificationOTP", Methods: post, Path: "/email-otp/check-verification-otp",
		Doc: betterauth.Doc{OperationID: "verifyEmailWithOTP", Description: "Verify an email with an OTP"},
	}, p.checkCode)
	p.VerifyEmail = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyEmailOTP", Methods: post, Path: "/email-otp/verify-email",
		Doc: betterauth.Doc{Description: "Verify email with OTP"},
	}, p.verifyEmail)
	p.SignIn = betterauth.NewEndpoint(betterauth.Spec{
		Name: "signInEmailOTP", Methods: post, Path: "/sign-in/email-otp",
		Doc: betterauth.Doc{OperationID: "signInWithEmailOTP", Description: "Sign in with email and OTP"},
	}, p.signIn)
	p.RequestPasswordReset = betterauth.NewEndpoint(betterauth.Spec{
		Name: "requestPasswordResetEmailOTP", Methods: post, Path: "/email-otp/request-password-reset",
		Doc: betterauth.Doc{OperationID: "requestPasswordResetWithEmailOTP", Description: "Request password reset with email and OTP"},
	}, p.requestPasswordReset)
	p.ForgetPassword = betterauth.NewEndpoint(betterauth.Spec{
		Name: "forgetPasswordEmailOTP", Methods: post, Path: "/forget-password/email-otp",
		Doc: betterauth.Doc{OperationID: "forgetPasswordWithEmailOTP", Description: "Deprecated: Use /email-otp/request-password-reset instead."},
	}, p.forgetPassword)
	p.ResetPassword = betterauth.NewEndpoint(betterauth.Spec{
		Name: "resetPasswordEmailOTP", Methods: post, Path: "/email-otp/reset-password",
		Doc: betterauth.Doc{OperationID: "resetPasswordWithEmailOTP", Description: "Reset password with email and OTP"},
	}, p.resetPassword)
	p.RequestEmailChange = betterauth.NewEndpoint(betterauth.Spec{
		Name: "requestEmailChangeEmailOTP", Methods: post, Path: "/email-otp/request-email-change", Use: signedIn,
		Doc: betterauth.Doc{OperationID: "requestEmailChangeWithEmailOTP", Description: "Request email change with verification OTP sent to the new email"},
	}, p.requestEmailChange)
	p.ChangeEmail = betterauth.NewEndpoint(betterauth.Spec{
		Name: "changeEmailEmailOTP", Methods: post, Path: "/email-otp/change-email", Use: signedIn,
		Doc: betterauth.Doc{OperationID: "changeEmailWithEmailOTP", Description: "Verify new email with OTP and change the email if verification is successful"},
	}, p.changeEmail)
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "email-otp" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.config.Digits < 0 {
		return errors.New("Digits must not be negative")
	}
	p.auth = reg.Auth()
	p.codes = otp.Codes{Auth: p.auth, Storage: otp.Storage(p.config.Storage), ExpiresIn: p.config.ExpiresIn, MaxAttempts: p.config.MaxAttempts}
	if err := p.codes.Storage.Validate(); err != nil {
		return err
	}
	if p.config.OverrideEmailVerification {
		if send := &reg.Config().EmailVerification.Send; *send == nil {
			*send = p.sendInsteadOfLink
		}
	} else if p.config.SendOnSignUp {
		reg.After(func(r *betterauth.Request) bool { return strings.HasPrefix(r.Path, "/sign-up") }, p.sendAfterSignUp)
	}
	reg.Endpoints(p.SendCode, p.CreateCode, p.GetCode, p.CheckCode, p.VerifyEmail, p.SignIn, p.RequestPasswordReset,
		p.ForgetPassword, p.ResetPassword, p.RequestEmailChange, p.ChangeEmail)
	limited := []string{
		p.SendCode.Info().Path, p.CheckCode.Info().Path, p.VerifyEmail.Info().Path, p.SignIn.Info().Path,
		p.RequestPasswordReset.Info().Path, p.ResetPassword.Info().Path, p.ForgetPassword.Info().Path,
		p.RequestEmailChange.Info().Path, p.ChangeEmail.Info().Path,
	}
	reg.RateLimit(func(path string) bool { return slices.Contains(limited, path) }, p.config.RateLimitWindow, p.config.RateLimitMax)
	reg.Errors(ErrExpired, ErrInvalid, ErrTooManyAttempts)
	return nil
}
