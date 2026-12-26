// Package phonenumber verifies phone numbers with one-time codes and lets users
// sign in with them.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{phonenumber.New(phonenumber.Config{
//			Send: func(ctx context.Context, m phonenumber.Message) error {
//				return sms.Send(ctx, m.PhoneNumber, "Your code is "+m.Code)
//			},
//			SignUp: &phonenumber.SignUp{GenerateEmail: func(_ context.Context, number string) (string, error) {
//				return number[1:] + "@phone.example.com", nil
//			}},
//		})},
//		...
//	})
//
// POST /phone-number/send-otp sends a code, and /phone-number/verify exchanges it
// for a session, for a verified number of the current user or, with
// Config.SignUp, for a new account. Users with a password can also use it with
// their number at /sign-in/phone-number.
//
// Other endpoints cannot set the number of a user. An administrator and the
// application can, and then it is not verified: it is a claim that ends when somebody
// else proves the number for their account, and it does not reset a password. Such a
// user verifies the number while signed in, or in the browser that has just been
// refused by /sign-in/phone-number because of it.
//
// [PhoneNumber] and [Verified] read the number from a user.
package phonenumber

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/otp"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Config configures the plugin.
type Config struct {
	// Send delivers a code to verify a number. Without it /phone-number/send-otp
	// answers 501, as does a sign-in that has to send one. The response waits for it and reports an error, unless
	// Advanced.RunInBackground is set.
	Send func(ctx context.Context, m Message) error
	// SendReset delivers a code to reset the password. Errors are logged and not
	// shown to the client.
	SendReset func(ctx context.Context, m Message) error

	Digits    int           // of a code, default 6
	ExpiresIn time.Duration // default 5 minutes
	// MaxAttempts is the number of wrong guesses after which a code is void, 3 by
	// default. A negative number refuses every code.
	MaxAttempts int
	// VerifyCode checks a code instead of the plugin, for services that generate
	// and check codes themselves. It must accept a code once only. If SendReset
	// delivers the code it is given, VerifyCode has to accept that one, too.
	VerifyCode func(ctx context.Context, m Message) (bool, error)
	// RateLimit is the limit of each endpoint below /phone-number, 10 requests per
	// minute by default.
	RateLimit betterauth.RateLimitRule

	// Validate decides whether a number is acceptable. By default any text is. An
	// error is a failure of the check, not of the number.
	Validate func(ctx context.Context, number string) (bool, error)
	// RequireVerification refuses to sign in with a number that is not verified. An
	// attempt with the right password sends a code and sets a cookie, with which this
	// browser can verify the number for as long as the code is good, but not longer
	// than 5 minutes. It needs Send.
	RequireVerification bool
	// OnVerify runs after a number was verified and stored.
	OnVerify func(ctx context.Context, u *betterauth.User) error
	// SignUp creates a user for a verified number that nobody has. By default
	// that is an error.
	SignUp *SignUp
}

// SignUp says how users are created that only have a number.
type SignUp struct {
	// GenerateEmail returns a unique address for the user. It is required.
	GenerateEmail func(ctx context.Context, number string) (string, error)
	// GenerateName returns the name of the user, by default the number.
	GenerateName func(ctx context.Context, number string) (string, error)
}

// Message is a code and the number it was sent to.
type Message struct {
	PhoneNumber string
	Code        string
}

// Errors of this plugin.
var (
	ErrInvalidPhoneNumber      = betterauth.NewError("INVALID_PHONE_NUMBER", "Invalid phone number")
	ErrPhoneNumberExists       = betterauth.NewError("PHONE_NUMBER_EXIST", "Phone number already exists")
	ErrPhoneNumberUnknown      = betterauth.NewError("PHONE_NUMBER_NOT_EXIST", "phone number isn't registered")
	ErrInvalidNumberOrPassword = betterauth.NewError("INVALID_PHONE_NUMBER_OR_PASSWORD", "Invalid phone number or password")
	ErrUnexpected              = betterauth.NewError("UNEXPECTED_ERROR", "Unexpected error")
	ErrCodeNotFound            = betterauth.NewError("OTP_NOT_FOUND", "OTP not found")
	ErrCodeExpired             = betterauth.NewError("OTP_EXPIRED", "OTP expired")
	ErrInvalidCode             = betterauth.NewError("INVALID_OTP", "Invalid OTP")
	ErrNotVerified             = betterauth.NewError("PHONE_NUMBER_NOT_VERIFIED", "Phone number not verified")
	ErrPendingVerification     = betterauth.NewError("PHONE_NUMBER_PENDING_VERIFICATION", "Phone number requires account ownership proof")
	ErrCannotBeUpdated         = betterauth.NewError("PHONE_NUMBER_CANNOT_BE_UPDATED", "Phone number cannot be updated")
	ErrCannotBeSet             = betterauth.NewError("PHONE_NUMBER_CANNOT_BE_SET", "Phone number can only be set by verifying it")
	ErrSendNotImplemented      = betterauth.NewError("SEND_OTP_NOT_IMPLEMENTED", "sendOTP not implemented")
	ErrTooManyAttempts         = betterauth.NewError("TOO_MANY_ATTEMPTS", "Too many attempts")
)

// Columns the plugin adds to the user table.
const (
	numberColumn   = "phoneNumber"
	verifiedColumn = "phoneNumberVerified"
)

// PhoneNumber returns the phone number of u, or "".
func PhoneNumber(u *betterauth.User) string { s, _ := u.Extra[numberColumn].(string); return s }

// Verified reports whether the phone number of u is verified.
func Verified(u *betterauth.User) bool { v, _ := u.Extra[verifiedColumn].(bool); return v }

// API holds the endpoints of the plugin.
type API struct {
	// SignIn is the operation signInPhoneNumber. It takes a password.
	SignIn *betterauth.Endpoint[SignInInput, betterauth.SignInResult]
	// SendCode is the operation sendPhoneNumberOTP.
	SendCode *betterauth.Endpoint[SendCodeInput, SendCodeResult]
	// ConsumeCode is the operation consumePhoneNumberOTP. It uses a code up and
	// changes nothing else, for flows of the application. It is only available in
	// Go.
	ConsumeCode *betterauth.Endpoint[ConsumeCodeInput, betterauth.StatusResult]
	// Verify is the operation verifyPhoneNumber.
	Verify *betterauth.Endpoint[VerifyInput, VerifyResult]
	// RequestPasswordReset is the operation requestPasswordResetPhoneNumber.
	RequestPasswordReset *betterauth.Endpoint[RequestPasswordResetInput, betterauth.StatusResult]
	// ResetPassword is the operation resetPasswordPhoneNumber.
	ResetPassword *betterauth.Endpoint[ResetPasswordInput, betterauth.StatusResult]
}

// Plugin is the phone number plugin.
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
	codes  otp.Codes
}

// New creates the plugin.
func New(c Config) *Plugin {
	c.Digits = cmp.Or(c.Digits, 6)
	c.ExpiresIn = cmp.Or(c.ExpiresIn, 5*time.Minute)
	c.MaxAttempts = cmp.Or(c.MaxAttempts, 3)
	c.RateLimit.Max = cmp.Or(c.RateLimit.Max, 10)
	c.RateLimit.Window = cmp.Or(c.RateLimit.Window, time.Minute)
	p := &Plugin{config: c}
	post := []string{http.MethodPost}
	p.API.SignIn = betterauth.NewEndpoint(betterauth.Spec{
		Name: "signInPhoneNumber", Methods: post, Path: "/sign-in/phone-number",
		Doc: betterauth.Doc{
			Description: "Use this endpoint to sign in with phone number",
			Errors:      map[int]string{http.StatusBadRequest: "Invalid phone number or password"},
		},
	}, p.signIn)
	p.API.SendCode = betterauth.NewEndpoint(betterauth.Spec{
		Name: "sendPhoneNumberOTP", Methods: post, Path: "/phone-number/send-otp",
		Doc: betterauth.Doc{Description: "Use this endpoint to send OTP to phone number"},
	}, p.sendCode)
	p.API.ConsumeCode = betterauth.NewEndpoint(betterauth.Spec{
		Name: "consumePhoneNumberOTP", Methods: post, Doc: betterauth.Doc{Hidden: true},
	}, p.consumeCode)
	p.API.Verify = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyPhoneNumber", Methods: post, Path: "/phone-number/verify",
		Doc: betterauth.Doc{
			Description: "Use this endpoint to verify phone number",
			Errors:      map[int]string{http.StatusBadRequest: "Invalid OTP"},
		},
	}, p.verify)
	p.API.RequestPasswordReset = betterauth.NewEndpoint(betterauth.Spec{
		Name: "requestPasswordResetPhoneNumber", Methods: post, Path: "/phone-number/request-password-reset",
		Doc: betterauth.Doc{Description: "Request OTP for password reset via phone number"},
	}, p.requestPasswordReset)
	p.API.ResetPassword = betterauth.NewEndpoint(betterauth.Spec{
		Name: "resetPasswordPhoneNumber", Methods: post, Path: "/phone-number/reset-password",
		Doc: betterauth.Doc{Description: "Reset password using phone number OTP"},
	}, p.resetPassword)
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "phone-number" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.config.Digits < 0 {
		return errors.New("Digits must not be negative")
	}
	if p.config.SignUp != nil && p.config.SignUp.GenerateEmail == nil {
		return errors.New("SignUp.GenerateEmail is required")
	}
	p.codes = otp.Codes{Auth: p.Auth(), Storage: secret.Plain, ExpiresIn: p.config.ExpiresIn, MaxAttempts: p.config.MaxAttempts}
	reg.Tables(&db.Table{Key: "user", Columns: []*db.Column{
		{Name: numberColumn, Kind: db.KindString, Nullable: true, Unique: true, Sortable: true},
		{Name: verifiedColumn, Kind: db.KindBool, Nullable: true, ReadOnly: true},
	}})
	reg.Endpoints(&p.API)
	reg.Before(betterauth.Paths("/update-user"), refuseUpdate)
	reg.After(betterauth.Paths(signUpPath), refuseSignUp)
	reg.OnClaim(forget)
	reg.DatabaseHooks(betterauth.DatabaseHooks{
		User: betterauth.Hooks[betterauth.User]{BeforeCreate: beforeCreate, BeforeUpdate: beforeUpdate},
	})
	reg.RateLimit(betterauth.PathPrefix("/phone-number"), p.config.RateLimit)
	reg.Errors(ErrInvalidPhoneNumber, ErrPhoneNumberExists, ErrPhoneNumberUnknown, ErrInvalidNumberOrPassword, ErrUnexpected,
		ErrCodeNotFound, ErrCodeExpired, ErrInvalidCode, ErrNotVerified, ErrPendingVerification, ErrCannotBeUpdated,
		ErrCannotBeSet, ErrSendNotImplemented, ErrTooManyAttempts)
	return nil
}

// refuseUpdate lets users remove their number, but not change it.
func refuseUpdate(_ context.Context, r *betterauth.Request) error {
	if r.Body()[numberColumn] != nil {
		return ErrCannotBeUpdated.WithStatus(http.StatusBadRequest)
	}
	return nil
}

// beforeCreate keeps numbers that are not verified from being stored. They are
// unique, so whoever comes first would keep the owner from using theirs.
func beforeCreate(ctx context.Context, u *betterauth.User) error {
	r, ok := betterauth.RequestFrom(ctx)
	if u.Extra[numberColumn] == nil || Verified(u) {
		if ok {
			r.SetValue(acceptedKey{}, true)
		}
		return nil
	}
	if ok && js.Bool(r.Body()[numberColumn]) {
		return ErrCannotBeSet.WithStatus(http.StatusBadRequest)
	}
	u.Extra[numberColumn], u.Extra[verifiedColumn] = nil, false
	return nil
}

const signUpPath = "/sign-up/email"

// acceptedKey marks a request that has created a user with a number or without one.
type acceptedKey struct{}

// refuseSignUp gives a sign-up with a number the answer of beforeCreate, also if no
// user was created because the address has one. The server does not reveal that when
// it asks for a verified address.
func refuseSignUp(_ context.Context, r *betterauth.Request) error {
	if r.Err() == nil && r.Value(acceptedKey{}) == nil && js.Bool(r.Body()[numberColumn]) {
		return ErrCannotBeSet.WithStatus(http.StatusBadRequest)
	}
	return nil
}

// forget takes the number of the earlier holder from a user who was claimed. It is
// a way to sign in.
func forget(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
	user, err := u.Load(ctx)
	if err == nil && user.Extra[numberColumn] != nil {
		u.Set[numberColumn], u.Set[verifiedColumn] = nil, false
	}
	return err
}

// beforeUpdate does the same for updates that come with a request, such as the
// copy of a social profile. An administrator and the application itself may set
// a number that is not verified.
func beforeUpdate(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
	set := u.Set
	number, given := set[numberColumn]
	if !given {
		return nil
	}
	if number == nil {
		set[verifiedColumn] = false
		return nil
	}
	r, ok := betterauth.RequestFrom(ctx)
	if verified, _ := set[verifiedColumn].(bool); ok && !verified && r.Path != "/admin/update-user" {
		delete(set, numberColumn)
	}
	return nil
}
