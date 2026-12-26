package emailotp

import (
	"cmp"
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// VerifyEmailInput is the input of [API.VerifyEmail].
type VerifyEmailInput struct {
	Email string `json:"email" doc:"Email address to verify"`
	Code  string `json:"otp" doc:"OTP to verify"`
}

// VerifyEmailResult is the output of [API.VerifyEmail].
type VerifyEmailResult struct {
	Status bool `json:"status" doc:"Indicates if the verification was successful"`
	// Token is that of a new session. It is nil unless EmailVerification.AutoSignIn
	// is set and the address was not verified before.
	Token *string                `json:"token" doc:"Session token if autoSignInAfterVerification is enabled and the email was not already verified, otherwise null"`
	User  *betterauth.PublicUser `json:"user"`
}

// SignInInput is the input of [API.SignIn]. Name, Image and Extra are those of
// a new user.
type SignInInput struct {
	Email string  `json:"email" doc:"Email address to sign in"`
	Code  string  `json:"otp" doc:"OTP sent to the email"`
	Name  string  `json:"name" check:"optional" doc:"User display name. Only used if the user is registering for the first time. Eg: \"my-name\""`
	Image *string `json:"image" doc:"User profile image URL. Only used if the user is registering for the first time."`
	// Extra holds values for additional columns of the user.
	Extra map[string]any `json:",embed" check:"record"`
}

// RequestPasswordResetInput is the input of [API.RequestPasswordReset].
type RequestPasswordResetInput struct {
	Email string `json:"email" doc:"Email address to send the OTP"`
}

// ResetPasswordInput is the input of [API.ResetPassword].
type ResetPasswordInput struct {
	Email       string `json:"email" doc:"Email address to reset the password"`
	Code        string `json:"otp" doc:"OTP sent to the email"`
	NewPassword string `json:"password" doc:"New password"`
}

// RequestEmailChangeInput is the input of [API.RequestEmailChange].
type RequestEmailChangeInput struct {
	NewEmail string `json:"newEmail" doc:"New email address to send the OTP"`
	// CurrentCode is a code for VerifyEmail from the current address. It is
	// needed with Config.VerifyCurrentEmail.
	CurrentCode string `json:"otp" check:"optional" doc:"OTP sent to the current email. This is required if changeEmail.verifyCurrentEmail option is set to true"`
}

// ChangeEmailInput is the input of [API.ChangeEmail].
type ChangeEmailInput struct {
	NewEmail string `json:"newEmail" doc:"New email address to verify and change to"`
	Code     string `json:"otp" doc:"OTP sent to the new email"`
}

func (p *Plugin) verifyEmail(ctx context.Context, r *betterauth.Request, in *VerifyEmailInput) (VerifyEmailResult, error) {
	email, err := parseEmail(in.Email)
	if err != nil {
		return VerifyEmailResult{}, err
	}
	if err := p.spend(ctx, VerifyEmail, email, in.Code); err != nil {
		return VerifyEmailResult{}, err
	}
	user, err := p.user(ctx, email)
	if err != nil {
		return VerifyEmailResult{}, err
	}
	res := VerifyEmailResult{Status: true, User: p.Auth().PublicUser(user)}
	if user.EmailVerified {
		// A leftover code must not sign in to an account that is verified.
		return res, nil
	}
	if user, err = p.confirm(ctx, user, db.Patch{"emailVerified": true}); err != nil {
		return VerifyEmailResult{}, err
	}
	res.User = p.Auth().PublicUser(user)
	if p.Auth().Config().EmailVerification.AutoSignIn {
		session, err := r.SignIn(ctx, user, betterauth.SignInOptions{Method: betterauth.MethodEmailVerification})
		if err != nil {
			return VerifyEmailResult{}, err
		}
		res.Token = &session.Token
		return res, nil
	}
	current, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return VerifyEmailResult{}, err
	}
	if current != nil && current.User.ID == user.ID && user.EmailVerified {
		s := *current
		s.User.EmailVerified = true
		if err := r.CacheSession(ctx, &s); err != nil {
			return VerifyEmailResult{}, err
		}
	}
	return res, nil
}

// confirm changes a user whose address, or the one they change to, has been
// proved, between the hooks for that.
func (p *Plugin) confirm(ctx context.Context, user *betterauth.User, set db.Patch) (*betterauth.User, error) {
	cfg := &p.Auth().Config().EmailVerification
	if cfg.BeforeVerify != nil {
		if err := cfg.BeforeVerify(ctx, user); err != nil {
			return nil, err
		}
	}
	// The guard is for a user who changes the address at the same time.
	updated, err := p.Auth().Users.Update(ctx, user.ID, set, db.Eq("email", user.Email))
	switch {
	case errors.Is(err, db.ErrNotFound):
		return nil, betterauth.ErrUserNotFound.WithStatus(http.StatusBadRequest)
	case errors.Is(err, betterauth.ErrCancelWrite):
		return nil, betterauth.ErrFailedToUpdateUser.WithStatus(http.StatusInternalServerError)
	case err != nil:
		return nil, err
	}
	if cfg.AfterVerify != nil {
		if err := cfg.AfterVerify(ctx, updated); err != nil {
			return nil, err
		}
	}
	return updated, nil
}

func (p *Plugin) signIn(ctx context.Context, r *betterauth.Request, in *SignInInput) (betterauth.SignInResult, error) {
	email := js.ToLower(in.Email)
	if err := p.spend(ctx, SignIn, email, in.Code); err != nil {
		return betterauth.SignInResult{}, err
	}
	user, err := p.Auth().Users.ByEmail(ctx, email)
	switch {
	case errors.Is(err, db.ErrNotFound):
		user, err = p.signUp(ctx, email, in)
	case err == nil && !user.EmailVerified:
		user, err = p.Auth().Users.ClaimEmail(ctx, user)
		if errors.Is(err, db.ErrNotFound) || errors.Is(err, betterauth.ErrCancelWrite) {
			err = ErrInvalidCode.WithStatus(http.StatusBadRequest)
		}
	}
	if err != nil {
		return betterauth.SignInResult{}, err
	}
	session, err := r.SignIn(ctx, user, betterauth.SignInOptions{Method: betterauth.MethodEmailOTP})
	if err != nil {
		return betterauth.SignInResult{}, err
	}
	return betterauth.SignInResult{Token: session.Token, User: p.Auth().PublicUser(user)}, nil
}

func (p *Plugin) signUp(ctx context.Context, email string, in *SignInInput) (*betterauth.User, error) {
	if p.config.DisableSignUp {
		return nil, ErrInvalidCode.WithStatus(http.StatusBadRequest)
	}
	columns, err := p.Auth().DB().ExtraColumns[betterauth.User]()
	if err != nil {
		return nil, err
	}
	extra, err := db.ParseCreate(columns, in.Extra)
	if err != nil {
		return nil, betterauth.InputError(err)
	}
	user := &betterauth.User{Name: in.Name, Email: email, EmailVerified: true, Image: in.Image, Extra: extra}
	err = p.Auth().Users.Create(ctx, user, betterauth.ProvisioningSource{Method: betterauth.MethodEmailOTP})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil, betterauth.ErrFailedToCreateUser.WithStatus(http.StatusInternalServerError)
	}
	return user, err
}

func (p *Plugin) requestPasswordReset(ctx context.Context, _ *betterauth.Request, in *RequestPasswordResetInput) (betterauth.SuccessResult, error) {
	email, err := parseEmail(in.Email)
	if err == nil {
		err = p.sendTo(ctx, email, ResetPassword)
	}
	return betterauth.SuccessResult{Success: err == nil}, err
}

func (p *Plugin) forgetPassword(ctx context.Context, r *betterauth.Request, in *RequestPasswordResetInput) (betterauth.SuccessResult, error) {
	p.warnDeprecated.Do(func() {
		p.Auth().Logger().WarnContext(ctx, `The "/forget-password/email-otp" endpoint is deprecated. Please use "/email-otp/request-password-reset" instead.`)
	})
	return p.requestPasswordReset(ctx, r, in)
}

func (p *Plugin) resetPassword(ctx context.Context, _ *betterauth.Request, in *ResetPasswordInput) (betterauth.SuccessResult, error) {
	none := betterauth.SuccessResult{}
	email, err := parseEmail(in.Email)
	if err != nil {
		return none, err
	}
	if err := p.Auth().CheckNewPassword(ctx, in.NewPassword); err != nil {
		return none, err
	}
	// The code is spent only with the write, so that it survives a password that
	// is refused.
	if err := p.check(ctx, ResetPassword, email, in.Code); err != nil {
		return none, err
	}
	user, err := p.user(ctx, email)
	if err != nil {
		return none, err
	}
	hash, err := p.Auth().Hasher().Hash(ctx, in.NewPassword)
	if err != nil {
		return none, err
	}
	reset := user
	err = p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		err := p.Auth().ResetPassword(ctx, user.ID, hash, func(ctx context.Context) error {
			return p.spend(ctx, ResetPassword, email, in.Code)
		})
		if err != nil || user.EmailVerified {
			return err
		}
		// Hashing takes long enough for the user to change the address, which the
		// code does not prove then.
		updated, err := p.Auth().Users.Update(ctx, user.ID, db.Patch{"emailVerified": true}, db.Eq("email", user.Email))
		if err != nil && !errors.Is(err, betterauth.ErrCancelWrite) && !errors.Is(err, db.ErrNotFound) {
			return err
		}
		reset = cmp.Or(updated, user)
		return nil
	})
	if err != nil {
		return none, err
	}
	if done := p.Auth().Config().EmailPassword.OnPasswordReset; done != nil {
		if err := done(ctx, reset); err != nil {
			return none, err
		}
	}
	return betterauth.SuccessResult{Success: true}, nil
}

// changeSubject binds a code to the user as well as to the new address, so that
// nobody else can use it.
func changeSubject(u *betterauth.User, newEmail string) string { return u.ID + ":" + newEmail }

// parseChange checks what both steps of a change have in common and returns the
// new address.
func (p *Plugin) parseChange(ctx context.Context, user *betterauth.User, newEmail string) (string, error) {
	if !p.config.AllowEmailChange {
		p.Auth().Logger().ErrorContext(ctx, "Change email with OTP is disabled, set emailotp.Config.AllowEmailChange")
		return "", betterauth.StatusError(http.StatusBadRequest, "Change email with OTP is disabled")
	}
	newEmail, err := parseEmail(newEmail)
	if err != nil {
		return "", err
	}
	if newEmail == js.ToLower(user.Email) {
		p.Auth().Logger().ErrorContext(ctx, "Email is the same")
		return "", betterauth.StatusError(http.StatusBadRequest, "Email is the same")
	}
	return newEmail, nil
}

func (p *Plugin) requestEmailChange(ctx context.Context, r *betterauth.Request, in *RequestEmailChangeInput) (betterauth.SuccessResult, error) {
	none, done := betterauth.SuccessResult{}, betterauth.SuccessResult{Success: true}
	user := &r.Session().User
	newEmail, err := p.parseChange(ctx, user, in.NewEmail)
	if err != nil {
		return none, err
	}
	if p.config.VerifyCurrentEmail {
		if in.CurrentCode == "" {
			return none, betterauth.StatusError(http.StatusBadRequest, "OTP is required to verify current email")
		}
		if err := p.spend(ctx, VerifyEmail, js.ToLower(user.Email), in.CurrentCode); err != nil {
			return none, err
		}
	} else if in.CurrentCode != "" {
		p.Auth().Logger().WarnContext(ctx, "OTP provided but not required for verifying current email, set emailotp.Config.VerifyCurrentEmail to require it")
	}
	subject := changeSubject(user, newEmail)
	code, err := p.issue(ctx, newEmail, subject, ChangeEmail)
	if err != nil {
		return none, err
	}
	// The answer does not tell whether the address is taken.
	_, err = p.Auth().Users.ByEmail(ctx, newEmail)
	switch {
	case err == nil:
		err = p.Auth().Verifications.Delete(ctx, identifier(ChangeEmail, subject))
		return betterauth.SuccessResult{Success: err == nil}, err
	case !errors.Is(err, db.ErrNotFound):
		return none, err
	}
	if code != "" {
		p.mail(ctx, Mail{Email: newEmail, Code: code, Purpose: ChangeEmail})
	}
	return done, nil
}

func (p *Plugin) changeEmail(ctx context.Context, r *betterauth.Request, in *ChangeEmailInput) (betterauth.SuccessResult, error) {
	none := betterauth.SuccessResult{}
	current := *r.Session()
	newEmail, err := p.parseChange(ctx, &current.User, in.NewEmail)
	if err != nil {
		return none, err
	}
	if err := p.spend(ctx, ChangeEmail, changeSubject(&current.User, newEmail), in.Code); err != nil {
		return none, err
	}
	user, err := p.user(ctx, js.ToLower(current.User.Email))
	if err != nil {
		return none, err
	}
	taken := betterauth.StatusError(http.StatusBadRequest, "Email already in use")
	if _, err := p.Auth().Users.ByEmail(ctx, newEmail); err == nil {
		return none, taken
	} else if !errors.Is(err, db.ErrNotFound) {
		return none, err
	}
	_, err = p.confirm(ctx, user, db.Patch{"email": newEmail, "emailVerified": true})
	if errors.Is(err, db.ErrUnique) {
		return none, taken
	}
	if err != nil {
		return none, err
	}
	current.User.Email, current.User.EmailVerified = newEmail, true
	if err := r.StartSession(ctx, &current); err != nil {
		return none, err
	}
	return betterauth.SuccessResult{Success: true}, nil
}
