package phonenumber

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/otp"
)

// SignInInput is the input of [API.SignIn].
type SignInInput struct {
	PhoneNumber string `json:"phoneNumber" doc:"Phone number to sign in. Eg: \"+1234567890\""`
	Password    string `json:"password" doc:"Password to use for sign in."`
	// RememberMe keeps the user signed in after the browser is closed unless it
	// points to false.
	RememberMe *bool `json:"rememberMe" doc:"Remember the session. Eg: true"`
}

// SendCodeInput is the input of [API.SendCode].
type SendCodeInput struct {
	PhoneNumber string `json:"phoneNumber" doc:"Phone number to send OTP. Eg: \"+1234567890\""`
}

// SendCodeResult is the output of [API.SendCode].
type SendCodeResult struct {
	Message string `json:"message"`
}

// ConsumeCodeInput is the input of [API.ConsumeCode].
type ConsumeCodeInput struct {
	PhoneNumber string `json:"phoneNumber" doc:"Phone number to verify. Eg: \"+1234567890\""`
	Code        string `json:"code" doc:"OTP code. Eg: \"123456\""`
}

// VerifyInput is the input of [API.Verify].
type VerifyInput struct {
	PhoneNumber string `json:"phoneNumber" doc:"Phone number to verify. Eg: \"+1234567890\""`
	Code        string `json:"code" doc:"OTP code. Eg: \"123456\""`
	// DisableSession does not sign the user in.
	DisableSession bool `json:"disableSession" check:"optional" doc:"Disable session creation after verification. Eg: false"`
	// UpdatePhoneNumber gives the number to the user who is signed in.
	UpdatePhoneNumber bool `json:"updatePhoneNumber" check:"optional" doc:"Check if there is a session and update the phone number. Eg: true"`
	// Extra holds values for additional columns of a new user.
	Extra map[string]any `json:",embed" check:"record"`
}

// VerifyResult is the output of [API.Verify].
type VerifyResult struct {
	Status bool `json:"status" doc:"Indicates if the verification was successful"`
	// Token is that of the session, or nil with DisableSession.
	Token *string                `json:"token" doc:"Session token if session is created, null if disableSession is true or no session is created"`
	User  *betterauth.PublicUser `json:"user" doc:"User object with phone number details, null if no user is created or found"`
}

// RequestPasswordResetInput is the input of [API.RequestPasswordReset].
type RequestPasswordResetInput struct {
	PhoneNumber string `json:"phoneNumber"`
}

// ResetPasswordInput is the input of [API.ResetPassword].
type ResetPasswordInput struct {
	Code        string `json:"otp" doc:"The one time password to reset the password. Eg: \"123456\""`
	PhoneNumber string `json:"phoneNumber" doc:"The phone number to the account which intends to reset the password for. Eg: \"+1234567890\""`
	NewPassword string `json:"newPassword" doc:"The new password. Eg: \"new-and-secure-password\""`
}

// The prefixes keep a number from naming the code of another flow.
func verifyIdentifier(number string) string { return "phone-number-otp-" + number }
func resetIdentifier(number string) string  { return "phone-number-reset-" + number }

// find returns the user with a number, or db.ErrNotFound.
func (p *Plugin) find(ctx context.Context, number string) (*betterauth.User, error) {
	u, err := p.Auth().DB().First[betterauth.User](ctx, db.Eq(numberColumn, number))
	if err != nil {
		return nil, err
	}
	// The equality of the database may be looser: some collations match other
	// digits or ignore trailing space. A code only proves the number as given.
	if PhoneNumber(u) != number {
		return nil, db.ErrNotFound
	}
	return u, nil
}

func (p *Plugin) checkNumber(ctx context.Context, number string) error {
	if p.config.Validate == nil {
		return nil
	}
	ok, err := p.config.Validate(ctx, number)
	if err != nil || ok {
		return err
	}
	return ErrInvalidPhoneNumber.WithStatus(http.StatusBadRequest)
}

// issue returns a new code, or "" if a hook does not let it be stored.
func (p *Plugin) issue(ctx context.Context, identifier string) (string, error) {
	code, err := p.codes.Issue(ctx, identifier, otp.Digits(p.config.Digits))
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return "", nil
	}
	return code, err
}

func refusal(err error) error {
	switch {
	case errors.Is(err, otp.ErrNotFound):
		return ErrCodeNotFound.WithStatus(http.StatusBadRequest)
	case errors.Is(err, otp.ErrExpired):
		return ErrCodeExpired.WithStatus(http.StatusBadRequest)
	case errors.Is(err, otp.ErrTooManyAttempts):
		return ErrTooManyAttempts.WithStatus(http.StatusForbidden)
	case errors.Is(err, otp.ErrTaken), errors.Is(err, otp.ErrWrong):
		return ErrInvalidCode.WithStatus(http.StatusBadRequest)
	}
	return err
}

// verifyElsewhere checks a code with Config.VerifyCode and forgets the one that was
// stored under the identifier.
func (p *Plugin) verifyElsewhere(ctx context.Context, identifier string, m Message) error {
	ok, err := p.config.VerifyCode(ctx, m)
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidCode.WithStatus(http.StatusBadRequest)
	}
	return p.Auth().Verifications.Delete(ctx, identifier)
}

func (p *Plugin) spend(ctx context.Context, m Message) error {
	if p.config.VerifyCode != nil {
		return p.verifyElsewhere(ctx, verifyIdentifier(m.PhoneNumber), m)
	}
	return refusal(p.codes.Spend(ctx, verifyIdentifier(m.PhoneNumber), m.Code))
}

func (p *Plugin) signIn(ctx context.Context, r *betterauth.Request, in *SignInInput) (betterauth.SignInResult, error) {
	if err := p.checkNumber(ctx, in.PhoneNumber); err != nil {
		return betterauth.SignInResult{}, err
	}
	if err := p.Auth().CheckPasswordLength(ctx, in.Password); err != nil {
		return betterauth.SignInResult{}, err
	}
	id := "" // no user has it, so the check below fails, but takes as long as others
	user, err := p.find(ctx, in.PhoneNumber)
	switch {
	case err == nil:
		id = user.ID
	case !errors.Is(err, db.ErrNotFound):
		return betterauth.SignInResult{}, err
	}
	if err := p.Auth().ConfirmPassword(ctx, id, in.Password); errors.Is(err, betterauth.ErrInvalidPassword) {
		p.Auth().Logger().WarnContext(ctx, "Invalid phone number or password")
		if account, err := p.Auth().Accounts.Credential(ctx, id); err == nil && account.Password == nil {
			return betterauth.SignInResult{}, ErrUnexpected.WithStatus(http.StatusUnauthorized)
		}
		return betterauth.SignInResult{}, ErrInvalidNumberOrPassword.WithStatus(http.StatusUnauthorized)
	} else if err != nil {
		return betterauth.SignInResult{}, err
	}
	if p.config.RequireVerification && !Verified(user) {
		return betterauth.SignInResult{}, p.refuseUnverified(ctx, r, user)
	}
	session, err := r.SignIn(ctx, user, betterauth.SignInOptions{
		Method: betterauth.MethodPhoneNumber, Password: true, Temporary: betterauth.SwitchOf(in.RememberMe != nil && !*in.RememberMe),
	})
	if errors.Is(err, betterauth.ErrFailedToCreateSession) {
		return betterauth.SignInResult{}, betterauth.ErrFailedToCreateSession.WithStatus(http.StatusUnauthorized)
	}
	if errors.Is(err, betterauth.ErrInvalidPassword) {
		return betterauth.SignInResult{}, ErrInvalidNumberOrPassword.WithStatus(http.StatusUnauthorized)
	}
	if err != nil {
		return betterauth.SignInResult{}, err
	}
	return betterauth.SignInResult{Token: session.Token, User: p.Auth().PublicUser(user)}, nil
}

// refuseUnverified sends a code to a user who knows the password, but whose number is
// not verified yet, and returns the answer for the attempt to sign in. The browser gets
// a proof that it may use the code.
func (p *Plugin) refuseUnverified(ctx context.Context, r *betterauth.Request, user *betterauth.User) error {
	if p.config.Send == nil {
		return p.sendNotImplemented(ctx)
	}
	number := PhoneNumber(user)
	code, err := p.issue(ctx, verifyIdentifier(number))
	if err != nil {
		return err
	}
	if code == "" {
		return betterauth.ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
	}
	// Before the code is sent, since it is worth nothing without the proof.
	if err := p.proveCredential(ctx, r, user); err != nil {
		return err
	}
	p.Auth().AfterCommit(ctx, "phone number code", func(ctx context.Context) error {
		return p.config.Send(ctx, Message{PhoneNumber: number, Code: code})
	})
	return ErrNotVerified.WithStatus(http.StatusUnauthorized)
}

func (p *Plugin) sendNotImplemented(ctx context.Context) error {
	p.Auth().Logger().WarnContext(ctx, "sendOTP not implemented, set phonenumber.Config.Send")
	return ErrSendNotImplemented.WithStatus(http.StatusNotImplemented)
}

func (p *Plugin) sendCode(ctx context.Context, _ *betterauth.Request, in *SendCodeInput) (SendCodeResult, error) {
	if p.config.Send == nil {
		return SendCodeResult{}, p.sendNotImplemented(ctx)
	}
	if err := p.checkNumber(ctx, in.PhoneNumber); err != nil {
		return SendCodeResult{}, err
	}
	code, err := p.issue(ctx, verifyIdentifier(in.PhoneNumber))
	if err != nil {
		return SendCodeResult{}, err
	}
	if code == "" {
		return SendCodeResult{}, betterauth.ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
	}
	send := func(ctx context.Context) error {
		return p.config.Send(ctx, Message{PhoneNumber: in.PhoneNumber, Code: code})
	}
	if p.Auth().Config().Advanced.RunInBackground {
		p.Auth().Background(ctx, "phone number code", send)
	} else if err := send(ctx); err != nil {
		return SendCodeResult{}, err
	}
	return SendCodeResult{Message: "code sent"}, nil
}

func (p *Plugin) consumeCode(ctx context.Context, _ *betterauth.Request, in *ConsumeCodeInput) (betterauth.StatusResult, error) {
	err := p.spend(ctx, Message(*in))
	return betterauth.StatusResult{Status: err == nil}, err
}

func (p *Plugin) verify(ctx context.Context, r *betterauth.Request, in *VerifyInput) (VerifyResult, error) {
	if err := p.spend(ctx, Message{PhoneNumber: in.PhoneNumber, Code: in.Code}); err != nil {
		return VerifyResult{}, err
	}
	if in.UpdatePhoneNumber {
		return p.updateNumber(ctx, r, in.PhoneNumber)
	}
	user, err := p.find(ctx, in.PhoneNumber)
	switch {
	case err == nil:
		if !Verified(user) {
			if err := p.checkOwner(ctx, r, user); err != nil {
				return VerifyResult{}, err
			}
		}
		user, err = p.store(ctx, user.ID, db.Patch{verifiedColumn: true})
	case errors.Is(err, db.ErrNotFound):
		user, err = p.signUp(ctx, in)
	}
	if err != nil {
		return VerifyResult{}, err
	}
	if p.config.OnVerify != nil {
		if err := p.config.OnVerify(ctx, user); err != nil {
			return VerifyResult{}, err
		}
	}
	res := VerifyResult{Status: true, User: p.Auth().PublicUser(user)}
	if in.DisableSession {
		return res, nil
	}
	session, err := r.SignIn(ctx, user, betterauth.SignInOptions{Method: betterauth.MethodPhoneNumber})
	if err != nil {
		return VerifyResult{}, err
	}
	res.Token = &session.Token
	return res, nil
}

func (p *Plugin) store(ctx context.Context, id string, set db.Patch) (*betterauth.User, error) {
	user, err := p.Auth().Users.Update(ctx, id, set)
	if errors.Is(err, betterauth.ErrCancelWrite) || errors.Is(err, db.ErrNotFound) {
		return nil, betterauth.ErrFailedToUpdateUser.WithStatus(http.StatusInternalServerError)
	}
	return user, err
}

// updateNumber gives a proved number to the current user.
func (p *Plugin) updateNumber(ctx context.Context, r *betterauth.Request, number string) (VerifyResult, error) {
	// The number is a way to sign in, so a session that was revoked but is still
	// cached must not change it.
	if err := betterauth.NeedStoredSession(ctx, r); err != nil {
		return VerifyResult{}, betterauth.ErrUserNotFound.WithStatus(http.StatusUnauthorized).Because(err)
	}
	session := r.Session()
	exists := ErrPhoneNumberExists.WithStatus(http.StatusBadRequest)
	var user *betterauth.User
	err := p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		holders, err := p.Auth().DB().Find[betterauth.User](ctx, db.Eq(numberColumn, number))
		if err != nil {
			return err
		}
		for i := range holders {
			holder := &holders[i]
			if Verified(holder) {
				return exists
			}
			if holder.ID == session.User.ID || PhoneNumber(holder) != number { // see find
				continue
			}
			// The number was only a claim. The conditions are for a holder who has
			// another number by now, or has proved this one.
			if _, err := p.Auth().DB().UpdateAll[betterauth.User](ctx, db.Patch{numberColumn: nil, verifiedColumn: false},
				db.Eq("id", holder.ID), db.Eq(numberColumn, number), db.Or(db.Eq(verifiedColumn, false), db.Eq(verifiedColumn, nil))); err != nil {
				return err
			}
		}
		user, err = p.store(ctx, session.User.ID, db.Patch{numberColumn: number, verifiedColumn: true})
		return err
	})
	if errors.Is(err, db.ErrUnique) {
		return VerifyResult{}, exists
	}
	if err != nil {
		return VerifyResult{}, err
	}
	if p.config.OnVerify != nil {
		if err := p.config.OnVerify(ctx, user); err != nil {
			return VerifyResult{}, err
		}
	}
	return VerifyResult{Status: true, Token: &session.Session.Token, User: p.Auth().PublicUser(user)}, nil
}

func (p *Plugin) signUp(ctx context.Context, in *VerifyInput) (*betterauth.User, error) {
	if p.config.SignUp == nil {
		return nil, ErrPhoneNumberUnknown.WithStatus(http.StatusBadRequest)
	}
	columns, err := p.Auth().DB().ExtraColumns[betterauth.User]()
	if err != nil {
		return nil, err
	}
	extra, err := db.ParseCreate(columns, in.Extra)
	if err != nil {
		return nil, betterauth.InputError(err)
	}
	extra[numberColumn], extra[verifiedColumn] = in.PhoneNumber, true
	user := &betterauth.User{Name: in.PhoneNumber, Extra: extra}
	if user.Email, err = p.config.SignUp.GenerateEmail(ctx, in.PhoneNumber); err != nil {
		return nil, err
	}
	if p.config.SignUp.GenerateName != nil {
		if user.Name, err = p.config.SignUp.GenerateName(ctx, in.PhoneNumber); err != nil {
			return nil, err
		}
	}
	err = p.Auth().Users.Create(ctx, user, betterauth.ProvisioningSource{Method: betterauth.MethodPhoneNumber})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil, betterauth.ErrFailedToCreateUser.WithStatus(http.StatusInternalServerError)
	}
	return user, err
}

func (p *Plugin) requestPasswordReset(ctx context.Context, _ *betterauth.Request, in *RequestPasswordResetInput) (betterauth.StatusResult, error) {
	none, done := betterauth.StatusResult{}, betterauth.StatusResult{Status: true}
	user, err := p.find(ctx, in.PhoneNumber)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return none, err
	}
	// Created in any case, so that an unknown number takes as long and gets the
	// same answer.
	code, err := p.issue(ctx, resetIdentifier(in.PhoneNumber))
	if err != nil {
		return none, err
	}
	if user == nil || code == "" || p.config.SendReset == nil || !Verified(user) {
		return done, nil
	}
	p.Auth().AfterCommit(ctx, "password reset code", func(ctx context.Context) error {
		return p.config.SendReset(ctx, Message{PhoneNumber: in.PhoneNumber, Code: code})
	})
	return done, nil
}

func (p *Plugin) resetPassword(ctx context.Context, _ *betterauth.Request, in *ResetPasswordInput) (betterauth.StatusResult, error) {
	none := betterauth.StatusResult{}
	if err := p.Auth().CheckNewPassword(ctx, in.NewPassword); err != nil {
		return none, err
	}
	identifier := resetIdentifier(in.PhoneNumber)
	// The code is spent only with the write, so that it survives a password that
	// is refused. That is not possible with a custom check.
	spend := func(ctx context.Context) error { return refusal(p.codes.Spend(ctx, identifier, in.Code)) }
	var err error
	if p.config.VerifyCode != nil {
		spend = nil
		err = p.verifyElsewhere(ctx, identifier, Message{PhoneNumber: in.PhoneNumber, Code: in.Code})
	} else if err = p.codes.Check(ctx, identifier, in.Code); errors.Is(err, betterauth.ErrCancelWrite) {
		// The code is gone, so spending it would fail.
		err = betterauth.StatusError(http.StatusInternalServerError, "Unable to complete OTP verification")
	}
	if err != nil {
		return none, refusal(err)
	}
	user, err := p.find(ctx, in.PhoneNumber)
	switch {
	case errors.Is(err, db.ErrNotFound):
		return none, ErrUnexpected.WithStatus(http.StatusBadRequest)
	case err != nil:
		return none, err
	case !Verified(user):
		// The number does not prove that the account belongs to the caller.
		return none, ErrPendingVerification.WithStatus(http.StatusBadRequest)
	}
	hash, err := p.Auth().Hasher().Hash(ctx, in.NewPassword)
	if err != nil {
		return none, err
	}
	if err := p.Auth().ResetPassword(ctx, user.ID, hash, spend); err != nil {
		return none, err
	}
	if done := p.Auth().Config().EmailPassword.OnPasswordReset; done != nil {
		if err := done(ctx, user); err != nil {
			return none, err
		}
	}
	return betterauth.StatusResult{Status: true}, nil
}
