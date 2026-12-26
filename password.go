package betterauth

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

type passwordAPI struct {
	RequestPasswordReset         *Endpoint[RequestPasswordResetInput, RequestPasswordResetResult]
	RequestPasswordResetCallback *Endpoint[RequestPasswordResetCallbackInput, None]
	ResetPassword                *Endpoint[ResetPasswordInput, StatusResult]
	// VerifyPassword checks the password of the signed-in user.
	VerifyPassword *Endpoint[VerifyPasswordInput, StatusResult]
	ChangePassword *Endpoint[ChangePasswordInput, *ChangePasswordResult]
	// SetPassword adds a password to the signed-in user, who must not have one.
	// It is not reachable over HTTP, since the application has to make sure
	// that the user means it.
	SetPassword *Endpoint[SetPasswordInput, StatusResult]
}

// RequestPasswordResetInput is the input of API.RequestPasswordReset.
type RequestPasswordResetInput struct {
	Email string `json:"email" check:"email" doc:"The email address of the user to send a password reset email to"`
	// RedirectTo is the page of the application that asks for the new password.
	// It gets the parameter token, or error if the link does not work.
	RedirectTo string `json:"redirectTo" check:"optional" doc:"The URL to redirect the user to reset their password. If the token isn't valid or expired, it'll be redirected with a query parameter ?error=INVALID_TOKEN. If the token is valid, it'll be redirected with a query parameter ?token=VALID_TOKEN"`
}

// RequestPasswordResetResult is the output of API.RequestPasswordReset. It is
// the same for unknown addresses.
type RequestPasswordResetResult struct {
	Status  bool   `json:"status"`
	Message string `json:"message"`
}

// RequestPasswordResetCallbackInput is the input of
// API.RequestPasswordResetCallback, the target of the mailed link.
type RequestPasswordResetCallbackInput struct {
	Token       string `path:"token" doc:"The token to reset the password"`
	CallbackURL string `query:"callbackURL" doc:"The URL to redirect the user to reset their password"`
}

// ResetPasswordInput is the input of API.ResetPassword.
type ResetPasswordInput struct {
	NewPassword string `json:"newPassword" doc:"The new password to set"`
	Token       string `json:"token" check:"optional" doc:"The token to reset the password"`
	// QueryToken is used if Token is empty.
	QueryToken string `query:"token" check:"optional"`
}

// VerifyPasswordInput is the input of API.VerifyPassword.
type VerifyPasswordInput struct {
	Password string `json:"password" doc:"The password to verify"`
}

// ChangePasswordInput is the input of API.ChangePassword.
type ChangePasswordInput struct {
	NewPassword     string `json:"newPassword" doc:"The new password to set"`
	CurrentPassword string `json:"currentPassword" doc:"The current password is required"`
	// RevokeOtherSessions signs the user out everywhere and starts a new session
	// here.
	RevokeOtherSessions bool `json:"revokeOtherSessions" check:"optional" doc:"Must be a boolean value"`
}

// ChangePasswordResult is the output of API.ChangePassword.
type ChangePasswordResult struct {
	// Token is that of the new session, or nil if the current one goes on.
	Token *string     `json:"token" doc:"New session token if other sessions were revoked"`
	User  *PublicUser `json:"user"`
}

// SetPasswordInput is the input of API.SetPassword.
type SetPasswordInput struct {
	NewPassword string `json:"newPassword" doc:"The new password to set is required"`
}

func newPasswordAPI(a *Auth) passwordAPI {
	return passwordAPI{
		RequestPasswordReset: NewEndpoint(Spec{
			Name: "requestPasswordReset", Methods: []string{http.MethodPost}, Path: "/request-password-reset",
			Use: []Middleware{CheckRedirects(func(r *Request) []string { return []string{r.Input().(*RequestPasswordResetInput).RedirectTo} })},
			Doc: Doc{Description: "Send a password reset email to the user"},
		}, a.requestPasswordReset),
		RequestPasswordResetCallback: NewEndpoint(Spec{
			Name: "requestPasswordResetCallback", Methods: []string{http.MethodGet}, Path: "/reset-password/{token}",
			Use: []Middleware{CheckRedirects(func(r *Request) []string {
				return []string{r.Input().(*RequestPasswordResetCallbackInput).CallbackURL}
			})},
			Doc: Doc{OperationID: "resetPasswordCallback", Description: "Redirects the user to the callback URL with the token"},
		}, a.requestPasswordResetCallback),
		ResetPassword: NewEndpoint(Spec{
			Name: "resetPassword", Methods: []string{http.MethodPost}, Path: "/reset-password",
			Doc: Doc{Description: "Reset the password for a user"},
		}, a.resetPassword),
		VerifyPassword: NewEndpoint(Spec{
			Name: "verifyPassword", Methods: []string{http.MethodPost}, Path: "/verify-password",
			Use: []Middleware{RequireStoredSession},
			Doc: Doc{Description: "Verify the current user's password"},
		}, a.verifyPassword),
		ChangePassword: NewEndpoint(Spec{
			Name: "changePassword", Methods: []string{http.MethodPost}, Path: "/change-password",
			Use: []Middleware{RequireStoredSession},
			Doc: Doc{Description: "Change the password of the user"},
		}, a.changePassword),
		SetPassword: NewEndpoint(Spec{
			Name: "setPassword", Methods: []string{http.MethodPost},
			Use: []Middleware{RequireStoredSession},
		}, a.setPassword),
	}
}

const resetIdentifier = "reset-password:"

func (a *Auth) requestPasswordReset(ctx context.Context, r *Request, in *RequestPasswordResetInput) (RequestPasswordResetResult, error) {
	cfg := &a.config.EmailPassword
	if cfg.SendResetPassword == nil {
		a.log.ErrorContext(ctx, "Reset password isn't enabled, set Config.EmailPassword.SendResetPassword")
		return RequestPasswordResetResult{}, &Error{Status: http.StatusBadRequest, Code: "RESET_PASSWORD_DISABLED", Message: "Reset password isn't enabled"}
	}
	done := RequestPasswordResetResult{Status: true, Message: "If this email exists in our system, check your email for the reset link"}
	token := secret.RandomStringFrom(24, secret.Alphanumeric)
	user, err := a.Users.ByEmail(ctx, in.Email)
	if errors.Is(err, db.ErrNotFound) {
		// Costs as much as storing a token.
		if _, err := a.Verifications.Get(ctx, "dummy-verification-token"); err != nil && !errors.Is(err, db.ErrNotFound) {
			return RequestPasswordResetResult{}, err
		}
		a.log.WarnContext(ctx, "Reset Password: User not found")
		return done, nil
	}
	if err != nil {
		return RequestPasswordResetResult{}, err
	}
	err = a.Verifications.Create(ctx, &Verification{
		Identifier: resetIdentifier + token, Value: user.ID, ExpiresAt: time.Now().Add(cfg.ResetTokenExpiresIn),
	})
	if errors.Is(err, ErrCancelWrite) {
		a.log.WarnContext(ctx, "Reset Password: a verification hook vetoed the reset token")
		return done, nil
	}
	if err != nil {
		return RequestPasswordResetResult{}, err
	}
	m := ResetPasswordMail{User: user, Token: token, URL: r.baseURL + "/reset-password/" + token + "?callbackURL=" + netx.EscapeComponent(in.RedirectTo)}
	a.Background(ctx, "password reset mail", func(ctx context.Context) error { return cfg.SendResetPassword(ctx, m) })
	return done, nil
}

func (a *Auth) requestPasswordResetCallback(ctx context.Context, r *Request, in *RequestPasswordResetCallbackInput) (None, error) {
	name, value := "token", in.Token
	if in.CallbackURL == "" {
		name, value = "error", ErrInvalidToken.Code
	} else if _, err := a.resetVerification(ctx, in.Token); errors.Is(err, ErrInvalidToken) {
		name, value = "error", ErrInvalidToken.Code
	} else if err != nil {
		return None{}, err
	}
	base, err := netx.ParseURL(r.baseURL)
	if err != nil {
		return None{}, err
	}
	target, err := base.Resolve(cmp.Or(in.CallbackURL, r.baseURL+"/error"))
	if err != nil {
		return None{}, err
	}
	q := netx.ParseQuery(target.Query)
	q.Set(name, value)
	return None{}, Redirect(target.WithQuery(q.String()).String())
}

// resetVerification returns the stored value of a reset token without spending
// it.
func (a *Auth) resetVerification(ctx context.Context, token string) (*Verification, error) {
	invalid := ErrInvalidToken.With(http.StatusBadRequest)
	if token == "" {
		return nil, invalid
	}
	v, err := a.Verifications.Get(ctx, resetIdentifier+token)
	if errors.Is(err, db.ErrNotFound) || err == nil && v.ExpiresAt.Before(time.Now()) {
		return nil, invalid
	}
	return v, err
}

func (a *Auth) resetPassword(ctx context.Context, r *Request, in *ResetPasswordInput) (StatusResult, error) {
	token := cmp.Or(in.Token, in.QueryToken)
	if token == "" {
		return StatusResult{}, ErrInvalidToken.With(http.StatusBadRequest)
	}
	if err := a.CheckNewPassword(ctx, in.NewPassword); err != nil {
		return StatusResult{}, err
	}
	// The token is spent only with the write, so that the link survives a
	// password that is refused.
	verification, err := a.resetVerification(ctx, token)
	if err != nil {
		return StatusResult{}, err
	}
	user, err := a.Users.Get(ctx, verification.Value)
	if errors.Is(err, db.ErrNotFound) {
		return StatusResult{}, ErrUserNotFound.With(http.StatusBadRequest)
	}
	if err != nil {
		return StatusResult{}, err
	}
	hash, err := a.hasher.Hash(ctx, in.NewPassword)
	if err != nil {
		return StatusResult{}, err
	}
	err = a.ResetPassword(ctx, user.ID, hash, func(ctx context.Context) error {
		_, err := a.Verifications.Take(ctx, resetIdentifier+token)
		if errors.Is(err, db.ErrNotFound) {
			return ErrInvalidToken.With(http.StatusBadRequest)
		}
		return err
	})
	if err != nil {
		return StatusResult{}, err
	}
	if done := a.config.EmailPassword.OnPasswordReset; done != nil {
		if err := done(ctx, user); err != nil {
			return StatusResult{}, err
		}
	}
	return StatusResult{Status: true}, nil
}

func (a *Auth) verifyPassword(ctx context.Context, r *Request, in *VerifyPasswordInput) (StatusResult, error) {
	ok, err := a.VerifyPassword(ctx, r.Session().User.ID, in.Password)
	if err != nil {
		return StatusResult{}, err
	}
	if !ok {
		return StatusResult{}, ErrInvalidPassword.With(http.StatusBadRequest)
	}
	return StatusResult{Status: true}, nil
}

func (a *Auth) changePassword(ctx context.Context, r *Request, in *ChangePasswordInput) (*ChangePasswordResult, error) {
	user := r.Session().User
	if err := a.CheckNewPassword(ctx, in.NewPassword); err != nil {
		return nil, err
	}
	if err := a.CheckPasswordLength(ctx, in.CurrentPassword); err != nil {
		return nil, err
	}
	account, err := a.Accounts.Credential(ctx, user.ID)
	if errors.Is(err, db.ErrNotFound) || err == nil && (account.Password == nil || *account.Password == "") {
		return nil, ErrCredentialAccountNotFound.With(http.StatusBadRequest)
	}
	if err != nil {
		return nil, err
	}
	hash, err := a.hasher.Hash(ctx, in.NewPassword)
	if err != nil {
		return nil, err
	}
	if ok, err := a.hasher.Verify(ctx, *account.Password, in.CurrentPassword); err != nil {
		return nil, err
	} else if !ok {
		return nil, ErrInvalidPassword.With(http.StatusBadRequest)
	}

	var session *Session
	// One transaction, so that a new password never comes with sessions that
	// were meant to end.
	err = a.conn.InTx(ctx, func(ctx context.Context) error {
		if in.RevokeOtherSessions {
			if err := a.Sessions.DeleteByUser(ctx, user.ID); err != nil {
				return err
			}
		}
		// The guard keeps a password that was reset while the current one was
		// checked, or whoever knows the old one could take the account back.
		_, err := a.Accounts.Update(ctx, account.ID, db.Patch{"password": hash}, db.Eq("password", *account.Password))
		if errors.Is(err, db.ErrNotFound) {
			return ErrInvalidPassword.With(http.StatusBadRequest)
		}
		if unlessCanceled(err) != nil {
			return err
		}
		if !in.RevokeOtherSessions {
			return nil
		}
		session, err = a.Sessions.Create(ctx, CreateSession{UserID: user.ID})
		if errors.Is(err, ErrCancelWrite) {
			return ErrFailedToGetSession.With(http.StatusInternalServerError)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	res := &ChangePasswordResult{User: a.PublicUser(&user)}
	if session != nil {
		if err := r.StartSession(ctx, &SessionUser{Session: *session, User: user}); err != nil {
			return nil, err
		}
		res.Token = &session.Token
	}
	return res, nil
}

func (a *Auth) setPassword(ctx context.Context, r *Request, in *SetPasswordInput) (StatusResult, error) {
	userID := r.Session().User.ID
	if err := a.CheckNewPassword(ctx, in.NewPassword); err != nil {
		return StatusResult{}, err
	}
	account, err := a.Accounts.Credential(ctx, userID)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return StatusResult{}, err
	}
	exists := err == nil
	if exists && account.Password != nil && *account.Password != "" {
		return StatusResult{}, ErrPasswordAlreadySet.With(http.StatusBadRequest)
	}
	hash, err := a.hasher.Hash(ctx, in.NewPassword)
	if err != nil {
		return StatusResult{}, err
	}
	if exists {
		_, err = a.Accounts.Update(ctx, account.ID, db.Patch{"password": hash})
	} else {
		err = a.Accounts.Link(ctx, passwordAccount(userID, hash))
	}
	if err := unlessCanceled(err); err != nil {
		return StatusResult{}, err
	}
	return StatusResult{Status: true}, nil
}
