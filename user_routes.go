package betterauth

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// UpdateUserInput holds new values for the current user, see [API.UpdateUser].
// Fields that are not set stay as they are.
type UpdateUserInput struct {
	_ struct{} `check:"record"`
	// Name must not be null.
	Name  opt.Value[string] `json:"name" check:"coerce" doc:"The name of the user"`
	Image opt.Value[string] `json:"image" check:"coerce" doc:"The image of the user"`
	// Extra holds values for additional columns of the user.
	Extra map[string]any `json:",embed"`
}

// ChangeEmailInput is a new address for the current user, see
// [API.ChangeEmail]. If it is taken, the answer does not say so.
type ChangeEmailInput struct {
	NewEmail string `json:"newEmail" check:"email" doc:"The new email address to set must be a valid email address"`
	// CallbackURL is where the mailed link leads.
	CallbackURL string `json:"callbackURL" check:"optional" doc:"The URL to redirect to after email verification"`
}

// DeleteUserInput confirms the deletion of the current user, see
// [API.DeleteUser]. Without a recent sign-in it takes the password or the token
// from the mail.
type DeleteUserInput struct {
	// CallbackURL is where the mailed link leads after the deletion.
	CallbackURL string `json:"callbackURL" check:"optional" doc:"The callback URL to redirect to after the user is deleted"`
	Password    string `json:"password" check:"optional" doc:"The password of the user is required to delete the user"`
	Token       string `json:"token" check:"optional" doc:"The token to delete the user is required"`
}

// DeleteUserCallbackInput is the query of the mailed link, see
// [API.DeleteUserCallback].
type DeleteUserCallbackInput struct {
	Token       string `query:"token" doc:"The token to verify the deletion request"`
	CallbackURL string `query:"callbackURL" check:"optional" doc:"The URL to redirect to after deletion"`
}

// DeleteUserResult tells whether the user is gone or has to open a mailed link,
// see [API.DeleteUser].
type DeleteUserResult struct {
	Success bool `json:"success" doc:"Indicates if the operation was successful"`
	// Message is "User deleted" or "Verification email sent".
	Message string `json:"message" doc:"Status message of the deletion process"`
}

var userDeleted = DeleteUserResult{Success: true, Message: "User deleted"}

func (a *Auth) userEndpoints(api *API) {
	api.UpdateUser = NewEndpoint(Spec{
		Name: "updateUser", Methods: []string{http.MethodPost}, Path: "/update-user",
		Use: []Middleware{NeedSession},
		Doc: Doc{Description: "Update the current user"},
	}, a.updateUser)
	api.ChangeEmail = NewEndpoint(Spec{
		Name: "changeEmail", Methods: []string{http.MethodPost}, Path: "/change-email",
		Use: []Middleware{NeedStoredSession},
	}, a.changeEmail)
	api.DeleteUser = NewEndpoint(Spec{
		Name: "deleteUser", Methods: []string{http.MethodPost}, Path: "/delete-user",
		Use: []Middleware{NeedStoredSession},
		Doc: Doc{Description: "Delete the user"},
	}, a.deleteUser)
	api.DeleteUserCallback = NewEndpoint(Spec{
		Name: "deleteUserCallback", Methods: []string{http.MethodGet}, Path: "/delete-user/callback",
		Use: []Middleware{CheckRedirects(func(r *Request) []string {
			return []string{r.Input().(*DeleteUserCallbackInput).CallbackURL}
		})},
		Doc: Doc{Description: "Callback to complete user deletion with verification token"},
	}, a.deleteUserCallback)
}

func (a *Auth) updateUser(ctx context.Context, r *Request, in *UpdateUserInput) (StatusResult, error) {
	if js.Bool(in.Extra["email"]) {
		return StatusResult{}, ErrEmailCanNotBeUpdated.WithStatus(http.StatusBadRequest)
	}
	columns, err := a.conn.ExtraColumns[User]()
	if err != nil {
		return StatusResult{}, err
	}
	extra, err := db.ParseUpdate(columns, in.Extra)
	if err != nil {
		return StatusResult{}, InputError(err)
	}
	name, named := in.Name.Get()
	if in.Name.IsNull() {
		return StatusResult{}, ErrValidationError.WithStatus(http.StatusBadRequest).WithMessage("[body.name] Invalid input: expected string, received null")
	}
	if !named && !in.Image.Present() && len(extra) == 0 {
		return StatusResult{}, StatusError(http.StatusBadRequest, "No fields to update")
	}
	set := db.Patch(maps.Clone(extra))
	if named {
		set["name"] = name
	}
	if in.Image.Present() {
		set["image"] = in.Image.Any()
	}
	// The answer renews the cookies, which must not extend a session that was
	// revoked and is only in the cookie cache.
	if a.stateful && a.config.Session.CookieCache.Enabled && !r.IsTransient(&r.Session().Session) {
		r.session = nil
		s, err := r.Authenticate(ctx, AuthenticateOptions{DisableCookieCache: true, DisableRefresh: true})
		if s == nil && err == nil {
			err = errUnauthorized // the cookies are gone
		}
		if err != nil {
			return StatusResult{}, err
		}
	}
	current := *r.Session()
	updated, err := a.Users.Update(ctx, current.User.ID, set)
	switch {
	case err == nil:
		current.User = *updated
	case errors.Is(err, ErrCancelWrite), errors.Is(err, db.ErrNotFound):
		// A stateless server knows the user from the session alone.
		if named {
			current.User.Name = name
		}
		if in.Image.Present() {
			current.User.Image = in.Image.Ptr()
		}
		values := maps.Clone(current.User.Extra)
		if values == nil {
			values = db.Values{}
		}
		maps.Copy(values, extra)
		current.User.Extra = values
	default:
		return StatusResult{}, err
	}
	// The cookie cache has a copy of the user.
	if err := r.StartSession(ctx, &current); err != nil {
		return StatusResult{}, err
	}
	return StatusResult{Status: true}, nil
}

// changeEmail works in one of three ways, depending on the configuration and on
// whether the current address is verified: it changes an unverified address at
// once, asks at the current address first, or mails the new address right away.
func (a *Auth) changeEmail(ctx context.Context, r *Request, in *ChangeEmailInput) (StatusResult, error) {
	cfg := &a.config.User.ChangeEmail
	if !cfg.Enabled {
		a.log.ErrorContext(ctx, "Change email is disabled, set Config.User.ChangeEmail.Enabled")
		return StatusResult{}, ErrChangeEmailDisabled.WithStatus(http.StatusBadRequest)
	}
	current := *r.Session()
	user := current.User
	newEmail := strings.ToLower(in.NewEmail)
	if newEmail == user.Email {
		a.log.WarnContext(ctx, "Email is the same")
		return StatusResult{}, StatusError(http.StatusBadRequest, "Email is the same")
	}
	// Decided before looking for the address, since the answer must not depend
	// on whether it is taken.
	atOnce := !user.EmailVerified && cfg.UpdateWithoutVerification
	if !atOnce && a.config.EmailVerification.Send == nil {
		a.log.ErrorContext(ctx, "Verification email isn't enabled, set Config.EmailVerification.Send")
		return StatusResult{}, StatusError(http.StatusBadRequest, "Verification email isn't enabled")
	}
	done := StatusResult{Status: true}
	token := EmailToken{Email: user.Email, NewEmail: newEmail, UserID: user.ID}

	_, err := a.Users.ByEmail(ctx, newEmail)
	if err == nil {
		a.log.InfoContext(ctx, "Change email attempt for existing email")
		_, err := a.SignEmailToken(token) // as the other cases do
		return done, err
	}
	if !errors.Is(err, db.ErrNotFound) {
		return StatusResult{}, err
	}

	if atOnce {
		// The old address may have been verified since the session was read, which
		// says nothing about the new one.
		_, err := a.Users.Update(ctx, user.ID, db.Patch{"email": newEmail, "emailVerified": false})
		if errors.Is(err, ErrCancelWrite) {
			return done, nil
		}
		if err != nil && !errors.Is(err, db.ErrNotFound) {
			return StatusResult{}, err
		}
		current.User.Email = newEmail
		if err := r.StartSession(ctx, &current); err != nil {
			return StatusResult{}, err
		}
		r.SendVerificationMail(ctx, &current.User, in.CallbackURL)
		return done, nil
	}
	if !user.EmailVerified || cfg.SendConfirmation == nil {
		return done, a.sendEmailChange(ctx, r, &user, newEmail, in.CallbackURL)
	}
	token.Purpose = ConfirmEmailChange
	signed, err := a.SignEmailToken(token)
	if err != nil {
		return StatusResult{}, err
	}
	m := ChangeEmailMail{User: &user, NewEmail: newEmail, URL: r.VerificationURL(signed, in.CallbackURL), Token: signed}
	a.Background(ctx, "email change confirmation", func(ctx context.Context) error { return cfg.SendConfirmation(ctx, m) })
	return done, nil
}

const deleteIdentifier = "delete-account-"

func (a *Auth) deleteUser(ctx context.Context, r *Request, in *DeleteUserInput) (DeleteUserResult, error) {
	cfg := &a.config.User.DeleteUser
	if !cfg.Enabled {
		a.log.ErrorContext(ctx, "Delete user is disabled, set Config.User.DeleteUser.Enabled")
		return DeleteUserResult{}, StatusError(http.StatusNotFound, "")
	}
	current := r.Session()
	user := &current.User
	if in.Password != "" {
		if err := a.CheckPasswordLength(ctx, in.Password); err != nil {
			return DeleteUserResult{}, err
		}
		hash, err := a.passwordHash(ctx, user.ID)
		if err != nil {
			return DeleteUserResult{}, err
		}
		if hash == "" {
			return DeleteUserResult{}, ErrCredentialAccountNotFound.WithStatus(http.StatusBadRequest)
		}
		if ok, err := a.hasher.Verify(ctx, hash, in.Password); err != nil {
			return DeleteUserResult{}, err
		} else if !ok {
			return DeleteUserResult{}, ErrInvalidPassword.WithStatus(http.StatusBadRequest)
		}
	}
	if in.Token != "" {
		return userDeleted, a.deleteUserWithToken(ctx, r, user, in.Token)
	}
	if cfg.SendVerification != nil {
		return DeleteUserResult{Success: true, Message: "Verification email sent"}, a.sendDeletionMail(ctx, r, user, in.CallbackURL)
	}
	if in.Password == "" && !a.fresh(&current.Session) {
		return DeleteUserResult{}, ErrSessionExpired.WithStatus(http.StatusBadRequest)
	}
	return userDeleted, a.deleteCurrentUser(ctx, r, user)
}

func (a *Auth) sendDeletionMail(ctx context.Context, r *Request, user *User, callbackURL string) error {
	cfg := &a.config.User.DeleteUser
	token := secret.RandomStringFrom(32, secret.Digits+secret.Lower)
	err := a.Verifications.Create(ctx, &Verification{
		Identifier: deleteIdentifier + token, Value: user.ID, ExpiresAt: time.Now().Add(cfg.TokenExpiresIn),
	})
	if errors.Is(err, ErrCancelWrite) {
		return ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
	}
	if err != nil {
		return err
	}
	m := DeleteUserMail{User: user, Token: token, URL: r.baseURL + "/delete-user/callback?token=" + token +
		"&callbackURL=" + netx.EscapeComponent(cmp.Or(callbackURL, "/"))}
	a.Background(ctx, "account deletion mail", func(ctx context.Context) error { return cfg.SendVerification(ctx, m) })
	return nil
}

func (a *Auth) deleteUserCallback(ctx context.Context, r *Request, in *DeleteUserCallbackInput) (DeleteUserResult, error) {
	if !a.config.User.DeleteUser.Enabled {
		a.log.ErrorContext(ctx, "Delete user is disabled, set Config.User.DeleteUser.Enabled")
		return DeleteUserResult{}, &Error{Status: http.StatusNotFound, Code: "NOT_FOUND", Message: "Not found"}
	}
	// A session that was revoked but is still cached must not delete the user.
	current, err := r.AuthenticateStored(ctx)
	if err != nil {
		return DeleteUserResult{}, err
	}
	if current == nil {
		return DeleteUserResult{}, ErrFailedToGetUserInfo.WithStatus(http.StatusNotFound)
	}
	if err := a.deleteUserWithToken(ctx, r, &current.User, in.Token); err != nil {
		return DeleteUserResult{}, err
	}
	if in.CallbackURL != "" {
		return DeleteUserResult{}, Redirect(in.CallbackURL)
	}
	return userDeleted, nil
}

// deleteUserWithToken spends a mailed token first, so that concurrent requests
// delete the user once. That also burns the token of somebody else.
func (a *Auth) deleteUserWithToken(ctx context.Context, r *Request, user *User, token string) error {
	v, err := a.Verifications.Take(ctx, deleteIdentifier+token)
	if errors.Is(err, db.ErrNotFound) || err == nil && v.Value != user.ID {
		return ErrInvalidToken.WithStatus(http.StatusNotFound)
	}
	if err != nil {
		return err
	}
	return a.deleteCurrentUser(ctx, r, user)
}

func (a *Auth) deleteCurrentUser(ctx context.Context, r *Request, user *User) error {
	cfg := &a.config.User.DeleteUser
	if cfg.BeforeDelete != nil {
		if err := cfg.BeforeDelete(ctx, user); err != nil {
			return err
		}
	}
	if err := a.Users.Delete(ctx, user.ID); err != nil {
		return err
	}
	// A hook can cancel the deletion.
	if _, err := a.Users.Get(ctx, user.ID); err == nil {
		return ErrFailedToDeleteUser.WithStatus(http.StatusBadRequest)
	} else if !errors.Is(err, db.ErrNotFound) {
		return err
	}
	// Sessions that were created during the deletion.
	if err := a.Sessions.DeleteByUser(ctx, user.ID); err != nil {
		return err
	}
	if err := r.EndSession(); err != nil {
		return err
	}
	if cfg.AfterDelete != nil {
		return cfg.AfterDelete(ctx, user)
	}
	return nil
}
