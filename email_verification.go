package betterauth

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

// SendVerificationEmailInput names an address for [API.SendVerificationEmail].
// With a session it must be the one of the user. Without one the answer does
// not tell whether it belongs to anybody.
type SendVerificationEmailInput struct {
	Email string `json:"email" check:"email" doc:"The email to send the verification email to"`
	// CallbackURL is where the link leads after the verification.
	CallbackURL string `json:"callbackURL" check:"optional" doc:"The URL to use for email verification callback"`
}

// VerifyEmailInput is the query of the link in a verification mail, see
// [API.VerifyEmail]. A call from Go needs no session, since the token is the
// proof.
type VerifyEmailInput struct {
	Token string `query:"token" doc:"The token to verify the email"`
	// CallbackURL makes the endpoint redirect, with the parameter error if it
	// fails, instead of answering with JSON.
	CallbackURL string `query:"callbackURL" check:"optional" doc:"The URL to redirect to after email verification"`
}

// VerifyEmailResult is the answer of [API.VerifyEmail] without a callback URL.
type VerifyEmailResult struct {
	Status bool `json:"status" doc:"Indicates if the email was verified successfully"`
	// User is set after a change of the address. It is null after a
	// verification and absent if another mail has to be confirmed first.
	User opt.Value[PublicUser] `json:"user,omitzero"`
}

func (a *Auth) emailVerificationEndpoints(api *API) {
	api.SendVerificationEmail = NewEndpoint(Spec{
		Name: "sendVerificationEmail", Methods: []string{http.MethodPost}, Path: "/send-verification-email",
		Doc: Doc{Description: "Send a verification email to the user", Errors: map[int]string{http.StatusBadRequest: "Bad Request"}},
	}, a.sendVerificationEmail)
	api.VerifyEmail = NewEndpoint(Spec{
		Name: "verifyEmail", Methods: []string{http.MethodGet}, Path: "/verify-email",
		Use: []Middleware{CheckRedirects(func(r *Request) []string { return []string{r.Input().(*VerifyEmailInput).CallbackURL} })},
		Doc: Doc{Description: "Verify the email of the user"},
	}, a.verifyEmail)
}

// EmailTokenPurpose tells the steps of a change of address apart.
type EmailTokenPurpose string

const (
	// ConfirmEmailChange is mailed to the current address. Its link sends a
	// ProveNewEmail token to the new one.
	ConfirmEmailChange EmailTokenPurpose = "change-email-confirmation"
	// ProveNewEmail is mailed to the new address. Its link changes it.
	ProveNewEmail EmailTokenPurpose = "change-email-verification"
)

// EmailToken is the content of the signed token in a verification link.
type EmailToken struct {
	// Email is the address to verify, or the current one of a user who changes
	// it.
	Email string `json:"email"`
	// NewEmail is the address to change to.
	NewEmail string            `json:"updateTo,omitzero"`
	Purpose  EmailTokenPurpose `json:"requestType,omitzero"`
	// UserID binds the token to its user, so that it is void for a later owner
	// of the address.
	UserID string `json:"userId,omitzero"`
	// Unverified marks a change that was requested before Email was verified. Once it
	// is, the link needs a session of the user: the owner of the address may have
	// taken the account over from whoever asked for the change.
	Unverified bool `json:"unverified,omitzero"`
}

// SignEmailToken creates a token for /verify-email. It is valid for
// EmailVerification.ExpiresIn. It is a JWT and not stored: a token works until
// the address it is about is verified or changed.
func (a *Auth) SignEmailToken(t EmailToken) (string, error) {
	t.Email, t.NewEmail = strings.ToLower(t.Email), strings.ToLower(t.NewEmail)
	return jose.SignFor(jose.SecretKey(a.keys), t, a.config.EmailVerification.ExpiresIn)
}

// VerificationURL returns the link to /verify-email for a token. It leads to
// callbackURL, by default "/".
func (r *Request) VerificationURL(token, callbackURL string) string {
	return r.baseURL + "/verify-email?token=" + token + "&callbackURL=" + netx.EscapeComponent(cmp.Or(callbackURL, "/"))
}

func (r *Request) verificationMail(u *User, callbackURL string) (VerificationMail, error) {
	token, err := r.auth.SignEmailToken(EmailToken{Email: u.Email, UserID: u.ID})
	return VerificationMail{User: u, URL: r.VerificationURL(token, callbackURL), Token: token}, err
}

// SendVerificationMail mails u a link that verifies the address and then leads
// to callbackURL, by default "/". It does nothing without
// EmailVerification.Send. The mail waits for the commit of the transaction in
// ctx. Failures are logged and not returned, since an answer must not depend on
// whether a mail was sent.
func (r *Request) SendVerificationMail(ctx context.Context, u *User, callbackURL string) {
	send := r.auth.config.EmailVerification.Send
	if send == nil {
		return
	}
	to := *u
	r.auth.AfterCommit(ctx, "verification mail", func(ctx context.Context) error {
		m, err := r.verificationMail(&to, callbackURL)
		if err != nil {
			return err
		}
		return send(ctx, m)
	})
}

// sendVerificationMailNow is SendVerificationMail for callers that want to know
// whether it worked.
func (r *Request) sendVerificationMailNow(ctx context.Context, u *User, callbackURL string) error {
	m, err := r.verificationMail(u, callbackURL)
	if err != nil {
		return err
	}
	return r.auth.config.EmailVerification.Send(ctx, m)
}

// anonymousMailTime is how long a request for a verification mail takes at least
// without a session. Sending one is slow, and that would reveal an unverified
// user.
const anonymousMailTime = 500 * time.Millisecond

func (a *Auth) sendVerificationEmail(ctx context.Context, r *Request, in *SendVerificationEmailInput) (StatusResult, error) {
	if a.config.EmailVerification.Send == nil {
		a.log.ErrorContext(ctx, "Verification email isn't enabled, set Config.EmailVerification.Send")
		return StatusResult{}, ErrVerificationEmailNotEnabled.WithStatus(http.StatusBadRequest)
	}
	current, err := r.Authenticate(ctx, AuthenticateOptions{})
	if err != nil {
		return StatusResult{}, err
	}
	if current == nil {
		done := time.NewTimer(anonymousMailTime)
		defer done.Stop()
		err := a.sendVerificationEmailTo(ctx, r, in)
		select {
		case <-done.C:
		case <-ctx.Done():
			return StatusResult{}, context.Cause(ctx)
		}
		return StatusResult{Status: err == nil}, err
	}
	if !strings.EqualFold(current.User.Email, in.Email) {
		return StatusResult{}, ErrEmailMismatch.WithStatus(http.StatusBadRequest)
	}
	if current.User.EmailVerified {
		return StatusResult{}, ErrEmailAlreadyVerified.WithStatus(http.StatusBadRequest)
	}
	err = r.sendVerificationMailNow(ctx, &current.User, in.CallbackURL)
	return StatusResult{Status: err == nil}, err
}

func (a *Auth) sendVerificationEmailTo(ctx context.Context, r *Request, in *SendVerificationEmailInput) error {
	user, err := a.Users.ByEmail(ctx, in.Email)
	switch {
	case errors.Is(err, db.ErrNotFound):
	case err != nil:
		return err
	case !user.EmailVerified:
		return r.sendVerificationMailNow(ctx, user, in.CallbackURL)
	}
	_, err = a.SignEmailToken(EmailToken{Email: in.Email})
	return err
}

func (a *Auth) verifyEmail(ctx context.Context, r *Request, in *VerifyEmailInput) (VerifyEmailResult, error) {
	res, err := a.redeemEmailToken(ctx, r, in)
	if refused, ok := errors.AsType[*emailTokenRefused](err); ok {
		if in.CallbackURL == "" {
			return VerifyEmailResult{}, refused.reason.WithStatus(http.StatusUnauthorized)
		}
		target, err := netx.AppendQuery(in.CallbackURL, netx.Params("error", refused.reason.Code))
		if err != nil {
			return VerifyEmailResult{}, err
		}
		return VerifyEmailResult{}, Redirect(target)
	}
	if err != nil {
		return VerifyEmailResult{}, err
	}
	if in.CallbackURL != "" {
		return VerifyEmailResult{}, Redirect(in.CallbackURL)
	}
	return res, nil
}

// emailTokenRefused reports a token that does not work, as opposed to a failure
// of the server or a callback.
type emailTokenRefused struct{ reason *Error }

func (e *emailTokenRefused) Error() string { return e.reason.Error() }

func refuseToken(reason *Error) error { return &emailTokenRefused{reason} }

func (a *Auth) redeemEmailToken(ctx context.Context, r *Request, in *VerifyEmailInput) (VerifyEmailResult, error) {
	verified, err := jose.Verify[EmailToken](ctx, in.Token, jose.SecretKey(a.keys), jose.Expect{Algorithms: []jose.Algorithm{jose.HS256}})
	switch {
	case errors.Is(err, jose.ErrExpired):
		return VerifyEmailResult{}, refuseToken(ErrTokenExpired)
	case err != nil, !netx.IsEmail(verified.Claims.Email):
		// The secret signs other JWTs too, which have no address.
		return VerifyEmailResult{}, refuseToken(ErrInvalidToken)
	}
	token := verified.Claims
	if token.NewEmail != "" {
		return a.redeemEmailChange(ctx, r, token, in.CallbackURL)
	}

	user, err := a.Users.ByEmail(ctx, token.Email)
	if errors.Is(err, db.ErrNotFound) {
		return VerifyEmailResult{}, refuseToken(ErrUserNotFound)
	}
	if err != nil {
		return VerifyEmailResult{}, err
	}
	// Tokens without a user are from versions that did not bind them.
	if token.UserID != "" && token.UserID != user.ID {
		return VerifyEmailResult{}, refuseToken(ErrInvalidToken)
	}
	res := VerifyEmailResult{Status: true, User: opt.Null[PublicUser]()}
	if user.EmailVerified {
		return res, nil
	}
	cfg := &a.config.EmailVerification
	if cfg.BeforeVerify != nil {
		if err := cfg.BeforeVerify(ctx, user); err != nil {
			return VerifyEmailResult{}, err
		}
	}
	// The guard is for a user who changes the address at the same time.
	updated, err := a.Users.Update(ctx, user.ID, db.Patch{"emailVerified": true}, db.Eq("email", user.Email))
	switch {
	case errors.Is(err, ErrCancelWrite):
		return res, nil
	case errors.Is(err, db.ErrNotFound):
		return VerifyEmailResult{}, refuseToken(ErrInvalidToken)
	case err != nil:
		return VerifyEmailResult{}, err
	}
	if cfg.AfterVerify != nil {
		if err := cfg.AfterVerify(ctx, updated); err != nil {
			return VerifyEmailResult{}, err
		}
	}
	if cfg.AutoSignIn {
		return res, a.signInVerified(ctx, r, updated)
	}
	return res, nil
}

// signInVerified starts a session for a user who has just verified the address,
// or refreshes the one of the browser.
func (a *Auth) signInVerified(ctx context.Context, r *Request, user *User) error {
	current, err := r.Authenticate(ctx, AuthenticateOptions{})
	if err != nil {
		return err
	}
	if current != nil && current.User.Email == user.Email {
		s := *current
		s.User.EmailVerified = true
		r.noteSignIn(s.Session.Token, SignInOptions{Method: MethodEmailVerification})
		return r.StartSession(ctx, &s)
	}
	session, err := a.Sessions.Create(ctx, SessionParams{UserID: user.ID, Method: MethodEmailVerification})
	if errors.Is(err, ErrCancelWrite) {
		return ErrFailedToCreateSession.WithStatus(http.StatusInternalServerError)
	}
	if err != nil {
		return err
	}
	return r.StartSession(ctx, &SessionUser{Session: *session, User: *user})
}

// redeemEmailChange handles the links that change an address. The token names
// the user and the address at the time of the request; when either has changed,
// the token is void.
func (a *Auth) redeemEmailChange(ctx context.Context, r *Request, token EmailToken, callbackURL string) (VerifyEmailResult, error) {
	if token.UserID == "" {
		return VerifyEmailResult{}, refuseToken(ErrInvalidToken)
	}
	user, err := a.Users.Get(ctx, token.UserID)
	if errors.Is(err, db.ErrNotFound) {
		return VerifyEmailResult{}, refuseToken(ErrUserNotFound)
	}
	if err != nil {
		return VerifyEmailResult{}, err
	}
	if strings.ToLower(user.Email) != token.Email {
		return VerifyEmailResult{}, refuseToken(ErrInvalidToken)
	}
	current, err := r.Authenticate(ctx, AuthenticateOptions{})
	if err != nil {
		return VerifyEmailResult{}, err
	}
	if current != nil && current.User.ID != user.ID {
		return VerifyEmailResult{}, refuseToken(ErrInvalidUser)
	}
	if token.Unverified && user.EmailVerified {
		if current, err = r.AuthenticateStored(ctx); err != nil {
			return VerifyEmailResult{}, err
		}
		if current == nil {
			return VerifyEmailResult{}, refuseToken(ErrInvalidToken)
		}
	}

	if token.Purpose == ConfirmEmailChange {
		return VerifyEmailResult{Status: true}, a.sendEmailChange(ctx, r, user, token.NewEmail, callbackURL)
	}

	// The link proves the new address, not the account. A user who never proved
	// the old address does not get a verified one from the change, and nobody
	// is signed in by it.
	stillVerified := user.EmailVerified && token.Purpose == ProveNewEmail
	updated, err := a.Users.Update(ctx, user.ID, db.Patch{"email": token.NewEmail, "emailVerified": stillVerified}, db.Eq("email", user.Email))
	switch {
	case errors.Is(err, ErrCancelWrite):
		return VerifyEmailResult{Status: true, User: opt.Null[PublicUser]()}, nil
	case errors.Is(err, db.ErrNotFound):
		return VerifyEmailResult{}, refuseToken(ErrInvalidToken)
	case err != nil:
		return VerifyEmailResult{}, err
	}
	if token.Purpose == ProveNewEmail {
		if after := a.config.EmailVerification.AfterVerify; stillVerified && after != nil {
			if err := after(ctx, updated); err != nil {
				return VerifyEmailResult{}, err
			}
		}
	} else {
		// Links of versions that changed the address before proving it.
		r.SendVerificationMail(ctx, updated, callbackURL)
	}
	if current != nil {
		s := *current
		s.User.Email, s.User.EmailVerified = token.NewEmail, stillVerified
		r.noteSignIn(s.Session.Token, SignInOptions{Method: MethodEmailVerification})
		if err := r.StartSession(ctx, &s); err != nil {
			return VerifyEmailResult{}, err
		}
	}
	return VerifyEmailResult{Status: true, User: opt.Of(*a.PublicUser(updated))}, nil
}

// sendEmailChange mails a link to newEmail that changes the address of the user.
func (a *Auth) sendEmailChange(ctx context.Context, r *Request, user *User, newEmail, callbackURL string) error {
	send := a.config.EmailVerification.Send
	if send == nil {
		return nil
	}
	token, err := a.SignEmailToken(EmailToken{Email: user.Email, NewEmail: newEmail, Purpose: ProveNewEmail, UserID: user.ID, Unverified: !user.EmailVerified})
	if err != nil {
		return err
	}
	to := *user
	to.Email = newEmail
	a.Background(ctx, "verification mail", func(ctx context.Context) error {
		return send(ctx, VerificationMail{User: &to, URL: r.VerificationURL(token, callbackURL), Token: token})
	})
	return nil
}
