package betterauth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

type signInAPI struct {
	SignInEmail *Endpoint[SignInEmailInput, *SignInEmailResult]
}

// SignInEmailInput is the input of API.SignInEmail.
type SignInEmailInput struct {
	Email    string `json:"email" doc:"Email of the user"`
	Password string `json:"password" doc:"Password of the user"`
	// CallbackURL is returned for the client to go to. It is also where the
	// link of a verification mail leads.
	CallbackURL *string `json:"callbackURL" doc:"Callback URL to use as a redirect for email verification"`
	// RememberMe keeps the user signed in after the browser is closed unless it
	// points to false.
	RememberMe *bool `json:"rememberMe" default:"true" doc:"If this is false, the session will not be remembered. Default is true."`
}

// SignInEmailResult is the output of API.SignInEmail.
type SignInEmailResult struct {
	// Redirect tells the client to go to URL.
	Redirect bool        `json:"redirect"`
	Token    string      `json:"token" doc:"Session token"`
	URL      *string     `json:"url,omitzero"`
	User     *PublicUser `json:"user"`
}

func newSignInAPI(a *Auth) signInAPI {
	return signInAPI{
		SignInEmail: NewEndpoint(Spec{
			Name: "signInEmail", Methods: []string{http.MethodPost}, Path: "/sign-in/email",
			Use: []Middleware{CheckFormOrigin}, MediaTypes: formOrJSON,
			Doc: Doc{Description: "Sign in with email and password"},
		}, a.signInEmail),
	}
}

func (a *Auth) signInEmail(ctx context.Context, r *Request, in *SignInEmailInput) (*SignInEmailResult, error) {
	if !a.config.EmailPassword.Enabled {
		a.log.ErrorContext(ctx, "Email and password is not enabled, set Config.EmailPassword.Enabled")
		return nil, &Error{Status: http.StatusBadRequest, Code: "EMAIL_PASSWORD_DISABLED", Message: "Email and password is not enabled"}
	}
	if !netx.IsEmail(in.Email) {
		return nil, ErrInvalidEmail.With(http.StatusBadRequest)
	}
	if err := a.CheckPasswordLength(ctx, in.Password); err != nil {
		return nil, err
	}
	user, accounts, err := a.Users.ByEmailWithAccounts(ctx, strings.ToLower(in.Email))
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return nil, err
	}
	hash := ""
	if user != nil {
		i := slices.IndexFunc(accounts, func(acc Account) bool {
			return acc.ProviderID == CredentialProvider && acc.AccountID == user.ID
		})
		if i >= 0 && accounts[i].Password != nil {
			hash = *accounts[i].Password
		}
	}
	if hash == "" {
		// Takes as long as a wrong password, so that response times do not
		// reveal who has an account.
		if _, err := a.hasher.Hash(ctx, in.Password); err != nil {
			return nil, err
		}
		a.log.WarnContext(ctx, "User not found")
		return nil, ErrInvalidEmailOrPassword.With(http.StatusUnauthorized)
	}
	if ok, err := a.hasher.Verify(ctx, hash, in.Password); err != nil {
		return nil, err
	} else if !ok {
		a.log.WarnContext(ctx, "Invalid password")
		return nil, ErrInvalidEmailOrPassword.With(http.StatusUnauthorized)
	}

	callbackURL := ""
	if in.CallbackURL != nil {
		callbackURL = *in.CallbackURL
	}
	if err := r.RequireVerifiedEmail(ctx, user, callbackURL); err != nil {
		return nil, err
	}
	remember := in.RememberMe == nil || *in.RememberMe
	session, err := a.Sessions.Create(ctx, CreateSession{UserID: user.ID, Temporary: !remember})
	if errors.Is(err, ErrCancelWrite) {
		a.log.ErrorContext(ctx, "Failed to create session")
		return nil, ErrFailedToCreateSession.With(http.StatusUnauthorized)
	}
	if err != nil {
		return nil, err
	}
	if err := a.keepSession(ctx, session, hash); errors.Is(err, ErrInvalidPassword) {
		return nil, ErrInvalidEmailOrPassword.With(http.StatusUnauthorized)
	} else if err != nil {
		return nil, err
	}
	if err := r.StartSession(ctx, &SessionUser{Session: *session, User: *user}, remember); err != nil {
		return nil, err
	}
	if callbackURL != "" {
		r.ResponseHeader().Set("Location", callbackURL)
	}
	return &SignInEmailResult{Redirect: callbackURL != "", Token: session.Token, URL: in.CallbackURL, User: a.PublicUser(user)}, nil
}

// RequireVerifiedEmail refuses to sign in a user whose address is not verified
// if EmailPassword.RequireEmailVerification is set. Call it once the user is
// authenticated: with EmailVerification.SendOnSignIn it mails a new link, which
// leads to callbackURL.
func (r *Request) RequireVerifiedEmail(ctx context.Context, u *User, callbackURL string) error {
	c := &r.auth.config
	if !c.EmailPassword.RequireEmailVerification || u.EmailVerified {
		return nil
	}
	if c.EmailVerification.SendOnSignIn {
		r.SendVerificationMail(ctx, u, callbackURL)
	}
	return ErrEmailNotVerified.With(http.StatusForbidden)
}

// SignIn starts a session for a user who has proved to be u and sets its
// cookies. With temporary it ends with the browser. The error is
// [ErrFailedToCreateSession] with status 500 if a hook cancels the session.
//
// It is the last step of a way to sign in. What decides whether the user may do
// so, such as [Users.Validate], comes before. If that was [Auth.ConfirmPassword]
// and the password has been changed since, the error is [ErrInvalidPassword].
func (r *Request) SignIn(ctx context.Context, u *User, temporary bool) (*Session, error) {
	session, err := r.auth.Sessions.Create(ctx, CreateSession{UserID: u.ID, Temporary: temporary})
	if errors.Is(err, ErrCancelWrite) {
		r.auth.log.ErrorContext(ctx, "Failed to create session")
		return nil, ErrFailedToCreateSession.With(http.StatusInternalServerError)
	}
	if err != nil {
		return nil, err
	}
	if hash, ok := r.Value(confirmedKey{u.ID}).(string); ok {
		if err := r.auth.keepSession(ctx, session, hash); err != nil {
			return nil, err
		}
	}
	return session, r.StartSession(ctx, &SessionUser{Session: *session, User: *u}, !temporary)
}
