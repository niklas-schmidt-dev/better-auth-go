package betterauth

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// SignInEmailInput has the credentials for [API.SignInEmail].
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

// SignInEmailResult is a new session, see [API.SignInEmail]. Plugins such as
// username return it, too.
type SignInEmailResult struct {
	// Redirect tells the client to go to URL.
	Redirect bool        `json:"redirect"`
	Token    string      `json:"token" doc:"Session token"`
	URL      *string     `json:"url,omitzero"`
	User     *PublicUser `json:"user"`
}

func (a *Auth) signInEndpoints(api *API) {
	api.SignInEmail = NewEndpoint(Spec{
		Name: "signInEmail", Methods: []string{http.MethodPost}, Path: "/sign-in/email",
		Use: []Middleware{CheckFormOrigin}, MediaTypes: formOrJSON,
		Doc: Doc{Description: "Sign in with email and password"},
	}, a.signInEmail)
}

func (a *Auth) signInEmail(ctx context.Context, r *Request, in *SignInEmailInput) (SignInEmailResult, error) {
	if !a.config.EmailPassword.Enabled {
		a.log.ErrorContext(ctx, "Email and password is not enabled, set Config.EmailPassword.Enabled")
		return SignInEmailResult{}, &Error{Status: http.StatusBadRequest, Code: "EMAIL_PASSWORD_DISABLED", Message: "Email and password is not enabled"}
	}
	if !netx.IsEmail(in.Email) {
		return SignInEmailResult{}, ErrInvalidEmail.WithStatus(http.StatusBadRequest)
	}
	if err := a.CheckPasswordLength(ctx, in.Password); err != nil {
		return SignInEmailResult{}, err
	}
	user, hash, err := a.userWithPassword(ctx, strings.ToLower(in.Email))
	if err != nil {
		return SignInEmailResult{}, err
	}
	if hash == "" {
		// Takes as long as a wrong password, so that response times do not
		// reveal who has an account.
		if _, err := a.hasher.Hash(ctx, in.Password); err != nil {
			return SignInEmailResult{}, err
		}
		a.log.WarnContext(ctx, "User not found")
		return SignInEmailResult{}, ErrInvalidEmailOrPassword.WithStatus(http.StatusUnauthorized)
	}
	if ok, err := a.hasher.Verify(ctx, hash, in.Password); err != nil {
		return SignInEmailResult{}, err
	} else if !ok {
		a.log.WarnContext(ctx, "Invalid password")
		return SignInEmailResult{}, ErrInvalidEmailOrPassword.WithStatus(http.StatusUnauthorized)
	}

	callbackURL := ""
	if in.CallbackURL != nil {
		callbackURL = *in.CallbackURL
	}
	if err := r.RequireVerifiedEmail(ctx, user, callbackURL); err != nil {
		return SignInEmailResult{}, err
	}
	r.SetValue(confirmedKey{user.ID}, hash)
	session, err := r.SignIn(ctx, user, SignInOptions{
		Method: MethodEmailPassword, Password: true, Temporary: SwitchOf(in.RememberMe != nil && !*in.RememberMe),
	})
	switch {
	case errors.Is(err, ErrFailedToCreateSession):
		return SignInEmailResult{}, ErrFailedToCreateSession.WithStatus(http.StatusUnauthorized)
	case errors.Is(err, ErrInvalidPassword):
		return SignInEmailResult{}, ErrInvalidEmailOrPassword.WithStatus(http.StatusUnauthorized)
	case err != nil:
		return SignInEmailResult{}, err
	}
	if callbackURL != "" {
		r.ResponseHeader().Set("Location", callbackURL)
	}
	return SignInEmailResult{Redirect: callbackURL != "", Token: session.Token, URL: in.CallbackURL, User: a.PublicUser(user)}, nil
}

// userWithPassword returns the user with an address and the hash of their password. The
// hash is empty if there is no such user, or one without a password.
func (a *Auth) userWithPassword(ctx context.Context, email string) (u *User, hash string, err error) {
	isCredential := func(acc *Account) bool { return acc.ProviderID == CredentialProvider && acc.AccountID == u.ID }
	switch a.conn.Driver().Name() {
	case "postgres", "mysql", "mssql":
		// One query saves a round trip to these servers, which find the user first. MongoDB
		// would look up the user of every account.
		var acc *Account
		acc, u, err = a.conn.FirstJoin[Account, User](ctx, db.On{Left: "userId", Right: "id"},
			db.Eq("providerId", CredentialProvider), db.Joined(db.Eq("email", js.ToLower(email))))
		if errors.Is(err, db.ErrNotFound) {
			return nil, "", nil
		}
		if err != nil {
			return nil, "", err
		}
		if sameEmail(u.Email, email) && isCredential(acc) && acc.Password != nil {
			return u, *acc.Password, nil
		}
		// The equality of the database may be looser, or the user has several such accounts.
	}
	u, accounts, err := a.Users.ByEmailWithAccounts(ctx, email)
	if errors.Is(err, db.ErrNotFound) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	for i := range accounts {
		if isCredential(&accounts[i]) {
			if p := accounts[i].Password; p != nil {
				hash = *p
			}
			break
		}
	}
	return u, hash, nil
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
	return ErrEmailNotVerified.WithStatus(http.StatusForbidden)
}

// SignIn starts a session for a user who has proved to be u and sets its
// cookies. The error is [ErrFailedToCreateSession] with status 500 if a hook
// cancels the session.
//
// It is the last step of a way to sign in. What decides whether the user may do
// so, such as [Users.Validate], comes before. After [Auth.ConfirmPassword] the
// sign-in counts as one with a password, and the error is [ErrInvalidPassword] if
// it has been changed since.
func (r *Request) SignIn(ctx context.Context, u *User, o SignInOptions) (*Session, error) {
	hash, confirmed := r.Value(confirmedKey{u.ID}).(string)
	o.Password = o.Password || confirmed
	session, err := r.auth.Sessions.Create(ctx, SessionParams{UserID: u.ID, SignInOptions: o})
	if errors.Is(err, ErrCancelWrite) {
		r.auth.log.ErrorContext(ctx, "Failed to create session")
		return nil, ErrFailedToCreateSession.WithStatus(http.StatusInternalServerError)
	}
	if err != nil {
		return nil, err
	}
	if confirmed {
		if err := r.auth.keepSession(ctx, session, hash); err != nil {
			return nil, err
		}
	}
	return session, r.StartSession(ctx, &SessionUser{Session: *session, User: *u})
}
