package betterauth

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// SignUpEmailInput describes a new user for [API.SignUpEmail].
type SignUpEmailInput struct {
	Name     string  `json:"name" doc:"The name of the user"`
	Email    string  `json:"email" check:"email" doc:"The email of the user"`
	Password string  `json:"password" check:"nonempty" doc:"The password of the user"`
	Image    *string `json:"image" doc:"The profile image URL of the user"`
	// CallbackURL is where the link of the verification mail leads.
	CallbackURL string `json:"callbackURL" check:"optional" doc:"The URL to use for email verification callback"`
	// RememberMe keeps the user signed in after the browser is closed unless it
	// points to false.
	RememberMe *bool `json:"rememberMe" doc:"If this is false, the session will not be remembered. Default is true."`
	// Extra holds values for additional columns of the user.
	Extra map[string]any `json:",embed" check:"record"`
}

// SignUpEmailResult is the new user. If the configuration asks for a verified
// address, an existing address gets the same answer, see [API.SignUpEmail].
type SignUpEmailResult struct {
	// Token is the token of the new session, or nil if the user was not signed
	// in.
	Token *string     `json:"token" doc:"Authentication token for the session"`
	User  *PublicUser `json:"user"`
}

// formOrJSON are the body types of endpoints that plain HTML forms can use.
var formOrJSON = []string{"application/x-www-form-urlencoded", "application/json"}

func (a *Auth) signUpEndpoints(api *API) {
	api.SignUpEmail = NewEndpoint(Spec{
		Name: "signUpEmail", Methods: []string{http.MethodPost}, Path: "/sign-up/email",
		Use: []Middleware{CheckFormOrigin}, MediaTypes: formOrJSON,
		Doc: Doc{
			OperationID: "signUpWithEmailAndPassword", Description: "Sign up a user using email and password",
			Errors: map[int]string{http.StatusUnprocessableEntity: "Unprocessable Entity. User already exists or failed to create user."},
		},
	}, a.signUpEmail)
}

func (a *Auth) signUpEmail(ctx context.Context, r *Request, in *SignUpEmailInput) (SignUpEmailResult, error) {
	cfg := &a.config.EmailPassword
	if !cfg.Enabled || cfg.DisableSignUp {
		return SignUpEmailResult{}, &Error{Status: http.StatusBadRequest, Code: "EMAIL_PASSWORD_SIGN_UP_DISABLED", Message: "Email and password sign up is not enabled"}
	}
	if err := a.CheckNewPassword(ctx, in.Password); err != nil {
		return SignUpEmailResult{}, err
	}
	columns, err := a.conn.ExtraColumns[User]()
	if err != nil {
		return SignUpEmailResult{}, err
	}
	extra, err := db.ParseCreate(columns, in.Extra)
	if err != nil {
		return SignUpEmailResult{}, InputError(err)
	}
	template := User{Name: in.Name, Email: strings.ToLower(in.Email), Image: in.Image, Extra: extra}

	// Without a session in the response, a sign-up does not reveal whether the
	// address was known.
	concealing := cfg.RequireEmailVerification || cfg.DisableAutoSignIn

	existing, err := a.Users.ByEmail(ctx, template.Email)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return SignUpEmailResult{}, err
	}
	if err == nil {
		a.log.InfoContext(ctx, "Sign-up attempt for existing email", "user", existing.ID)
		if !concealing {
			return SignUpEmailResult{}, ErrUserAlreadyExistsUseAnotherEmail.WithStatus(http.StatusUnprocessableEntity)
		}
		// Takes as long as a real sign-up.
		if _, err := a.hasher.Hash(ctx, in.Password); err != nil {
			return SignUpEmailResult{}, err
		}
		if cfg.OnExistingUserSignUp != nil {
			a.AfterCommit(ctx, "existing user sign-up", func(ctx context.Context) error {
				return cfg.OnExistingUserSignUp(ctx, existing)
			})
		}
		return a.syntheticSignUp(ctx, template)
	}

	// Hashing may refuse the password, so it comes before the user. It is slow,
	// so the transaction does not wait for it.
	hash, err := a.hasher.Hash(ctx, in.Password)
	if err != nil {
		return SignUpEmailResult{}, err
	}
	var (
		user    *User
		session *Session
		refused *Error // why the user was not created, if a hook or policy said so
	)
	notCreated := func(err error) error {
		refused, _ = errors.AsType[*Error](err)
		return a.createUserError(ctx, err)
	}
	approved := template
	approved.Extra = maps.Clone(extra)
	src, err := a.Users.Approve(ctx, &approved, ProvisioningSource{Method: MethodEmailPassword})
	if err != nil {
		err = notCreated(err)
	} else {
		err = a.conn.InTx(ctx, func(ctx context.Context) error {
			u := approved
			u.Extra = maps.Clone(approved.Extra)
			user, session, refused = &u, nil, nil
			if err := a.Users.Create(ctx, user, src); err != nil {
				return notCreated(err)
			}
			if err := unlessCanceled(a.Accounts.Create(ctx, passwordAccount(user.ID, hash))); err != nil {
				return err
			}
			if v := &a.config.EmailVerification; v.SendOnSignUp.Or(cfg.RequireEmailVerification) {
				r.SendVerificationMail(ctx, user, in.CallbackURL)
			}
			if concealing {
				return nil
			}
			var err error
			session, err = a.Sessions.Create(ctx, SessionParams{UserID: user.ID, Method: MethodEmailPassword, Temporary: SwitchOf(in.RememberMe != nil && !*in.RememberMe)})
			if errors.Is(err, ErrCancelWrite) {
				return ErrFailedToCreateSession.WithStatus(http.StatusBadRequest)
			}
			return err
		})
	}
	// A refusal must not tell unknown addresses from known ones either.
	if refused != nil && refused.Status == http.StatusForbidden && concealing {
		return a.syntheticSignUp(ctx, template)
	}
	if err != nil {
		return SignUpEmailResult{}, err
	}
	res := SignUpEmailResult{User: a.PublicUser(user)}
	if session == nil {
		return res, nil
	}
	if err := r.StartSession(ctx, &SessionUser{Session: *session, User: *user}); err != nil {
		return SignUpEmailResult{}, err
	}
	res.Token = &session.Token
	return res, nil
}

func (a *Auth) createUserError(ctx context.Context, err error) error {
	if errors.Is(err, ErrCancelWrite) {
		return ErrFailedToCreateUser.WithStatus(http.StatusBadRequest)
	}
	if public, ok := errors.AsType[*Error](err); ok {
		return public
	}
	if !errors.Is(err, db.ErrTxConflict) {
		a.log.ErrorContext(ctx, "Failed to create user", "error", err)
	}
	return ErrFailedToCreateUser.WithStatus(http.StatusUnprocessableEntity).Because(err)
}

// syntheticSignUp answers like a successful sign-up of u, which is not stored.
func (a *Auth) syntheticSignUp(ctx context.Context, u User) (SignUpEmailResult, error) {
	id, err := a.conn.NewID[User]()
	if err != nil {
		return SignUpEmailResult{}, err
	}
	columns, err := a.conn.ExtraColumns[User]()
	if err != nil {
		return SignUpEmailResult{}, err
	}
	now := time.Now()
	u.ID, u.EmailVerified, u.CreatedAt, u.UpdatedAt = id, false, now, now
	u.Extra = maps.Clone(u.Extra)
	for _, c := range columns {
		v, given := u.Extra[c.Name]
		switch {
		case given && (v != nil || c.Nullable):
		case c.Default != nil:
			u.Extra[c.Name] = c.Default()
		case c.Nullable:
			u.Extra[c.Name] = nil
		}
	}
	if custom := a.config.EmailPassword.SyntheticUser; custom != nil {
		if u, err = custom(ctx, u); err != nil {
			return SignUpEmailResult{}, err
		}
	}
	return SignUpEmailResult{User: a.PublicUser(&u)}, nil
}
