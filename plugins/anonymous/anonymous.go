// Package anonymous signs visitors in without asking for anything. They can use
// the application, and what they do there is kept when they sign up later.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{anonymous.New(anonymous.Config{
//			OnLink: func(ctx context.Context, l anonymous.Link) error {
//				return carts.Move(ctx, l.Anonymous.User.ID, l.New.User.ID)
//			},
//		})},
//		...
//	})
//
// POST /sign-in/anonymous creates a user with a placeholder address. When the
// same browser signs in or up in another way, OnLink runs and the anonymous user
// is deleted. [IsAnonymous] tells anonymous users apart.
package anonymous

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Config configures the plugin. The zero value is ready to use.
type Config struct {
	// OnLink runs when an anonymous user signs in to another account, before the
	// anonymous one is deleted. Move what belongs to the user here. An error
	// keeps the anonymous user and is the answer to the client.
	//
	// A sign-in that waits for a second factor does not link.
	OnLink func(ctx context.Context, l Link) error
	// DisableDeletion keeps anonymous users, after OnLink as well as when they ask
	// to be deleted.
	DisableDeletion bool

	// GenerateName names new users, who are "Anonymous" by default or if it
	// returns "".
	GenerateName func(ctx context.Context) (string, error)
	// GenerateEmail returns a unique address for a new user. By default it is on
	// EmailDomain, or on a domain that cannot receive mail.
	GenerateEmail func(ctx context.Context) (string, error)
	EmailDomain   string
}

// Link is an anonymous user together with the account they have signed in to.
type Link struct {
	Anonymous *betterauth.SessionUser
	New       *betterauth.SessionUser
}

// Errors of this plugin, besides betterauth.ErrFailedToCreateUser.
var (
	ErrInvalidEmailFormat     = betterauth.NewError("INVALID_EMAIL_FORMAT", "Email was not generated in a valid format")
	ErrFailedToCreateSession  = betterauth.NewError("COULD_NOT_CREATE_SESSION", "Could not create session")
	ErrAlreadyAnonymous       = betterauth.NewError("ANONYMOUS_USERS_CANNOT_SIGN_IN_AGAIN_ANONYMOUSLY", "Anonymous users cannot sign in again anonymously")
	ErrFailedToDelete         = betterauth.NewError("FAILED_TO_DELETE_ANONYMOUS_USER", "Failed to delete anonymous user")
	ErrFailedToDeleteSessions = betterauth.NewError("FAILED_TO_DELETE_ANONYMOUS_USER_SESSIONS", "Failed to delete anonymous user sessions")
	ErrNotAnonymous           = betterauth.NewError("USER_IS_NOT_ANONYMOUS", "User is not anonymous")
	ErrDeleteDisabled         = betterauth.NewError("DELETE_ANONYMOUS_USER_DISABLED", "Deleting anonymous users is disabled")
)

const column = "isAnonymous"

// IsAnonymous reports whether u is an anonymous user.
func IsAnonymous(u *betterauth.User) bool { is, _ := u.Extra[column].(bool); return is }

// API holds the endpoints of the plugin.
type API struct {
	// SignIn is the operation signInAnonymous.
	SignIn *betterauth.Endpoint[betterauth.None, betterauth.SignInResult]
	// Delete is the operation deleteAnonymousUser. It deletes the current user,
	// who must be anonymous.
	Delete *betterauth.Endpoint[betterauth.None, betterauth.SuccessResult]
}

// Plugin is the anonymous plugin.
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
	factor secondFactor // or nil
}

// New creates the plugin.
func New(c Config) *Plugin {
	p := &Plugin{config: c}
	p.API.SignIn = betterauth.NewEndpoint(betterauth.Spec{
		Name: "signInAnonymous", Methods: []string{http.MethodPost}, Path: "/sign-in/anonymous",
		Use: []betterauth.Middleware{betterauth.CheckFormOrigin},
		Doc: betterauth.Doc{Description: "Sign in anonymously"},
	}, p.signIn)
	p.API.Delete = betterauth.NewEndpoint(betterauth.Spec{
		Name: "deleteAnonymousUser", Methods: []string{http.MethodPost}, Path: "/delete-anonymous-user",
		Use: []betterauth.Middleware{betterauth.NeedStoredSession},
		Doc: betterauth.Doc{Description: "Delete an anonymous user", Errors: map[int]string{
			http.StatusBadRequest:          "Anonymous user deletion is disabled",
			http.StatusInternalServerError: "Internal server error",
		}},
	}, p.delete)
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "anonymous" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	p.factor, _ = reg.Plugin[secondFactor]()
	reg.Tables(&db.Table{Key: "user", Columns: []*db.Column{{
		Name: column, Kind: db.KindBool, Nullable: true, ReadOnly: true,
		Default: func() any { return false }, DefaultConst: true,
	}}})
	reg.Endpoints(&p.API)
	reg.Before(betterauth.Paths("/sign-in/social"), p.rememberInState)
	reg.After(betterauth.Always, p.link)
	reg.Errors(ErrInvalidEmailFormat, betterauth.ErrFailedToCreateUser, ErrFailedToCreateSession, ErrAlreadyAnonymous, ErrFailedToDelete,
		ErrFailedToDeleteSessions, ErrNotAnonymous, ErrDeleteDisabled)
	return nil
}

func (p *Plugin) newEmail(ctx context.Context) (string, error) {
	if p.config.GenerateEmail != nil {
		email, err := p.config.GenerateEmail(ctx)
		if err != nil {
			return "", err
		}
		if email != "" {
			if !netx.IsEmail(email) {
				return "", ErrInvalidEmailFormat.WithStatus(http.StatusBadRequest)
			}
			return email, nil
		}
	}
	id := secret.RandomStringFrom(32, secret.Alphanumeric)
	if p.config.EmailDomain != "" {
		return "temp-" + id + "@" + p.config.EmailDomain, nil
	}
	return netx.PlaceholderEmail(id, "anonymous")
}

func (p *Plugin) signIn(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (betterauth.SignInResult, error) {
	current, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{DisableRefresh: true})
	if err != nil {
		return betterauth.SignInResult{}, err
	}
	if current != nil && IsAnonymous(&current.User) {
		return betterauth.SignInResult{}, ErrAlreadyAnonymous.WithStatus(http.StatusBadRequest)
	}
	email, err := p.newEmail(ctx)
	if err != nil {
		return betterauth.SignInResult{}, err
	}
	name := ""
	if p.config.GenerateName != nil {
		if name, err = p.config.GenerateName(ctx); err != nil {
			return betterauth.SignInResult{}, err
		}
	}
	if name == "" {
		name = "Anonymous"
	}
	user := &betterauth.User{Name: name, Email: email, Extra: db.Values{column: true}}
	err = p.Auth().Users.Create(ctx, user, betterauth.ProvisioningSource{Method: betterauth.MethodAnonymous})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return betterauth.SignInResult{}, betterauth.ErrFailedToCreateUser.WithStatus(http.StatusInternalServerError)
	}
	if err != nil {
		return betterauth.SignInResult{}, err
	}
	session, err := r.SignIn(ctx, user, betterauth.SignInOptions{Method: betterauth.MethodAnonymous})
	if errors.Is(err, betterauth.ErrFailedToCreateSession) {
		return betterauth.SignInResult{}, ErrFailedToCreateSession.WithStatus(http.StatusBadRequest)
	}
	if err != nil {
		return betterauth.SignInResult{}, err
	}
	return betterauth.SignInResult{Token: session.Token, User: p.Auth().PublicUser(user)}, nil
}

func (p *Plugin) delete(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (betterauth.SuccessResult, error) {
	user := &r.Session().User
	var refused error
	switch {
	case p.config.DisableDeletion:
		refused = ErrDeleteDisabled.WithStatus(http.StatusBadRequest)
	case !IsAnonymous(user):
		refused = ErrNotAnonymous.WithStatus(http.StatusForbidden)
	}
	if refused != nil {
		return betterauth.SuccessResult{}, refused
	}
	log := p.Auth().Logger()
	if err := p.Auth().Sessions.DeleteByUser(ctx, user.ID); err != nil {
		log.ErrorContext(ctx, "Failed to delete anonymous user sessions", "error", err)
		return betterauth.SuccessResult{}, ErrFailedToDeleteSessions.WithStatus(http.StatusInternalServerError).Because(err)
	}
	if err := p.Auth().Users.Delete(ctx, user.ID); err != nil {
		log.ErrorContext(ctx, "Failed to delete anonymous user", "error", err)
		return betterauth.SuccessResult{}, ErrFailedToDelete.WithStatus(http.StatusInternalServerError).Because(err)
	}
	return betterauth.SuccessResult{Success: true}, r.EndSession()
}
