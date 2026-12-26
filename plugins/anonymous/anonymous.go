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
// is deleted. [Is] tells anonymous users apart.
package anonymous

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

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
	// Keep does not delete anonymous users, neither after OnLink nor on their own
	// request.
	Keep bool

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
	ErrCouldNotCreateSession  = betterauth.NewError("COULD_NOT_CREATE_SESSION", "Could not create session")
	ErrAlreadyAnonymous       = betterauth.NewError("ANONYMOUS_USERS_CANNOT_SIGN_IN_AGAIN_ANONYMOUSLY", "Anonymous users cannot sign in again anonymously")
	ErrFailedToDelete         = betterauth.NewError("FAILED_TO_DELETE_ANONYMOUS_USER", "Failed to delete anonymous user")
	ErrFailedToDeleteSessions = betterauth.NewError("FAILED_TO_DELETE_ANONYMOUS_USER_SESSIONS", "Failed to delete anonymous user sessions")
	ErrNotAnonymous           = betterauth.NewError("USER_IS_NOT_ANONYMOUS", "User is not anonymous")
	ErrDeleteDisabled         = betterauth.NewError("DELETE_ANONYMOUS_USER_DISABLED", "Deleting anonymous users is disabled")
)

const column = "isAnonymous"

// Is reports whether u is an anonymous user.
func Is(u *betterauth.User) bool { is, _ := u.Extra[column].(bool); return is }

// SignInResult is the output of Plugin.SignIn.
type SignInResult struct {
	Token string                 `json:"token"`
	User  *betterauth.PublicUser `json:"user"`
}

// Plugin is the anonymous plugin. Its fields are the endpoints.
type Plugin struct {
	// SignIn is the operation signInAnonymous.
	SignIn *betterauth.Endpoint[betterauth.None, *SignInResult]
	// Delete is the operation deleteAnonymousUser. It deletes the current user,
	// who must be anonymous.
	Delete *betterauth.Endpoint[betterauth.None, betterauth.SuccessResult]

	config  Config
	auth    *betterauth.Auth
	factors []secondFactor
}

// New creates the plugin.
func New(c Config) *Plugin {
	p := &Plugin{config: c}
	p.SignIn = betterauth.NewEndpoint(betterauth.Spec{
		Name: "signInAnonymous", Methods: []string{http.MethodPost}, Path: "/sign-in/anonymous",
		Use: []betterauth.Middleware{betterauth.CheckFormOrigin},
		Doc: betterauth.Doc{Description: "Sign in anonymously"},
	}, p.signIn)
	p.Delete = betterauth.NewEndpoint(betterauth.Spec{
		Name: "deleteAnonymousUser", Methods: []string{http.MethodPost}, Path: "/delete-anonymous-user",
		Use: []betterauth.Middleware{betterauth.RequireStoredSession},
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
	p.auth = reg.Auth()
	for _, other := range reg.Config().Plugins {
		if f, ok := other.(secondFactor); ok {
			p.factors = append(p.factors, f)
		}
	}
	reg.Tables(&db.Table{Key: "user", Columns: []*db.Column{{
		Name: column, Kind: db.KindBool, Nullable: true, ReadOnly: true,
		Default: func() any { return false }, DefaultConst: true,
	}}})
	reg.Endpoints(p.SignIn, p.Delete)
	reg.Before(betterauth.Paths("/sign-in/social"), p.rememberInState)
	reg.After(signsIn, p.link)
	reg.Errors(ErrInvalidEmailFormat, betterauth.ErrFailedToCreateUser, ErrCouldNotCreateSession, ErrAlreadyAnonymous, ErrFailedToDelete,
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
				return "", ErrInvalidEmailFormat.With(http.StatusBadRequest)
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

func (p *Plugin) signIn(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (*SignInResult, error) {
	current, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{SkipRefresh: true})
	if err != nil {
		return nil, err
	}
	if current != nil && Is(&current.User) {
		return nil, ErrAlreadyAnonymous.With(http.StatusBadRequest)
	}
	email, err := p.newEmail(ctx)
	if err != nil {
		return nil, err
	}
	name := ""
	if p.config.GenerateName != nil {
		if name, err = p.config.GenerateName(ctx); err != nil {
			return nil, err
		}
	}
	if name == "" {
		name = "Anonymous"
	}
	user := &betterauth.User{Name: name, Email: email, Extra: db.Values{column: true}}
	err = p.auth.Users.Create(ctx, user, betterauth.ProvisioningSource{Method: "anonymous"})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil, betterauth.ErrFailedToCreateUser.With(http.StatusInternalServerError)
	}
	if err != nil {
		return nil, err
	}
	session, err := r.SignIn(ctx, user, false)
	if errors.Is(err, betterauth.ErrFailedToCreateSession) {
		return nil, ErrCouldNotCreateSession.With(http.StatusBadRequest)
	}
	if err != nil {
		return nil, err
	}
	return &SignInResult{Token: session.Token, User: p.auth.PublicUser(user)}, nil
}

func (p *Plugin) delete(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (betterauth.SuccessResult, error) {
	user := &r.Session().User
	var refused error
	switch {
	case p.config.Keep:
		refused = ErrDeleteDisabled.With(http.StatusBadRequest)
	case !Is(user):
		refused = ErrNotAnonymous.With(http.StatusForbidden)
	}
	if refused != nil {
		return betterauth.SuccessResult{}, refused
	}
	log := p.auth.Logger()
	if err := p.auth.Sessions.DeleteByUser(ctx, user.ID); err != nil {
		log.ErrorContext(ctx, "Failed to delete anonymous user sessions", "error", err)
		return betterauth.SuccessResult{}, ErrFailedToDeleteSessions.With(http.StatusInternalServerError).Because(err)
	}
	if err := p.auth.Users.Delete(ctx, user.ID); err != nil {
		log.ErrorContext(ctx, "Failed to delete anonymous user", "error", err)
		return betterauth.SuccessResult{}, ErrFailedToDelete.With(http.StatusInternalServerError).Because(err)
	}
	return betterauth.SuccessResult{Success: true}, r.EndSession()
}

// signsIn matches the operations that can end with a new session. Paths are
// compared by prefix, so that endpoints of other plugins below them count too.
func signsIn(r *betterauth.Request) bool {
	return slices.ContainsFunc([]string{
		"/sign-in", "/sign-up", "/callback", "/magic-link/verify", "/email-otp/verify-email", "/one-tap/callback",
		"/passkey/verify-authentication", "/phone-number/verify", "/siwe/verify", "/verify-email",
	}, func(prefix string) bool { return strings.HasPrefix(r.Path, prefix) })
}
