// Package magiclink signs users in with a link they receive by mail.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{magiclink.New(magiclink.Config{
//			Send: func(ctx context.Context, m magiclink.Mail) error {
//				return mailer.Send(ctx, m.Email, "Sign in", m.URL)
//			},
//		})},
//		...
//	})
//
// POST /sign-in/magic-link sends the link. It leads to /magic-link/verify, which
// signs the user in, creates the user first if there is none, and redirects to
// the application. A link works once.
package magiclink

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Config configures the plugin.
type Config struct {
	// Send mails a link. It is required. An error fails the request.
	Send func(ctx context.Context, m Mail) error
	// ExpiresIn is how long a link works, 5 minutes by default.
	ExpiresIn time.Duration
	// DisableSignUp does not create users.
	DisableSignUp bool
	// GenerateToken replaces the random token. Whoever guesses it is signed in.
	GenerateToken func(ctx context.Context, email string) (string, error)
	// TokenStorage is how tokens are stored: secret.Plain, which is the default,
	// secret.Hashed or secret.HashedBy. It applies before
	// VerificationConfig.Identifiers, for which the prefix is "magic-link:".
	TokenStorage secret.Storage
	// RateLimitMax requests per RateLimitWindow are allowed for each of the two
	// endpoints, 5 per minute by default.
	RateLimitMax    int
	RateLimitWindow time.Duration
}

// Mail is a request to mail a link.
type Mail struct {
	Email string
	URL   string
	Token string
	// Metadata is what the client has sent along. It is not checked.
	Metadata map[string]any
}

// API holds the endpoints of the plugin.
type API struct {
	// SignIn is the operation signInMagicLink. It sends a link.
	SignIn *betterauth.Endpoint[SignInInput, betterauth.StatusResult]
	// Verify is the operation magicLinkVerify, the target of a link.
	Verify *betterauth.Endpoint[VerifyInput, *VerifyResult]
}

// Plugin is the magic link plugin.
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
}

// SignInInput is the input of API.SignIn.
type SignInInput struct {
	Email string `json:"email" check:"email" doc:"Email address to send the magic link"`
	// Name is that of a new user.
	Name *string `json:"name" doc:"User display name. Only used if the user is registering for the first time. Eg: \"my-name\""`
	// CallbackURL is where the link leads, by default "/". NewUserCallbackURL
	// replaces it for new users, and ErrorCallbackURL after a failure.
	CallbackURL        string `json:"callbackURL" check:"optional" doc:"URL to redirect after magic link verification"`
	NewUserCallbackURL string `json:"newUserCallbackURL" check:"optional" doc:"URL to redirect after new user signup. Only used if the user is registering for the first time."`
	ErrorCallbackURL   string `json:"errorCallbackURL" check:"optional" doc:"URL to redirect after error."`
	// Metadata is passed to Config.Send.
	Metadata map[string]any `json:"metadata" check:"optional" doc:"Additional metadata to pass to sendMagicLink."`
}

// VerifyInput is the input of API.Verify.
type VerifyInput struct {
	Token string `query:"token" doc:"Verification token"`
	// CallbackURL makes the endpoint redirect after success instead of answering
	// with JSON. Failures always redirect, to ErrorCallbackURL if it is set.
	CallbackURL        string `query:"callbackURL" check:"optional" doc:"URL to redirect after magic link verification, if not provided the user will be redirected to the root URL. Eg: \"/dashboard\""`
	ErrorCallbackURL   string `query:"errorCallbackURL" check:"optional" doc:"URL to redirect after error."`
	NewUserCallbackURL string `query:"newUserCallbackURL" check:"optional" doc:"URL to redirect after new user signup. Only used if the user is registering for the first time."`
}

// VerifyResult is the output of API.Verify.
type VerifyResult struct {
	Token   string                    `json:"token"`
	User    *betterauth.PublicUser    `json:"user"`
	Session *betterauth.PublicSession `json:"session"`
}

// New creates the plugin.
func New(c Config) *Plugin {
	c.ExpiresIn = cmp.Or(c.ExpiresIn, 5*time.Minute)
	c.RateLimitMax = cmp.Or(c.RateLimitMax, 5)
	c.RateLimitWindow = cmp.Or(c.RateLimitWindow, time.Minute)
	if c.TokenStorage == nil {
		c.TokenStorage = secret.Plain
	}
	p := &Plugin{config: c}
	p.API.SignIn = betterauth.NewEndpoint(betterauth.Spec{
		Name: "signInMagicLink", Methods: []string{http.MethodPost}, Path: "/sign-in/magic-link",
		NeedsHeader: true, Use: []betterauth.Middleware{betterauth.CheckFormOrigin},
		Doc: betterauth.Doc{OperationID: "signInWithMagicLink", Description: "Sign in with magic link"},
	}, p.signIn)
	p.API.Verify = betterauth.NewEndpoint(betterauth.Spec{
		Name: "magicLinkVerify", Methods: []string{http.MethodGet}, Path: "/magic-link/verify",
		NeedsHeader: true, Use: []betterauth.Middleware{betterauth.CheckRedirects(func(r *betterauth.Request) []string {
			in := r.Input().(*VerifyInput)
			return []string{in.CallbackURL, in.NewUserCallbackURL, in.ErrorCallbackURL}
		})},
		Doc: betterauth.Doc{OperationID: "verifyMagicLink", Description: "Verify magic link"},
	}, p.verify)
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "magic-link" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.config.Send == nil {
		return errors.New("Config.Send is required")
	}
	if !secret.Searchable(p.config.TokenStorage) {
		return errors.New("Config.TokenStorage must be secret.Plain, secret.Hashed or secret.HashedBy, since tokens are looked up")
	}
	reg.Endpoints(&p.API)
	reg.RateLimit(betterauth.PathPrefix("/sign-in/magic-link", "/magic-link/verify"),
		betterauth.RateLimitRule{Window: p.config.RateLimitWindow, Max: p.config.RateLimitMax})
	return nil
}

// record is the stored value of a link. It is decoded strictly: a custom
// function in VerificationConfig.Identifiers may map identifiers of other
// purposes to the same key, and their values must not sign anybody in.
type record struct {
	_     struct{} `check:"strict"`
	Type  string   `json:"type" check:"oneof=magic-link"`
	Email string   `json:"email" check:"email"`
	Name  *string  `json:"name,omitzero"`
}

const recordType = "magic-link"

var recordPlan = bind.MustFor[record]()

// parseRecord returns nil if the value is not that of a link.
func parseRecord(v *betterauth.Verification) *record {
	body, err := jsonx.Decode([]byte(v.Value))
	if err != nil {
		return nil
	}
	rec, err := recordPlan.Decode(bind.Source{Body: body, HasBody: true})
	if err != nil {
		return nil
	}
	return rec
}

func (p *Plugin) identifier(ctx context.Context, token string) (string, error) {
	stored, err := p.config.TokenStorage.Seal(ctx, p.Auth().Keys(), token)
	return "magic-link:" + stored, err
}

func (p *Plugin) signIn(ctx context.Context, r *betterauth.Request, in *SignInInput) (betterauth.StatusResult, error) {
	none := betterauth.StatusResult{}
	token := secret.RandomStringFrom(32, secret.Lower+secret.Upper)
	if p.config.GenerateToken != nil {
		var err error
		if token, err = p.config.GenerateToken(ctx, in.Email); err != nil {
			return none, err
		}
		if token == "" {
			return none, errors.New("magiclink: GenerateToken returned an empty token")
		}
	}
	identifier, err := p.identifier(ctx, token)
	if err != nil {
		return none, err
	}
	value, err := jsonx.Marshal(&record{Type: recordType, Email: in.Email, Name: in.Name})
	if err != nil {
		return none, err
	}
	err = p.Auth().Verifications.Create(ctx, &betterauth.Verification{
		Identifier: identifier, Value: string(value), ExpiresAt: time.Now().Add(p.config.ExpiresIn),
	})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return none, betterauth.ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
	}
	if err != nil {
		return none, err
	}
	query := netx.Params("token", token, "callbackURL", cmp.Or(in.CallbackURL, "/"))
	if in.NewUserCallbackURL != "" {
		query.Add("newUserCallbackURL", in.NewUserCallbackURL)
	}
	if in.ErrorCallbackURL != "" {
		query.Add("errorCallbackURL", in.ErrorCallbackURL)
	}
	m := Mail{Email: in.Email, URL: r.BaseURL() + "/magic-link/verify?" + query.String(), Token: token, Metadata: in.Metadata}
	if err := p.config.Send(ctx, m); err != nil {
		return none, err
	}
	return betterauth.StatusResult{Status: true}, nil
}

// refused is why a link does not sign the user in. It ends up in the URL of the
// page that shows the error.
type refused struct{ code, description string }

func (e *refused) Error() string { return "magiclink: " + e.code }

func (p *Plugin) verify(ctx context.Context, r *betterauth.Request, in *VerifyInput) (*VerifyResult, error) {
	base, err := netx.ParseURL(r.BaseURL())
	if err != nil {
		return nil, err
	}
	resolve := func(target string, fallback *netx.URL) *netx.URL {
		if target == "" || err != nil {
			return fallback
		}
		var u *netx.URL
		u, err = base.Resolve(target)
		return u
	}
	done := resolve(cmp.Or(in.CallbackURL, "/"), nil)
	failed, welcome := resolve(in.ErrorCallbackURL, done), resolve(in.NewUserCallbackURL, done)
	if err != nil {
		return nil, betterauth.ErrInvalidCallbackURL.WithStatus(http.StatusBadRequest).Because(err)
	}

	user, created, err := p.redeem(ctx, in.Token)
	var session *betterauth.Session
	if err == nil {
		session, err = r.SignIn(ctx, user, betterauth.SignInOptions{Method: betterauth.MethodMagicLink})
		if errors.Is(err, betterauth.ErrFailedToCreateSession) {
			err = &refused{code: "failed_to_create_session"}
		}
	}
	if why, ok := errors.AsType[*refused](err); ok {
		query := netx.ParseQuery(failed.Query)
		query.Set("error", why.code)
		if why.description != "" {
			query.Set("error_description", why.description)
		}
		return nil, betterauth.Redirect(failed.WithQuery(query.String()).String())
	}
	switch {
	case err != nil:
		return nil, err
	case in.CallbackURL == "":
		return &VerifyResult{Token: session.Token, User: p.Auth().PublicUser(user), Session: p.Auth().PublicSession(session)}, nil
	case created:
		return nil, betterauth.Redirect(welcome.String())
	}
	return nil, betterauth.Redirect(done.String())
}

// redeem uses a token up and returns its user, who may be new.
func (p *Plugin) redeem(ctx context.Context, token string) (user *betterauth.User, created bool, err error) {
	identifier, err := p.identifier(ctx, token)
	if err != nil {
		return nil, false, err
	}
	read := func(get func(context.Context, string) (*betterauth.Verification, error)) (*record, error) {
		v, err := get(ctx, identifier)
		if err != nil && !errors.Is(err, db.ErrNotFound) {
			return nil, err
		}
		if err == nil {
			if rec := parseRecord(v); rec != nil {
				return rec, nil
			}
		}
		return nil, &refused{code: betterauth.ErrInvalidToken.Code}
	}
	// Take deletes the value, so look first whether it is that of a link. Of
	// concurrent requests only one gets it from Take.
	if _, err := read(p.Auth().Verifications.Get); err != nil {
		return nil, false, err
	}
	rec, err := read(p.Auth().Verifications.Take)
	if err != nil {
		return nil, false, err
	}

	user, err = p.Auth().Users.ByEmail(ctx, rec.Email)
	if errors.Is(err, db.ErrNotFound) {
		user, err = p.signUp(ctx, rec)
		return user, true, err
	}
	if err != nil || user.EmailVerified {
		return user, false, err
	}
	user, err = p.Auth().Users.ClaimEmail(ctx, user)
	if errors.Is(err, db.ErrNotFound) || errors.Is(err, betterauth.ErrCancelWrite) {
		err = &refused{code: "user_not_found"}
	}
	return user, false, err
}

func (p *Plugin) signUp(ctx context.Context, rec *record) (*betterauth.User, error) {
	if p.config.DisableSignUp {
		return nil, &refused{code: "new_user_signup_disabled"}
	}
	user := &betterauth.User{Email: rec.Email, EmailVerified: true}
	if rec.Name != nil {
		user.Name = *rec.Name
	}
	err := p.Auth().Users.Create(ctx, user, betterauth.ProvisioningSource{Method: betterauth.MethodMagicLink})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil, &refused{code: "failed_to_create_user"}
	}
	if public, ok := errors.AsType[*betterauth.Error](err); ok && public.Code != "" {
		return nil, &refused{public.Code, public.Message}
	}
	return user, err
}
