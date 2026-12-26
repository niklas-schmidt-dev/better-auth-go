// Package onetimetoken hands a session to another browser or domain with a token
// that works once.
//
//	tokens := onetimetoken.New(onetimetoken.Config{ExpiresIn: time.Minute})
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{tokens},
//		...
//	})
//
// A signed-in client gets a token from GET /one-time-token/generate. Whoever
// sends it to POST /one-time-token/verify first is signed in to the same session.
package onetimetoken

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Config configures the plugin.
type Config struct {
	ExpiresIn time.Duration // default 3 minutes
	// DisableClientRequests refuses to generate tokens over HTTP. The application
	// calls [API.Generate].
	DisableClientRequests bool
	// DisableSessionCookie returns the session of a token without signing the
	// browser in.
	DisableSessionCookie bool
	// Header adds a token as header set-ott to every response that starts a
	// session.
	Header bool

	// GenerateToken replaces the random tokens. Whoever guesses one gets the session.
	GenerateToken func(ctx context.Context, s *betterauth.SessionUser) (string, error)
	// Storage is how tokens are stored: secret.Plain, which is the default,
	// secret.Hashed or secret.HashedBy.
	Storage secret.Storage
}

const (
	path   = "/one-time-token/"
	header = "set-ott"
)

// API holds the endpoints of the plugin.
type API struct {
	// Generate returns a token for the session of the request.
	Generate *betterauth.Endpoint[betterauth.None, GenerateResult]
	// Verify exchanges a token for its session.
	Verify *betterauth.Endpoint[VerifyInput, betterauth.GetSessionResult]
}

// Plugin is the one-time-token plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
}

// New returns the plugin. A value belongs to one server.
func New(c Config) *Plugin {
	c.ExpiresIn = cmp.Or(c.ExpiresIn, 3*time.Minute)
	if c.Storage == nil {
		c.Storage = secret.Plain
	}
	p := &Plugin{config: c}
	p.API.Generate = betterauth.NewEndpoint(betterauth.Spec{
		Name: "generateOneTimeToken", Methods: []string{http.MethodGet}, Path: path + "generate",
		Use: []betterauth.Middleware{betterauth.NeedSession},
	}, p.generate)
	p.API.Verify = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyOneTimeToken", Methods: []string{http.MethodPost}, Path: path + "verify",
	}, p.verify)
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "one-time-token" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.config.ExpiresIn < 0 {
		return errors.New("ExpiresIn must be positive")
	}
	if !secret.Searchable(p.config.Storage) {
		return errors.New("Storage must be secret.Plain, secret.Hashed or secret.HashedBy, since tokens are looked up")
	}
	reg.Endpoints(&p.API)
	if p.config.DisableClientRequests {
		// Calls from Go do not pass here, also if they are made on behalf of a
		// request.
		reg.Middleware(betterauth.Paths(path+"generate"), func(_ context.Context, r *betterauth.Request) error {
			r.SetValue(remoteKey{}, true)
			return nil
		})
	}
	if p.config.Header {
		reg.After(betterauth.Always, p.announce)
	}
	return nil
}

// remoteKey marks a request that came over HTTP.
type remoteKey struct{}

func (p *Plugin) identifier(ctx context.Context, token string) (string, error) {
	stored, err := p.config.Storage.Seal(ctx, p.Auth().Keys(), token)
	return "one-time-token:" + stored, err
}

// create stores a new token. The error is betterauth.ErrCancelWrite if a hook
// refuses that.
func (p *Plugin) create(ctx context.Context, s *betterauth.SessionUser) (string, error) {
	token := ""
	if p.config.GenerateToken != nil {
		var err error
		if token, err = p.config.GenerateToken(ctx, s); err != nil {
			return "", err
		}
	} else {
		token = secret.RandomString(32)
	}
	id, err := p.identifier(ctx, token)
	if err != nil {
		return "", err
	}
	return token, p.Auth().Verifications.Create(ctx, &betterauth.Verification{
		Identifier: id, Value: s.Session.Token, ExpiresAt: time.Now().Add(p.config.ExpiresIn),
	})
}

// GenerateResult is the output of [API.Generate].
type GenerateResult struct {
	Token string `json:"token"`
}

func (p *Plugin) generate(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (GenerateResult, error) {
	if r.Value(remoteKey{}) != nil {
		return GenerateResult{}, betterauth.StatusError(http.StatusBadRequest, "Client requests are disabled")
	}
	token, err := p.create(ctx, r.Session())
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return GenerateResult{}, betterauth.ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
	}
	return GenerateResult{Token: token}, err
}

// VerifyInput is the input of [API.Verify].
type VerifyInput struct {
	Token string `json:"token" doc:"The token to verify. Eg: \"some-token\""`
}

func (p *Plugin) verify(ctx context.Context, r *betterauth.Request, in *VerifyInput) (betterauth.GetSessionResult, error) {
	id, err := p.identifier(ctx, in.Token)
	if err != nil {
		return betterauth.GetSessionResult{}, err
	}
	v, err := p.Auth().Verifications.Take(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		return betterauth.GetSessionResult{}, betterauth.StatusError(http.StatusBadRequest, "Invalid token")
	}
	if err != nil {
		return betterauth.GetSessionResult{}, err
	}
	s, err := p.Auth().Sessions.Get(ctx, v.Value)
	if errors.Is(err, db.ErrNotFound) {
		return betterauth.GetSessionResult{}, betterauth.StatusError(http.StatusBadRequest, "Session not found")
	}
	if err != nil {
		return betterauth.GetSessionResult{}, err
	}
	if !p.config.DisableSessionCookie {
		if err := r.StartSession(ctx, s); err != nil {
			return betterauth.GetSessionResult{}, err
		}
	}
	// The browser keeps the cookies of an expired session until its next request,
	// which ends it like in the browser it came from.
	if s.Session.ExpiresAt.Before(time.Now()) {
		return betterauth.GetSessionResult{}, betterauth.StatusError(http.StatusBadRequest, "Session expired")
	}
	return p.Auth().PublicSessionUser(s), nil
}

// announce adds a token to a response that starts a session. The sign-in stands
// if a hook refuses the token.
func (p *Plugin) announce(ctx context.Context, r *betterauth.Request) error {
	s := r.NewSession()
	if s == nil {
		return nil
	}
	token, err := p.create(ctx, &s.SessionUser)
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil
	}
	if err != nil {
		return err
	}
	r.ResponseHeader().Set(header, token)
	r.ExposeHeaders(header)
	return nil
}
