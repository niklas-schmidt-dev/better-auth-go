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
	// ServerOnly refuses to generate tokens over HTTP. The application calls
	// API.Generate.
	ServerOnly bool
	// NoSessionCookie returns the session of a token without signing the browser
	// in.
	NoSessionCookie bool
	// Header adds a token as header set-ott to every response that starts a
	// session.
	Header bool

	// NewToken replaces the random tokens.
	NewToken func(ctx context.Context, s *betterauth.SessionUser) (string, error)
	Storage  Storage
}

// Storage is the form in which tokens are stored. The zero value stores them as
// they are.
type Storage struct {
	// Hashed stores the SHA-256 hash.
	Hashed bool
	// Hash is a custom one-way function.
	Hash func(ctx context.Context, token string) (string, error)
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
	Verify *betterauth.Endpoint[VerifyInput, *betterauth.GetSessionResult]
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
	if c.ExpiresIn == 0 {
		c.ExpiresIn = 3 * time.Minute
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
	if p.config.Storage.Hashed && p.config.Storage.Hash != nil {
		return errors.New("Storage: Hashed and Hash exclude each other")
	}
	reg.Endpoints(&p.API)
	if p.config.ServerOnly {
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
	var err error
	switch s := &p.config.Storage; {
	case s.Hash != nil:
		token, err = s.Hash(ctx, token)
	case s.Hashed:
		token = secret.HashBase64URL(token)
	}
	return "one-time-token:" + token, err
}

// create stores a new token. The error is betterauth.ErrCancelWrite if a hook
// refuses that.
func (p *Plugin) create(ctx context.Context, s *betterauth.SessionUser) (string, error) {
	token := ""
	if p.config.NewToken != nil {
		var err error
		if token, err = p.config.NewToken(ctx, s); err != nil {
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

// GenerateResult is the output of API.Generate.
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

// VerifyInput is the input of API.Verify.
type VerifyInput struct {
	Token string `json:"token" doc:"The token to verify. Eg: \"some-token\""`
}

func (p *Plugin) verify(ctx context.Context, r *betterauth.Request, in *VerifyInput) (*betterauth.GetSessionResult, error) {
	id, err := p.identifier(ctx, in.Token)
	if err != nil {
		return nil, err
	}
	v, err := p.Auth().Verifications.Take(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		return nil, betterauth.StatusError(http.StatusBadRequest, "Invalid token")
	}
	if err != nil {
		return nil, err
	}
	s, err := p.Auth().Sessions.Get(ctx, v.Value)
	if errors.Is(err, db.ErrNotFound) {
		return nil, betterauth.StatusError(http.StatusBadRequest, "Session not found")
	}
	if err != nil {
		return nil, err
	}
	if !p.config.NoSessionCookie {
		if err := r.StartSession(ctx, s); err != nil {
			return nil, err
		}
	}
	// The browser keeps the cookies of an expired session until its next request,
	// which ends it like in the browser it came from.
	if s.Session.ExpiresAt.Before(time.Now()) {
		return nil, betterauth.StatusError(http.StatusBadRequest, "Session expired")
	}
	return &betterauth.GetSessionResult{Session: p.Auth().PublicSession(&s.Session), User: p.Auth().PublicUser(&s.User)}, nil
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
