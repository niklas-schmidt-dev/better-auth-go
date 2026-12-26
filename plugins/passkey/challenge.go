package passkey

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const challengeLifetime = 5 * time.Minute

type ceremony string

const (
	registering    ceremony = "registration"
	authenticating ceremony = "authentication"
)

// challenge is a stored challenge. Both ceremonies use the same cookie, so each
// checks that the challenge was made for it.
type challenge struct {
	Type     ceremony `json:"type"`
	Source   *source  `json:"registrationSource,omitzero"`
	Expected string   `json:"expectedChallenge"`
	User     User     `json:"userData"`
	// Context is absent when signing in and null if a registration has none.
	Context **string `json:"context,omitzero"`
}

// source tells how a registration began that needs no session: with one, or with
// Registration.ResolveUser.
type source struct {
	Type string `json:"type"` // "session" or "resolver"
	// TokenHash identifies the session. Values are readable by hooks and exports,
	// so the token itself does not belong there.
	TokenHash string `json:"tokenHash,omitzero"`
}

func sourceOf(s *betterauth.SessionUser) *source {
	if s == nil {
		return &source{Type: "resolver"}
	}
	return &source{Type: "session", TokenHash: secret.HashBase64URL(s.Session.Token)}
}

// matches reports whether the registration goes on like it began.
func (src *source) matches(s *betterauth.SessionUser) bool {
	switch {
	case src == nil:
		return false
	case src.Type == "resolver":
		return true
	}
	return src.Type == "session" && s != nil && secret.Equal(src.TokenHash, secret.HashBase64URL(s.Session.Token))
}

func newChallenge() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

// store keeps a challenge and gives the browser the cookie for it.
func (p *Plugin) store(ctx context.Context, r *betterauth.Request, c *challenge) error {
	value, err := jsonx.Marshal(c)
	if err != nil {
		return err
	}
	id := secret.RandomString(32)
	err = p.Auth().Verifications.Create(ctx, &betterauth.Verification{
		Identifier: id, Value: string(value), ExpiresAt: time.Now().Add(challengeLifetime),
	})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return betterauth.ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
	}
	if err != nil {
		return err
	}
	k := r.NewCookie(p.config.ChallengeCookie, challengeLifetime)
	k.Value = id
	return r.SetSignedCookie(k)
}

// take uses the challenge of the browser up. Of several requests at the same time
// only one gets it.
func (p *Plugin) take(ctx context.Context, r *betterauth.Request, want ceremony) (*challenge, error) {
	missing := ErrChallengeNotFound.WithStatus(http.StatusBadRequest)
	id, ok := r.SignedCookie(r.NewCookie(p.config.ChallengeCookie, 0).Name)
	if !ok {
		return nil, missing
	}
	v, err := p.Auth().Verifications.Take(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		return nil, missing
	}
	if err != nil {
		return nil, err
	}
	c := &challenge{}
	if err := jsonx.Unmarshal([]byte(v.Value), c); err != nil || c.Type != want || c.Expected == "" {
		return nil, missing
	}
	return c, nil
}
