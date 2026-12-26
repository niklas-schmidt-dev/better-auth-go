package phonenumber

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// A code proves control of a number, but not that an account with this number belongs
// to the caller, as long as the account has never proved it. Who has just signed in
// with the password, and was refused because of that, gets a cookie that names a
// verification value with the user and the number. It is good for one code.

const (
	proofCookie  = "phone_credential_proof"
	proofPrefix  = "phone-credential-proof:"
	proofMaximum = 5 * time.Minute
)

func (p *Plugin) proofLifetime() time.Duration { return min(p.config.ExpiresIn, proofMaximum) }

// proofOf is the value of a proof. Other servers with the same database compare the
// text, so the order of the members matters.
func proofOf(user *betterauth.User) (string, error) {
	text, err := jsonx.Marshal(struct {
		UserID      string `json:"userId"`
		PhoneNumber string `json:"phoneNumber"`
	}{user.ID, PhoneNumber(user)})
	return string(text), err
}

// proveCredential gives the browser the proof that it knows the password of the user.
func (p *Plugin) proveCredential(ctx context.Context, r *betterauth.Request, user *betterauth.User) error {
	value, err := proofOf(user)
	if err != nil {
		return err
	}
	c := r.NewCookie(proofCookie, p.proofLifetime())
	c.Value = proofPrefix + secret.RandomString(32)
	err = p.Auth().Verifications.Create(ctx, &betterauth.Verification{Identifier: c.Value, Value: value, ExpiresAt: time.Now().Add(p.proofLifetime())})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return betterauth.ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
	}
	if err != nil {
		return err
	}
	return r.SetSignedCookie(c)
}

// checkOwner returns an error unless the caller has a session of the user or, without
// any session, the proof of [Plugin.proveCredential], which it uses up.
func (p *Plugin) checkOwner(ctx context.Context, r *betterauth.Request, user *betterauth.User) error {
	refused := ErrPendingVerification.WithStatus(http.StatusBadRequest)
	s, err := r.AuthenticateStored(ctx)
	if err != nil {
		return err
	}
	if s != nil {
		if s.User.ID != user.ID {
			return refused
		}
		return nil
	}
	c := r.NewCookie(proofCookie, p.proofLifetime())
	identifier, ok := r.SignedCookie(c.Name)
	if !ok || !strings.HasPrefix(identifier, proofPrefix) {
		return refused
	}
	proof, err := p.Auth().Verifications.Take(ctx, identifier)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return err
	}
	if err := r.ExpireCookie(c); err != nil {
		return err
	}
	want, err := proofOf(user)
	if err != nil {
		return err
	}
	if proof == nil || proof.Value != want {
		return refused
	}
	return nil
}
