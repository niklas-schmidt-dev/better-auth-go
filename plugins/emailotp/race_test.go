package emailotp_test

import (
	"context"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
)

// slowHasher runs meanwhile while it hashes a password.
type slowHasher struct {
	betterauthtest.Hasher
	meanwhile func()
}

func (h *slowHasher) Hash(ctx context.Context, password string) (string, error) {
	if h.meanwhile != nil {
		h.meanwhile()
	}
	return h.Hasher.Hash(ctx, password)
}

// TestResetPasswordRace switches the account to somebody else's address after the
// code for the own one was accepted. The code says nothing about the new address.
func TestResetPasswordRace(t *testing.T) {
	t.Parallel()
	hasher := &slowHasher{}
	s := newServer(t, emailotp.Config{}, func(c *betterauth.Config) {
		c.User.ChangeEmail.Enabled, c.User.ChangeEmail.UpdateWithoutVerification = true, true
		c.EmailPassword.Hasher = hasher
	})
	const own, victim = "attacker@evil.example", "victim@corp.example"
	browser := s.Client()
	browser.SignUp(t, betterauthtest.Credentials{Name: "Mallory", Email: own, Password: "password-of-mallory"}).Want(t, 200)
	code := s.send(t, own, emailotp.ResetPassword)
	hasher.meanwhile = func() { browser.Post(t, "/change-email", object{"newEmail": victim}).Want(t, 200) }
	s.reset(t, own, code, "another-password").Want(t, 200)
	u, err := s.Users.ByEmail(t.Context(), victim)
	if err != nil {
		t.Fatal(err)
	}
	if u.EmailVerified {
		t.Errorf("%s is verified", u.Email)
	}
}
