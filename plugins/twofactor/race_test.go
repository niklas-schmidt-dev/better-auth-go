package twofactor_test

import (
	"context"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
)

// busyHasher runs meanwhile once, after it has checked a password.
type busyHasher struct {
	betterauthtest.Hasher
	meanwhile func()
}

func (h *busyHasher) Verify(ctx context.Context, hash, password string) (bool, error) {
	ok, err := h.Hasher.Verify(ctx, hash, password)
	if f := h.meanwhile; f != nil {
		h.meanwhile = nil
		f()
	}
	return ok, err
}

// TestRevokedDuringChange ends all sessions while one of them changes the second
// factor. The change replaces the token of its session, which must not bring back
// one that was revoked.
func TestRevokedDuringChange(t *testing.T) {
	t.Parallel()
	for name, storage := range map[string]func(*betterauth.Config){"database": func(*betterauth.Config) {}, "secondary storage": func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() }} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hasher := &busyHasher{}
			s := newServer(t, twofactor.Config{}, storage, func(c *betterauth.Config) { c.EmailPassword.Hasher = hasher })
			thief := s.SignedIn(t)
			hasher.meanwhile = func() {
				if err := s.Sessions.DeleteByUser(t.Context(), s.user(t).ID); err != nil {
					t.Fatal(err)
				}
			}
			thief.Post(t, "/two-factor/enable", object{"password": user.Password, "method": "otp"}).Want(t, 401)
			if n := s.sessions(t); n != 0 {
				t.Errorf("%d sessions", n)
			}
			if twofactor.Enabled(s.user(t)) {
				t.Error("the change was stored")
			}
		})
	}
}
