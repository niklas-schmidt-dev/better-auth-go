package username_test

import (
	"context"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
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

// TestSignInDuringPasswordReset replaces the password and ends all sessions while
// somebody signs in with the old one.
func TestSignInDuringPasswordReset(t *testing.T) {
	t.Parallel()
	hasher := &busyHasher{}
	srv, _ := newServer(t, username.Config{}, func(c *betterauth.Config) {
		c.EmailPassword.Hasher, c.EmailPassword.RevokeSessionsOnReset = hasher, true
	})
	signUp(t, srv, "owner@example.com", object{"username": "owner"})
	u, err := srv.Users.ByEmail(t.Context(), "owner@example.com")
	if err != nil {
		t.Fatal(err)
	}
	hasher.meanwhile = func() {
		hash, err := hasher.Hash(t.Context(), "another-password")
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.ResetPassword(t.Context(), u.ID, hash, nil); err != nil {
			t.Fatal(err)
		}
	}
	signIn := func(password string) *betterauthtest.Reply {
		return srv.Client().Post(t, "/sign-in/username", object{"username": "owner", "password": password})
	}
	signIn(password).WantError(t, 401, username.ErrInvalidUsernameOrPassword)
	if list, err := srv.Sessions.ByUser(t.Context(), u.ID, true); err != nil || len(list) != 0 {
		t.Errorf("%d sessions, %v", len(list), err)
	}
	signIn("another-password").Want(t, 200)
}
