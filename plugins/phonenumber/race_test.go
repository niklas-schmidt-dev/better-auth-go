package phonenumber_test

import (
	"context"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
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
	s := newServer(t, phonenumber.Config{}, func(c *betterauth.Config) {
		c.EmailPassword.Hasher, c.EmailPassword.RevokeSessionsOnReset = hasher, true
	})
	u, err := s.Users.ByEmail(t.Context(), testUser.Email)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Users.Update(t.Context(), u.ID, db.Patch{"phoneNumber": number, "phoneNumberVerified": true}); err != nil {
		t.Fatal(err)
	}
	hasher.meanwhile = func() {
		hash, err := hasher.Hash(t.Context(), "another-password")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ResetPassword(t.Context(), u.ID, hash, nil); err != nil {
			t.Fatal(err)
		}
	}
	s.signIn(t, number, testUser.Password).WantError(t, 401, phonenumber.ErrInvalidNumberOrPassword)
	if list, err := s.Sessions.ByUser(t.Context(), u.ID, true); err != nil || len(list) != 0 {
		t.Errorf("%d sessions, %v", len(list), err)
	}
	s.signIn(t, number, "another-password").Want(t, 200)
}
