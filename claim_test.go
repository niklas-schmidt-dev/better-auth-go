package betterauth_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// claimer is a plugin that takes part in claims.
type claimer struct {
	betterauth.Base
	run func(ctx context.Context, u *betterauth.Update[betterauth.User]) error
}

func (*claimer) ID() string { return "claimer" }

func (p *claimer) Register(reg *betterauth.Registry) error {
	reg.OnClaim(p.run)
	reg.CheckUsers(func(_ context.Context, u *betterauth.User) error {
		if u.Name == "Mallory" {
			return betterauth.ErrInvalidUser.WithStatus(http.StatusForbidden)
		}
		return nil
	})
	return nil
}

func TestOnClaim(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, run func(ctx context.Context, u *betterauth.Update[betterauth.User]) error) (*betterauthtest.Instance, *betterauth.User, *betterauthtest.Client) {
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{&claimer{run: run}} })
		browser := srv.Client()
		browser.SignUp(t, betterauthtest.Credentials{Name: "Early", Email: "claim@example.com", Password: "password-1234"}).Want(t, 200)
		u, err := srv.Users.ByEmail(t.Context(), "claim@example.com")
		if err != nil {
			t.Fatal(err)
		}
		return srv, u, browser
	}
	t.Run("changes the user", func(t *testing.T) {
		t.Parallel()
		srv, u, _ := setup(t, func(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
			row, err := u.Load(ctx)
			if err == nil && row.EmailVerified {
				err = errors.New("the user is claimed already")
			}
			u.Set["name"] = "was " + row.Name
			return err
		})
		if got, err := srv.Users.ClaimEmail(t.Context(), u); err != nil || !got.EmailVerified || got.Name != "was Early" {
			t.Errorf("%+v, %v", got, err)
		}
	})
	t.Run("an error stops it", func(t *testing.T) {
		t.Parallel()
		refused := errors.New("not now")
		srv, u, _ := setup(t, func(context.Context, *betterauth.Update[betterauth.User]) error {
			err := refused
			refused = nil
			return err
		})
		if got, err := srv.Users.ClaimEmail(t.Context(), u); err == nil {
			t.Errorf("claimed %+v", got)
		}
		if got, err := srv.Users.Get(t.Context(), u.ID); err != nil || got.EmailVerified {
			t.Errorf("%+v, %v", got, err)
		}
		if got, err := srv.Users.ClaimEmail(t.Context(), u); err != nil || !got.EmailVerified {
			t.Errorf("%+v, %v", got, err)
		}
	})
	t.Run("ends sessions that start in between", func(t *testing.T) {
		t.Parallel()
		token := ""
		var auth *betterauthtest.Instance
		srv, u, _ := setup(t, func(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
			row, err := u.Load(ctx)
			if err != nil {
				return err
			}
			s, err := auth.Sessions.Create(ctx, betterauth.SessionParams{UserID: row.ID})
			if err == nil {
				token = s.Token
			}
			return err
		})
		auth = srv
		if _, err := srv.Users.ClaimEmail(t.Context(), u); err != nil {
			t.Fatal(err)
		}
		if s, err := srv.Sessions.Get(t.Context(), token); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("%+v, %v", s, err)
		}
	})
}

func TestUsersCheck(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{&claimer{run: func(context.Context, *betterauth.Update[betterauth.User]) error { return nil }}}
	})
	if err := srv.Users.Check(t.Context(), &betterauth.User{Name: "Ada"}); err != nil {
		t.Error(err)
	}
	if err := srv.Users.Check(t.Context(), &betterauth.User{Name: "Mallory"}); !errors.Is(err, betterauth.ErrInvalidUser) {
		t.Error(err)
	}
}

// A link that changes the address outlives the session it was requested in.
func TestEmailChangeAcrossVerification(t *testing.T) {
	t.Parallel()
	const before, after = "old@example.com", "new@example.com"
	setup := func(t *testing.T) (*betterauthtest.Instance, *betterauthtest.Client, *betterauth.User, string) {
		var mails betterauthtest.Recorder[betterauth.VerificationMail]
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.User.ChangeEmail.Enabled = true
			c.EmailVerification.Send = mails.Record
			c.Session.CookieCache.Enabled = true
		})
		browser := srv.Client()
		browser.SignUp(t, betterauthtest.Credentials{Name: "Ada", Email: before, Password: "password-1234"}).Want(t, 200)
		browser.Post(t, "/change-email", map[string]any{"newEmail": after}).Want(t, 200)
		u, err := srv.Users.ByEmail(t.Context(), before)
		if err != nil {
			t.Fatal(err)
		}
		return srv, browser, u, mails.Last(t).URL
	}
	address := func(t *testing.T, srv *betterauthtest.Instance, u *betterauth.User) string {
		t.Helper()
		u, err := srv.Users.Get(t.Context(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return u.Email
	}
	t.Run("not verified", func(t *testing.T) {
		t.Parallel()
		srv, _, u, link := setup(t)
		srv.Client().Open(t, link).Want(t, http.StatusFound)
		if got := address(t, srv, u); got != after {
			t.Errorf("the address is %s", got)
		}
	})
	t.Run("verified by the same user", func(t *testing.T) {
		t.Parallel()
		srv, browser, u, link := setup(t)
		if _, err := srv.Users.Update(t.Context(), u.ID, db.Patch{"emailVerified": true}); err != nil {
			t.Fatal(err)
		}
		browser.Open(t, link).Want(t, http.StatusFound)
		if got := address(t, srv, u); got != after {
			t.Errorf("the address is %s", got)
		}
	})
	t.Run("claimed", func(t *testing.T) {
		t.Parallel()
		srv, browser, u, link := setup(t)
		if _, err := srv.Users.ClaimEmail(t.Context(), u); err != nil {
			t.Fatal(err)
		}
		// Its session is still in the cookie cache.
		for _, c := range []*betterauthtest.Client{browser, srv.Client()} {
			if got := c.Open(t, link).Want(t, http.StatusFound).Location(); got != "/?error=INVALID_TOKEN" {
				t.Errorf("location %s", got)
			}
		}
		if got := address(t, srv, u); got != before {
			t.Errorf("the address is %s", got)
		}
	})
}
