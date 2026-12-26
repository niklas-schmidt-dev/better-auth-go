package betterauth_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

type passwordMails = betterauthtest.Recorder[betterauth.ResetPasswordMail]

// passwordServer starts a server that sends reset mails to the recorder.
func passwordServer(t *testing.T, configure ...func(*betterauth.Config)) (*betterauthtest.Instance, *passwordMails) {
	t.Helper()
	mails := &passwordMails{}
	return betterauthtest.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.EmailPassword.SendResetPassword = mails.Record
	}}, configure...)...), mails
}

func passwordRequestReset(t *testing.T, srv *betterauthtest.Instance, mails *passwordMails, email string) string {
	t.Helper()
	srv.Client().Post(t, "/request-password-reset", map[string]any{"email": email, "redirectTo": "/reset"}).Want(t, http.StatusOK)
	return mails.Last(t).Token
}

func passwordReset(t *testing.T, srv *betterauthtest.Instance, token, password string) *betterauthtest.Reply {
	t.Helper()
	return srv.Client().Post(t, "/reset-password", map[string]any{"newPassword": password, "token": token})
}

// passwordWorks tells whether the test user can sign in with a password.
func passwordWorks(t *testing.T, srv *betterauthtest.Instance, password string) bool {
	t.Helper()
	r := srv.Client().Post(t, "/sign-in/email", signInBody(betterauthtest.TestUser().Email, password))
	if r.Status != http.StatusOK {
		r.WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidEmailOrPassword)
	}
	return r.Status == http.StatusOK
}

func passwordSignedIn(t *testing.T, c *betterauthtest.Client) bool {
	t.Helper()
	return c.Get(t, "/get-session").Want(t, http.StatusOK).Decode[*betterauth.SessionUser](t) != nil
}

func TestRequestPasswordReset(t *testing.T) {
	t.Parallel()
	const message = "If this email exists in our system, check your email for the reset link"
	user := betterauthtest.TestUser()

	t.Run("mails a link", func(t *testing.T) {
		t.Parallel()
		srv, mails := passwordServer(t)
		redirectTo := "http://localhost:3000?foo=bar&baz=qux"
		r := srv.Client().Post(t, "/request-password-reset", map[string]any{"email": strings.ToUpper(user.Email), "redirectTo": redirectTo}).Want(t, http.StatusOK)
		if got := r.Decode[betterauth.RequestPasswordResetResult](t); !got.Status || got.Message != message {
			t.Errorf("reply %+v", got)
		}
		m := mails.Last(t)
		if !regexp.MustCompile(`^[a-zA-Z0-9]{24}$`).MatchString(m.Token) || m.User.Email != user.Email {
			t.Errorf("mail %+v", m)
		}
		if want := srv.BaseURL + "/reset-password/" + m.Token + "?callbackURL=http%3A%2F%2Flocalhost%3A3000%3Ffoo%3Dbar%26baz%3Dqux"; m.URL != want {
			t.Errorf("link %s, want %s", m.URL, want)
		}
		srv.Client().Post(t, "/request-password-reset", map[string]any{"email": user.Email}).Want(t, http.StatusOK)
		if m := mails.Last(t); !strings.HasSuffix(m.URL, "?callbackURL=") {
			t.Errorf("link without a page %s", m.URL)
		}
	})
	t.Run("does not reveal who has an account", func(t *testing.T) {
		t.Parallel()
		vetoed, mailer := false, false
		srv, mails := passwordServer(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error {
				if vetoed {
					return betterauth.ErrCancelWrite
				}
				return nil
			}
		})
		if mailer = true; mailer {
			mails.Fail(errors.New("failed to send email"))
		}
		request := func(email string) string {
			return string(srv.Client().Post(t, "/request-password-reset", map[string]any{"email": email}).Want(t, http.StatusOK).Body)
		}
		known, unknown := request(user.Email), request("missing@test.com")
		vetoed = true
		if refused := request(user.Email); known != unknown || known != refused || !strings.Contains(known, message) {
			t.Errorf("replies %s, %s, %s", known, unknown, refused)
		}
		if mails.Len() != 1 {
			t.Errorf("%d mails", mails.Len())
		}
	})
	t.Run("refuses", func(t *testing.T) {
		t.Parallel()
		srv, _ := passwordServer(t)
		srv.Client().Post(t, "/request-password-reset", map[string]any{"email": user.Email, "redirectTo": "http://malicious.com"}).
			WantError(t, http.StatusForbidden, betterauth.ErrInvalidRedirectURL)
		srv.Client().Post(t, "/request-password-reset", map[string]any{"email": "nobody"}).WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
		off := betterauthtest.New(t)
		if r := off.Client().Post(t, "/request-password-reset", map[string]any{"email": user.Email}).Want(t, http.StatusBadRequest); r.Code() != "RESET_PASSWORD_DISABLED" {
			t.Errorf("without a sender: %s", r.Body)
		}
	})
}

func TestResetPasswordLink(t *testing.T) {
	t.Parallel()
	srv, mails := passwordServer(t)
	token := passwordRequestReset(t, srv, mails, betterauthtest.TestUser().Email)
	for name, tt := range map[string]struct{ path, want string }{
		"relative page":       {token + "?callbackURL=/reset", "http://localhost:3000/reset?token=" + token},
		"page with a query":   {token + "?callbackURL=" + url.QueryEscape("/reset?a=1&token=x#top"), "http://localhost:3000/reset?a=1&token=" + token + "#top"},
		"full URL":            {token + "?callbackURL=" + url.QueryEscape("http://localhost:3000/reset"), "http://localhost:3000/reset?token=" + token},
		"wrong token":         {"wrong?callbackURL=/reset", "http://localhost:3000/reset?error=INVALID_TOKEN"},
		"no page":             {token + "?callbackURL=", "http://localhost:3000/api/auth/error?error=INVALID_TOKEN"},
		"page of a stranger":  {token + "?callbackURL=http%3A%2F%2Fmalicious.com", ""},
		"parameter is absent": {token, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := srv.Client().Open(t, "/reset-password/"+tt.path)
			switch {
			case tt.want != "":
				if r.Want(t, http.StatusFound); r.Location() != tt.want {
					t.Errorf("leads to %s, want %s", r.Location(), tt.want)
				}
			case strings.Contains(tt.path, "malicious"):
				r.WantError(t, http.StatusForbidden, betterauth.ErrInvalidCallbackURL)
			default:
				r.WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
			}
		})
	}
}

func TestResetPassword(t *testing.T) {
	t.Parallel()
	user := betterauthtest.TestUser()

	t.Run("changes the password once", func(t *testing.T) {
		t.Parallel()
		var reset betterauthtest.Recorder[*betterauth.User]
		srv, mails := passwordServer(t, func(c *betterauth.Config) { c.EmailPassword.OnPasswordReset = reset.Record })
		browser := srv.SignIn(t)
		u := signUpUser(t, srv, user.Email)
		if _, err := srv.DB().Update[betterauth.Account](t.Context(), db.Patch{"updatedAt": time.Now().Add(-time.Hour)}, db.Eq("userId", u.ID)); err != nil {
			t.Fatal(err)
		}
		token := passwordRequestReset(t, srv, mails, user.Email)
		// The link survives a password that is refused.
		passwordReset(t, srv, token, "short").WantError(t, http.StatusBadRequest, betterauth.ErrPasswordTooShort)
		passwordReset(t, srv, token, strings.Repeat("x", 129)).WantError(t, http.StatusBadRequest, betterauth.ErrPasswordTooLong)
		passwordReset(t, srv, "wrong", "new-password").WantError(t, http.StatusBadRequest, betterauth.ErrInvalidToken)
		srv.Client().Post(t, "/reset-password", map[string]any{"newPassword": "new-password"}).WantError(t, http.StatusBadRequest, betterauth.ErrInvalidToken)

		r := srv.Client().Post(t, "/reset-password?token="+token, map[string]any{"newPassword": "new-password"}).Want(t, http.StatusOK)
		if !r.Decode[betterauth.StatusResult](t).Status || reset.Len() != 1 || reset.Last(t).ID != u.ID {
			t.Errorf("reply %s, callback got %v", r.Body, reset.All())
		}
		passwordReset(t, srv, token, "another-password").WantError(t, http.StatusBadRequest, betterauth.ErrInvalidToken)
		if passwordWorks(t, srv, user.Password) || !passwordWorks(t, srv, "new-password") {
			t.Error("the password is not the new one")
		}
		account, err := srv.Accounts.Credential(t.Context(), u.ID)
		if err != nil || time.Since(account.UpdatedAt) > time.Minute {
			t.Errorf("account %+v, %v", account, err)
		}
		if !passwordSignedIn(t, browser) {
			t.Error("the session has ended")
		}
	})
	t.Run("of concurrent requests one wins", func(t *testing.T) {
		t.Parallel()
		srv, mails := passwordServer(t)
		token := passwordRequestReset(t, srv, mails, user.Email)
		passwords := [2]string{"legitimate-password", "attacker-password"}
		var replies [2]*betterauthtest.Reply
		var wg sync.WaitGroup
		for i, p := range passwords {
			wg.Go(func() { replies[i] = passwordReset(t, srv, token, p) })
		}
		wg.Wait()
		winner := 0
		if replies[1].Status == http.StatusOK {
			winner = 1
		}
		replies[winner].Want(t, http.StatusOK)
		replies[1-winner].WantError(t, http.StatusBadRequest, betterauth.ErrInvalidToken)
		if !passwordWorks(t, srv, passwords[winner]) || passwordWorks(t, srv, passwords[1-winner]) {
			t.Error("the password is not that of the winner")
		}
	})
	t.Run("expires", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			mails := &passwordMails{}
			srv := betterauthtest.Options{Database: "memory"}.New(t, func(c *betterauth.Config) {
				c.EmailPassword.SendResetPassword, c.EmailPassword.ResetTokenExpiresIn = mails.Record, 10*time.Second
			})
			token := passwordRequestReset(t, srv, mails, user.Email)
			time.Sleep(9 * time.Second)
			if r := srv.Client().Open(t, mails.Last(t).URL); !strings.HasSuffix(r.Location(), "/reset?token="+token) {
				t.Errorf("leads to %s", r.Location())
			}
			passwordReset(t, srv, token, "new-password").Want(t, http.StatusOK)
			token = passwordRequestReset(t, srv, mails, user.Email)
			time.Sleep(11 * time.Second)
			if r := srv.Client().Open(t, mails.Last(t).URL); !strings.HasSuffix(r.Location(), "/reset?error=INVALID_TOKEN") {
				t.Errorf("leads to %s", r.Location())
			}
			passwordReset(t, srv, token, "other-password").WantError(t, http.StatusBadRequest, betterauth.ErrInvalidToken)
		})
	})
	t.Run("adds a password to a user without one", func(t *testing.T) {
		t.Parallel()
		srv, mails := passwordServer(t)
		u := betterauth.User{Name: "s", Email: "social@test.com"}
		if err := srv.Users.Create(t.Context(), &u, betterauth.ProvisioningSource{Method: "oauth", ProviderID: "google"}); err != nil {
			t.Fatal(err)
		}
		passwordReset(t, srv, passwordRequestReset(t, srv, mails, u.Email), "new-password").Want(t, http.StatusOK)
		srv.Client().SignIn(t, u.Email, "new-password")
	})
	t.Run("for a deleted user", func(t *testing.T) {
		t.Parallel()
		srv, mails := passwordServer(t)
		token := passwordRequestReset(t, srv, mails, user.Email)
		if err := srv.Users.Delete(t.Context(), signUpUser(t, srv, user.Email).ID); err != nil {
			t.Fatal(err)
		}
		passwordReset(t, srv, token, "new-password").WantError(t, http.StatusBadRequest, betterauth.ErrUserNotFound)
	})
}

// passwordNoTransactions is a database that cannot roll back.
type passwordNoTransactions struct{ db.Opener }

func (o passwordNoTransactions) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	d, err := o.Opener.Open(ctx, opts)
	return passwordPlainDriver{d}, err
}

type passwordPlainDriver struct{ db.Driver }

func (passwordPlainDriver) Begin(context.Context) (db.Tx, error) { return nil, db.ErrNoTransactions }

func TestResetPasswordFailures(t *testing.T) {
	t.Parallel()
	broken := errors.New("unavailable")
	setup := func(t *testing.T, configure ...func(*betterauth.Config)) (srv *betterauthtest.Instance, browser *betterauthtest.Client, token string) {
		srv, mails := passwordServer(t, append(configure, func(c *betterauth.Config) { c.EmailPassword.RevokeSessionsOnReset = true })...)
		return srv, srv.SignIn(t), passwordRequestReset(t, srv, mails, betterauthtest.TestUser().Email)
	}

	t.Run("nothing fails", func(t *testing.T) {
		t.Parallel()
		srv, browser, token := setup(t)
		passwordReset(t, srv, token, "new-password").Want(t, http.StatusOK)
		if passwordSignedIn(t, browser) {
			t.Error("the session goes on")
		}
	})
	t.Run("sessions cannot be revoked", func(t *testing.T) {
		t.Parallel()
		fail := false
		srv, browser, token := setup(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Session.BeforeDelete = func(context.Context, *betterauth.Session) error {
				if fail {
					return broken
				}
				return nil
			}
		})
		fail = true
		passwordReset(t, srv, token, "new-password").Want(t, http.StatusInternalServerError)
		if passwordWorks(t, srv, "new-password") || !passwordWorks(t, srv, betterauthtest.TestUser().Password) || !passwordSignedIn(t, browser) {
			t.Error("the failure has left traces")
		}
		fail = false
		passwordReset(t, srv, token, "new-password").Want(t, http.StatusOK)
		if !passwordWorks(t, srv, "new-password") {
			t.Error("the second attempt had no effect")
		}
	})
	t.Run("password is compromised", func(t *testing.T) {
		t.Parallel()
		srv, _, token := setup(t, func(c *betterauth.Config) { c.EmailPassword.Hasher = passwordPicky{} })
		if r := passwordReset(t, srv, token, "pwned-password").Want(t, http.StatusBadRequest); r.Code() != "PASSWORD_COMPROMISED" {
			t.Errorf("%s", r.Body)
		}
		passwordReset(t, srv, token, "safe-password").Want(t, http.StatusOK)
	})
	t.Run("password cannot be stored", func(t *testing.T) {
		t.Parallel()
		srv, browser, token := setup(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Account.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.Account]) error { return broken }
		})
		passwordReset(t, srv, token, "new-password").Want(t, http.StatusInternalServerError)
		if !passwordSignedIn(t, browser) || !passwordWorks(t, srv, betterauthtest.TestUser().Password) {
			t.Error("the failure has left traces")
		}
	})
	t.Run("password cannot be stored and nothing rolls back", func(t *testing.T) {
		t.Parallel()
		srv, browser, token := setup(t, func(c *betterauth.Config) {
			c.Database, c.SecondaryStorage, c.Session.StoreInDatabase = passwordNoTransactions{memory.New()}, db.NewMemoryKV(), true
			c.DatabaseHooks.Account.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.Account]) error { return broken }
		})
		passwordReset(t, srv, token, "new-password").Want(t, http.StatusInternalServerError)
		if passwordSignedIn(t, browser) {
			t.Error("a cached session is still valid")
		}
		if !passwordWorks(t, srv, betterauthtest.TestUser().Password) {
			t.Error("the old password is gone")
		}
	})
	t.Run("callback fails", func(t *testing.T) {
		t.Parallel()
		srv, browser, token := setup(t, func(c *betterauth.Config) {
			c.EmailPassword.OnPasswordReset = func(context.Context, *betterauth.User) error { return broken }
		})
		passwordReset(t, srv, token, "new-password").Want(t, http.StatusInternalServerError)
		if passwordSignedIn(t, browser) || !passwordWorks(t, srv, "new-password") {
			t.Error("the reset is not complete")
		}
	})
}

// passwordPicky refuses to hash compromised passwords, like a plugin.
type passwordPicky struct{ betterauthtest.Hasher }

func (h passwordPicky) Hash(ctx context.Context, password string) (string, error) {
	if strings.HasPrefix(password, "pwned") {
		return "", &betterauth.Error{Status: http.StatusBadRequest, Code: "PASSWORD_COMPROMISED", Message: "Password is compromised"}
	}
	return h.Hasher.Hash(ctx, password)
}

// TestPasswordResetHook is about Registry.OnPasswordReset.
func TestPasswordResetHook(t *testing.T) {
	t.Parallel()
	first, second := errors.New("first failed"), errors.New("second failed")
	var calls []string
	fail := map[string]error{}
	var srv *betterauthtest.Instance
	hook := func(name string) betterauth.Plugin {
		return &pipePlugin{name, func(reg *betterauth.Registry) {
			reg.OnPasswordReset(func(ctx context.Context, userID string) error {
				sessions, err := srv.Sessions.ByUser(ctx, userID)
				if err != nil || db.InTransaction(ctx) || len(sessions) != 0 {
					t.Errorf("%s: %d sessions, %v", name, len(sessions), err)
				}
				if r, ok := betterauth.RequestFrom(ctx); !ok || r.Path != "/reset-password" {
					t.Errorf("%s: no request", name)
				}
				calls = append(calls, name+" "+userID)
				return fail[name]
			})
		}}
	}
	srv, mails := passwordServer(t, func(c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{hook("a"), hook("b")}
		c.EmailPassword.RevokeSessionsOnReset = true
		c.EmailPassword.OnPasswordReset = func(_ context.Context, u *betterauth.User) error {
			calls = append(calls, "application "+u.ID)
			return nil
		}
	})
	user := betterauthtest.TestUser().Email
	u, err := srv.Users.ByEmail(t.Context(), user)
	if err != nil {
		t.Fatal(err)
	}
	reset := func(password string, status int, want ...string) *betterauthtest.Reply {
		t.Helper()
		calls = nil
		r := passwordReset(t, srv, passwordRequestReset(t, srv, mails, user), password).Want(t, status)
		for i := range want {
			want[i] += " " + u.ID
		}
		if !slices.Equal(calls, want) {
			t.Errorf("calls %q, want %q", calls, want)
		}
		if !passwordWorks(t, srv, password) {
			t.Error("the new password does not work")
		}
		return r
	}
	reset("password-1", 200, "a", "b", "application")
	// Without a session.
	if err := srv.Sessions.DeleteByUser(t.Context(), u.ID); err != nil {
		t.Fatal(err)
	}
	reset("password-2", 200, "a", "b", "application")
	fail["a"], fail["b"] = first, second
	reset("password-3", 500, "a", "b")
	// An answer for the client is one.
	fail["a"] = betterauth.NewError("TRY_LATER", "Try later").WithStatus(503)
	reset("password-4", 503, "a", "b")

	calls = nil
	passwordReset(t, srv, "unknown", "password-5").WantError(t, 400, betterauth.ErrInvalidToken)
	if len(calls) != 0 {
		t.Errorf("calls %q", calls)
	}
}

func TestVerifyPassword(t *testing.T) {
	t.Parallel()
	h := &passwordCounter{}
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.EmailPassword.Hasher = h })
	signedIn := betterauth.WithHeader(srv.SignIn(t).Header())
	verify := func(password string, opts ...betterauth.CallOption) error {
		res, err := srv.API.VerifyPassword.Call(t.Context(), betterauth.VerifyPasswordInput{Password: password}, opts...)
		if err == nil && !res.Status {
			t.Error("status is false")
		}
		return err
	}
	if err := verify(betterauthtest.TestUser().Password, signedIn); err != nil {
		t.Error(err)
	}
	passwordWantError(t, verify("wrong-password", signedIn), http.StatusBadRequest, betterauth.ErrInvalidPassword)
	passwordWantStatus(t, verify(betterauthtest.TestUser().Password, betterauth.WithHeader(http.Header{})), http.StatusUnauthorized)
	before := h.work()
	passwordWantError(t, verify(strings.Repeat("x", 129), signedIn), http.StatusBadRequest, betterauth.ErrPasswordTooLong)
	if h.work() != before {
		t.Error("a password that is too long was hashed")
	}
}

func passwordWantStatus(t *testing.T, err error, status int) {
	t.Helper()
	if e, ok := errors.AsType[*betterauth.Error](err); !ok || e.Status != status {
		t.Errorf("error %v, want status %d", err, status)
	}
}

func passwordWantError(t *testing.T, err error, status int, want *betterauth.Error) {
	t.Helper()
	if passwordWantStatus(t, err, status); !errors.Is(err, want) {
		t.Errorf("error %v, want %v", err, want)
	}
}

func TestSetPassword(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	browser := srv.SignIn(t)
	set := func(password string) error {
		_, err := srv.API.SetPassword.Call(t.Context(), betterauth.SetPasswordInput{NewPassword: password}, betterauth.WithHeader(browser.Header()))
		return err
	}
	u := signUpUser(t, srv, betterauthtest.TestUser().Email)
	account, err := srv.Accounts.Credential(t.Context(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	passwordWantError(t, set("new-password"), http.StatusBadRequest, betterauth.ErrPasswordAlreadySet)
	passwordWantError(t, set("short"), http.StatusBadRequest, betterauth.ErrPasswordTooShort)

	for name, prepare := range map[string]func() error{
		"account without a password": func() error {
			_, err := srv.Accounts.Update(t.Context(), account.ID, db.Patch{"password": nil})
			return err
		},
		"no account": func() error { return srv.Accounts.DeleteByUser(t.Context(), u.ID) },
	} {
		if err := prepare(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := set("password of " + name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		accounts, err := srv.Accounts.ByUser(t.Context(), u.ID)
		if err != nil || len(accounts) != 1 || accounts[0].AccountID != u.ID {
			t.Errorf("%s: accounts %+v, %v", name, accounts, err)
		}
		if !passwordWorks(t, srv, "password of "+name) {
			t.Errorf("%s: the password does not work", name)
		}
		account = &accounts[0]
	}
}

func TestChangePassword(t *testing.T) {
	t.Parallel()
	user := betterauthtest.TestUser()
	change := func(t *testing.T, c *betterauthtest.Client, current, next string, revoke bool) *betterauthtest.Reply {
		t.Helper()
		return c.Post(t, "/change-password", map[string]any{"currentPassword": current, "newPassword": next, "revokeOtherSessions": revoke})
	}
	type reply struct {
		Token *string        `json:"token"`
		User  map[string]any `json:"user"`
	}

	t.Run("keeps the sessions", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		browser, other := srv.SignIn(t), srv.SignIn(t)
		u := signUpUser(t, srv, user.Email)
		if _, err := srv.DB().Update[betterauth.Account](t.Context(), db.Patch{"updatedAt": time.Now().Add(-time.Hour)}, db.Eq("userId", u.ID)); err != nil {
			t.Fatal(err)
		}
		change(t, browser, "wrong-password", "new-password", false).WantError(t, http.StatusBadRequest, betterauth.ErrInvalidPassword)
		change(t, browser, user.Password, "short", false).WantError(t, http.StatusBadRequest, betterauth.ErrPasswordTooShort)
		if passwordWorks(t, srv, "new-password") {
			t.Error("a refused change had an effect")
		}
		r := change(t, browser, user.Password, "new-password", false).Want(t, http.StatusOK)
		if got := r.Decode[reply](t); got.Token != nil || got.User["email"] != user.Email || len(r.Cookies()) > 0 {
			t.Errorf("reply %s, cookies %v", r.Body, r.Cookies())
		}
		if !passwordSignedIn(t, browser) || !passwordSignedIn(t, other) || !passwordWorks(t, srv, "new-password") || passwordWorks(t, srv, user.Password) {
			t.Error("unexpected state after the change")
		}
		if account, err := srv.Accounts.Credential(t.Context(), u.ID); err != nil || time.Since(account.UpdatedAt) > time.Minute {
			t.Errorf("account %+v, %v", account, err)
		}
		change(t, srv.Client(), user.Password, "new-password", false).Want(t, http.StatusUnauthorized)
	})
	t.Run("ends other sessions", func(t *testing.T) {
		t.Parallel()
		for name, configure := range map[string]func(*betterauth.Config){
			"database":          nil,
			"cookie cache":      func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true },
			"secondary storage": func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() },
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				srv := betterauthtest.New(t, configure)
				browser := srv.SignIn(t)
				before := browser.Clone()
				got := change(t, browser, user.Password, "new-password", true).Want(t, http.StatusOK).Decode[reply](t)
				now := browser.Get(t, "/get-session").Want(t, http.StatusOK).Decode[*betterauth.SessionUser](t)
				if got.Token == nil || now == nil || now.Session.Token != *got.Token {
					t.Fatalf("token %v, session %+v", got.Token, now)
				}
				sessions, err := srv.Sessions.ByUser(t.Context(), now.User.ID)
				if err != nil || len(sessions) != 1 || sessions[0].Token != *got.Token {
					t.Errorf("sessions %+v, %v", sessions, err)
				}
				if name == "cookie cache" {
					// The copy in the cookie outlives the session, but not for
					// operations that matter.
					change(t, before, "new-password", "third-password", false).Want(t, http.StatusUnauthorized)
				} else if passwordSignedIn(t, before) {
					t.Error("the session from before is still valid")
				}
			})
		}
	})
	t.Run("fails without traces", func(t *testing.T) {
		t.Parallel()
		broken := errors.New("unavailable")
		for name, hook := range map[string]func(*betterauth.DatabaseHooks, func() error){
			"sessions cannot be revoked": func(h *betterauth.DatabaseHooks, fail func() error) {
				h.Session.BeforeDelete = func(context.Context, *betterauth.Session) error { return fail() }
			},
			"password cannot be stored": func(h *betterauth.DatabaseHooks, fail func() error) {
				h.Account.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.Account]) error { return fail() }
			},
			"session cannot be created": func(h *betterauth.DatabaseHooks, fail func() error) {
				h.Session.BeforeCreate = func(context.Context, *betterauth.Session) error { return fail() }
			},
			"session is vetoed": func(h *betterauth.DatabaseHooks, fail func() error) {
				h.Session.BeforeCreate = func(context.Context, *betterauth.Session) error {
					if fail() != nil {
						return betterauth.ErrCancelWrite
					}
					return nil
				}
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var failing bool
				srv := betterauthtest.New(t, func(c *betterauth.Config) {
					hook(&c.DatabaseHooks, func() error {
						if failing {
							return broken
						}
						return nil
					})
				})
				browser := srv.SignIn(t)
				failing = true
				r := change(t, browser, user.Password, "new-password", true).Want(t, http.StatusInternalServerError)
				if failing = false; len(r.Cookies()) > 0 {
					t.Errorf("cookies %v", r.Cookies())
				}
				if !passwordSignedIn(t, browser) || passwordWorks(t, srv, "new-password") || !passwordWorks(t, srv, user.Password) {
					t.Error("the failure has left traces")
				}
			})
		}
	})
	t.Run("secondary storage fails", func(t *testing.T) {
		t.Parallel()
		kv := signUpBrokenKV{db.NewMemoryKV(), new(atomic.Bool)}
		kv.works.Store(true)
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.SecondaryStorage = kv })
		browser := srv.SignIn(t)
		kv.works.Store(false)
		change(t, browser, user.Password, "new-password", true).Want(t, http.StatusInternalServerError)
		kv.works.Store(true)
		if passwordWorks(t, srv, "new-password") || !passwordWorks(t, srv, user.Password) {
			t.Error("the password has changed")
		}
	})
	t.Run("user without a password", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		browser := srv.SignIn(t)
		if err := srv.Accounts.DeleteByUser(t.Context(), signUpUser(t, srv, user.Email).ID); err != nil {
			t.Fatal(err)
		}
		change(t, browser, user.Password, "new-password", false).WantError(t, http.StatusBadRequest, betterauth.ErrCredentialAccountNotFound)
	})
	t.Run("too long", func(t *testing.T) {
		t.Parallel()
		h := &passwordCounter{}
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.EmailPassword.Hasher = h })
		browser := srv.SignIn(t)
		before := h.work()
		change(t, browser, strings.Repeat("x", 129), "new-password", false).WantError(t, http.StatusBadRequest, betterauth.ErrPasswordTooLong)
		change(t, browser, user.Password, strings.Repeat("x", 129), false).WantError(t, http.StatusBadRequest, betterauth.ErrPasswordTooLong)
		if h.work() != before {
			t.Error("a password that is too long was hashed")
		}
	})
	t.Run("nothing is cached if the transaction fails", func(t *testing.T) {
		t.Parallel()
		writes := signUpCountingKV{db.NewMemoryKV(), new(atomic.Int32)}
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.SecondaryStorage, c.Session.StoreInDatabase = writes, true })
		browser := srv.SignIn(t)
		before, broken := writes.writes.Load(), errors.New("commit failed")
		err := srv.DB().InTx(t.Context(), func(ctx context.Context) error {
			_, err := srv.API.ChangePassword.Call(ctx, betterauth.ChangePasswordInput{CurrentPassword: user.Password, NewPassword: "new-password", RevokeOtherSessions: true}, betterauth.WithHeader(browser.Header()))
			return errors.Join(err, broken)
		})
		if e, ok := errors.AsType[*betterauth.Error](err); ok || !errors.Is(err, broken) {
			t.Fatal(e, err)
		}
		if n := writes.writes.Load() - before; n != 0 || !passwordSignedIn(t, browser) {
			t.Errorf("%d writes after a rollback", n)
		}
	})
}

// The exported helpers are what plugins confirm operations with.
func TestPasswordPolicy(t *testing.T) {
	t.Parallel()
	h := &passwordCounter{}
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.EmailPassword.Hasher = h })
	with := signUpUser(t, srv, betterauthtest.TestUser().Email).ID
	without := betterauth.User{Name: "s", Email: "social@test.com"}
	if err := srv.Users.Create(t.Context(), &without, betterauth.ProvisioningSource{Method: "admin"}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, user, password string
		ok                   bool
		work                 int32
	}{
		{"right", with, betterauthtest.TestUser().Password, true, 1},
		{"wrong", with, "wrong-password", false, 1},
		{"empty", with, "", false, 0},
		{"no password account", without.ID, "wrong-password", false, 1},
	} {
		before := h.work()
		err := srv.ConfirmPassword(t.Context(), tt.user, tt.password)
		if n := h.work() - before; n != tt.work {
			t.Errorf("%s: %d hashes, want %d", tt.name, n, tt.work)
		}
		if tt.ok && err != nil {
			t.Errorf("%s: %v", tt.name, err)
		} else if !tt.ok {
			passwordWantError(t, err, http.StatusBadRequest, betterauth.ErrInvalidPassword)
		}
	}
	for user, want := range map[string]bool{with: true, without.ID: false, "nobody": false} {
		if got, err := srv.Accounts.HasPassword(t.Context(), user); got != want || err != nil {
			t.Errorf("%s has a password: %t, %v", user, got, err)
		}
	}
}
