package emailotp_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/text/unicode/norm"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
)

func TestResetPassword(t *testing.T) {
	t.Parallel()
	var done betterauthtest.Recorder[*betterauth.User]
	s := newServer(t, emailotp.Config{}, func(c *betterauth.Config) { c.EmailPassword.OnPasswordReset = done.Record })
	for path, password := range map[string]string{
		"/email-otp/request-password-reset": "changed-password", "/forget-password/email-otp": "changed-password-2",
	} {
		s.Client().Post(t, path, object{"email": strings.ToUpper(testUser.Email)}).Want(t, 200)
		m := s.mails.Last(t)
		if m.Email != testUser.Email || m.Purpose != emailotp.ResetPassword {
			t.Errorf("mail %+v", m)
		}
		if res := s.reset(t, "Test@Test.com", m.Code, password).Want(t, 200).Decode[betterauth.SuccessResult](t); !res.Success {
			t.Error("no success")
		}
		if !passwordWorks(t, s, testUser.Email, password) {
			t.Error("the new password does not work")
		}
	}
	// The code has proved the address, too.
	if u := done.Last(t); done.Len() != 2 || u.Email != testUser.Email || !u.EmailVerified || !s.user(t, testUser.Email).EmailVerified {
		t.Errorf("OnPasswordReset got %+v", done.All())
	}
	if passwordWorks(t, s, testUser.Email, testUser.Password) {
		t.Error("the old password works")
	}

	t.Run("refused password", func(t *testing.T) {
		code := s.send(t, testUser.Email, emailotp.ResetPassword)
		s.reset(t, testUser.Email, code, "short").WantError(t, 400, betterauth.ErrPasswordTooShort)
		s.reset(t, testUser.Email, code, strings.Repeat("a", 129)).WantError(t, 400, betterauth.ErrPasswordTooLong)
		s.reset(t, testUser.Email, code, "valid-password").Want(t, 200)
	})
	t.Run("user without a password", func(t *testing.T) {
		s.signIn(t, "new@example.com", s.send(t, "new@example.com", emailotp.SignIn)).Want(t, 200)
		s.reset(t, "new@example.com", s.send(t, "new@example.com", emailotp.ResetPassword), "password").Want(t, 200)
		if !passwordWorks(t, s, "new@example.com", "password") {
			t.Error("the password does not work")
		}
		id := s.user(t, "new@example.com").ID
		if acc, err := s.Accounts.Credential(t.Context(), id); err != nil || acc.AccountID != id || acc.ProviderID != betterauth.CredentialProvider {
			t.Errorf("account %+v, %v", acc, err)
		}
	})
	t.Run("no user", func(t *testing.T) {
		code, err := s.plugin.API.CreateCode.Call(t.Context(), emailotp.SendCodeInput{Email: "nobody@example.com", Purpose: emailotp.ResetPassword})
		if err != nil {
			t.Fatal(err)
		}
		s.reset(t, "nobody@example.com", code, "password").WantError(t, 400, betterauth.ErrUserNotFound)
	})
	t.Run("sessions end", func(t *testing.T) {
		s := newServer(t, emailotp.Config{}, func(c *betterauth.Config) { c.EmailPassword.RevokeSessionsOnReset = true })
		browser := s.SignIn(t)
		s.reset(t, testUser.Email, s.send(t, testUser.Email, emailotp.ResetPassword), "new-password").Want(t, 200)
		if current(t, browser) != nil {
			t.Error("still signed in")
		}
	})
}

// failingHasher refuses the password "pwned-password".
type failingHasher struct{ betterauthtest.Hasher }

func (h failingHasher) Hash(ctx context.Context, password string) (string, error) {
	if password == "pwned-password" {
		return "", errors.New("password rejected")
	}
	return h.Hasher.Hash(ctx, password)
}

// Whatever fails, either the whole reset happens or nothing of it, and then the
// code can be used again.
func TestResetPasswordFailures(t *testing.T) {
	t.Parallel()
	for _, database := range []string{"sqlite", "postgres"} {
		t.Run(database, func(t *testing.T) {
			t.Parallel()
			failing := ""
			fail := func(what string) error {
				if failing == what {
					return errors.New(what + " unavailable")
				}
				return nil
			}
			s := newServerOn(t, database, emailotp.Config{}, func(c *betterauth.Config) {
				c.EmailPassword.RevokeSessionsOnReset = true
				c.EmailPassword.Hasher = failingHasher{}
				c.DatabaseHooks.Session.BeforeDelete = func(context.Context, *betterauth.Session) error { return fail("sessions") }
				c.DatabaseHooks.User.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.User]) error { return fail("users") }
				c.EmailPassword.OnPasswordReset = func(_ context.Context, u *betterauth.User) error {
					if !u.EmailVerified {
						t.Error("OnPasswordReset got a user who is not verified")
					}
					return fail("callback")
				}
			})
			browser := s.SignIn(t)
			code := s.send(t, testUser.Email, emailotp.ResetPassword)
			for _, failing = range []string{"sessions", "users"} {
				s.reset(t, testUser.Email, code, "new-password").Want(t, 500)
				failing = ""
				if passwordWorks(t, s, testUser.Email, "new-password") || !passwordWorks(t, s, testUser.Email, testUser.Password) {
					t.Error("the password has changed")
				}
				if current(t, browser) == nil || s.user(t, testUser.Email).EmailVerified {
					t.Error("a part of the reset stayed")
				}
			}
			s.reset(t, testUser.Email, code, "pwned-password").Want(t, 500)
			s.reset(t, testUser.Email, code, "safe-password").Want(t, 200)
			if !passwordWorks(t, s, testUser.Email, "safe-password") || !s.user(t, testUser.Email).EmailVerified || current(t, browser) != nil {
				t.Error("the reset is not complete")
			}

			// The callback runs when everything is done.
			code = s.send(t, testUser.Email, emailotp.ResetPassword)
			failing = "callback"
			s.reset(t, testUser.Email, code, "last-password").Want(t, 500)
			if !passwordWorks(t, s, testUser.Email, "last-password") {
				t.Error("the reset was undone")
			}
		})
	}
}

// foldingDatabase finds addresses that only look alike, like a database whose
// collation ignores accents.
type foldingDatabase struct{ db.Opener }

func (o foldingDatabase) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	d, err := o.Opener.Open(ctx, opts)
	return foldingDriver{d}, err
}

type foldingDriver struct{ db.Driver }

func (d foldingDriver) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	if len(q.Where) != 1 || q.Where[0].Column == nil || q.Where[0].Column.Name != "email" {
		return d.Driver.Select(ctx, q)
	}
	c, email := *q, q.Where[0].Value.(string)
	c.Where = []db.Cond{q.Where[0]}
	c.Where[0].Op, c.Where[0].Value = db.OpIn, []any{email, norm.NFC.String(email), strings.ReplaceAll(norm.NFC.String(email), "á", "a")}
	return d.Driver.Select(ctx, &c)
}

// Some databases compare addresses without accents. A code for one address must
// not reset the password of the account with another one.
func TestLookalikeAddress(t *testing.T) {
	t.Parallel()
	inner := betterauthtest.Options{DisableTestUser: true}.New(t)
	s := newServer(t, emailotp.Config{}, func(c *betterauth.Config) { c.Database = foldingDatabase{inner.Config().Database} })
	const email, lookalike = "user@example.com", "user@exámple.com"
	s.signUp(t, email)
	s.mails.Reset()
	if u, err := s.DB().First[betterauth.User](t.Context(), db.Eq("email", lookalike)); err != nil || u.Email != email {
		t.Fatalf("the database does not fold: %+v, %v", u, err)
	}
	s.Client().Post(t, "/email-otp/request-password-reset", object{"email": lookalike}).Want(t, 400)
	if s.mails.Len() != 0 {
		t.Errorf("mails %+v", s.mails.All())
	}
	if _, err := s.Users.ByEmail(t.Context(), lookalike); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("ByEmail finds the account of another address: %v", err)
	}
	code := s.send(t, "User@Example.com", emailotp.ResetPassword)
	if to := s.mails.Last(t).Email; to != email {
		t.Errorf("mail to %q", to)
	}
	s.reset(t, lookalike, code, "replacement-password").Want(t, 400)
	if passwordWorks(t, s, email, "replacement-password") || !passwordWorks(t, s, email, "password1234") {
		t.Error("the password has changed")
	}
	s.reset(t, "User@Example.com", code, "rotated-password").Want(t, 200)
	if !passwordWorks(t, s, email, "rotated-password") {
		t.Error("the password has not changed")
	}

	u := &betterauth.User{Name: "Accent", Email: norm.NFC.String("accent@exámple.com")}
	if err := s.Users.Create(t.Context(), u, betterauth.ProvisioningSource{Method: "test"}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Users.ByEmail(t.Context(), norm.NFD.String(u.Email)); err != nil || got.ID != u.ID {
		t.Errorf("stored address in another normalization form: %+v, %v", got, err)
	}
}

func TestRequestEmailChange(t *testing.T) {
	t.Parallel()
	s := newServer(t, emailotp.Config{AllowEmailChange: true})
	s.signUp(t, "other-user@test.com")
	browser := s.SignIn(t)
	request := func(b *betterauthtest.Client, newEmail string) *betterauthtest.Reply {
		return b.Post(t, "/email-otp/request-email-change", object{"newEmail": newEmail})
	}
	free := request(browser, "New-Email@test.com").Want(t, 200)
	if m := s.mails.Last(t); m.Email != "new-email@test.com" || m.Purpose != emailotp.ChangeEmail || len(m.Code) != 6 {
		t.Errorf("mail %+v", m)
	}
	s.mails.Reset()
	if taken := request(browser, "other-user@test.com").Want(t, 200); string(taken.Body) != string(free.Body) || s.mails.Len() != 0 {
		t.Errorf("answers %s and %s, %d mails", free.Body, taken.Body, s.mails.Len())
	}
	if m := request(browser, "Test@test.com").Want(t, 400).Message(); m != "Email is the same" {
		t.Errorf("message %q", m)
	}
	request(browser, "bad").WantError(t, 400, betterauth.ErrInvalidEmail)

	stranger := s.Client()
	unauthorized := betterauth.NewError("UNAUTHORIZED", "")
	request(stranger, "x@test.com").WantError(t, 401, unauthorized)
	stranger.SetCookie("better-auth.session_token", "invalid-session-token")
	request(stranger, "x@test.com").WantError(t, 401, unauthorized)
	stranger.Post(t, "/email-otp/change-email", object{"newEmail": "x@test.com", "otp": "123456"}).WantError(t, 401, unauthorized)

	off := newServer(t, emailotp.Config{})
	browser = off.SignIn(t)
	for _, path := range []string{"/email-otp/request-email-change", "/email-otp/change-email"} {
		if m := browser.Post(t, path, object{"newEmail": "x@test.com", "otp": "1"}).Want(t, 400).Message(); m != "Change email with OTP is disabled" {
			t.Errorf("message %q", m)
		}
	}
}

func TestVerifyCurrentEmail(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newServer(t, emailotp.Config{AllowEmailChange: true, VerifyCurrentEmail: true})
		browser := s.SignIn(t)
		request := func(code string) *betterauthtest.Reply {
			return browser.Post(t, "/email-otp/request-email-change", object{"newEmail": "verified-change@test.com", "otp": code})
		}
		if m := request("").Want(t, 400).Message(); m != "OTP is required to verify current email" {
			t.Errorf("message %q", m)
		}
		request("123456").WantError(t, 400, emailotp.ErrInvalidCode) // none was asked for
		code := s.send(t, testUser.Email, emailotp.VerifyEmail)
		request("000000x").WantError(t, 400, emailotp.ErrInvalidCode)
		time.Sleep(6 * time.Minute)
		request(code).WantError(t, 400, emailotp.ErrCodeExpired)
		code = s.send(t, testUser.Email, emailotp.VerifyEmail)
		request(code).Want(t, 200)
		if m := s.mails.Last(t); m.Email != "verified-change@test.com" || m.Purpose != emailotp.ChangeEmail {
			t.Errorf("mail %+v", m)
		}
		request(code).WantError(t, 400, emailotp.ErrInvalidCode)
	})
}

func TestChangeEmail(t *testing.T) {
	t.Parallel()
	var before, after betterauthtest.Recorder[*betterauth.User]
	s := newServer(t, emailotp.Config{AllowEmailChange: true}, func(c *betterauth.Config) {
		c.EmailVerification.BeforeVerify, c.EmailVerification.AfterVerify = before.Record, after.Record
		c.Session.CookieCache.Enabled = true
	})
	request := func(b *betterauthtest.Client, newEmail string) string {
		t.Helper()
		n := s.mails.Len()
		b.Post(t, "/email-otp/request-email-change", object{"newEmail": newEmail}).Want(t, 200)
		if s.mails.Len() != n+1 {
			t.Fatal("no mail")
		}
		return s.mails.Last(t).Code
	}
	change := func(b *betterauthtest.Client, newEmail, code string) *betterauthtest.Reply {
		return b.Post(t, "/email-otp/change-email", object{"newEmail": newEmail, "otp": code})
	}
	browser := s.signUp(t, "user-to-change@test.com")
	code := request(browser, "Changed-Email@test.com")
	change(browser, "changed-email@test.com", code).Want(t, 200)
	if u := current(t, browser).User; u.Email != "changed-email@test.com" || !u.EmailVerified {
		t.Errorf("user in the session %+v", u)
	}
	if u := s.user(t, "changed-email@test.com"); !u.EmailVerified {
		t.Errorf("stored user %+v", u)
	}
	if before.Len() != 1 || before.Last(t).Email != "user-to-change@test.com" || after.Len() != 1 || after.Last(t).Email != "changed-email@test.com" || !after.Last(t).EmailVerified {
		t.Errorf("hooks got %+v and %+v", before.All(), after.All())
	}
	if m := change(browser, "changed-email@test.com", code).Want(t, 400).Message(); m != "Email is the same" {
		t.Errorf("message %q", m)
	}

	t.Run("wrong code or address", func(t *testing.T) {
		browser := s.signUp(t, "careful@test.com")
		code := request(browser, "requested@test.com")
		change(browser, "requested@test.com", "000000x").WantError(t, 400, emailotp.ErrInvalidCode)
		change(browser, "wrong@test.com", code).WantError(t, 400, emailotp.ErrInvalidCode)
		change(browser, "bad", code).WantError(t, 400, betterauth.ErrInvalidEmail)
		if u := current(t, browser).User; u.Email != "careful@test.com" {
			t.Errorf("user %+v", u)
		}
	})
	t.Run("address that was taken meanwhile", func(t *testing.T) {
		browser := s.signUp(t, "slow@test.com")
		code := request(browser, "wanted@test.com")
		s.signUp(t, "wanted@test.com")
		if m := change(browser, "wanted@test.com", code).Want(t, 400).Message(); m != "Email already in use" {
			t.Errorf("message %q", m)
		}
	})
}

// A code belongs to the account that asked for it, even if the two addresses of
// one change run together like those of another.
func TestChangeEmailBinding(t *testing.T) {
	t.Parallel()
	s := newServer(t, emailotp.Config{AllowEmailChange: true, GenerateCode: func(_ context.Context, r emailotp.CodeRequest) (string, error) {
		if r.Email == "y.org-target@example.com" {
			return "123456", nil
		}
		return "654321", nil
	}})
	first, second := s.signUp(t, "a@binding.test"), s.signUp(t, "a@binding.test-y.org")
	request := func(b *betterauthtest.Client, newEmail string) {
		b.Post(t, "/email-otp/request-email-change", object{"newEmail": newEmail}).Want(t, 200)
	}
	change := func(b *betterauthtest.Client, newEmail, code string) *betterauthtest.Reply {
		return b.Post(t, "/email-otp/change-email", object{"newEmail": newEmail, "otp": code})
	}
	request(first, "y.org-target@example.com")
	change(second, "target@example.com", "123456").WantError(t, 400, emailotp.ErrInvalidCode)
	change(second, "y.org-target@example.com", "123456").WantError(t, 400, emailotp.ErrInvalidCode)
	request(second, "target@example.com")
	change(second, "target@example.com", "123456").WantError(t, 400, emailotp.ErrInvalidCode)
	if u := current(t, second).User; u.Email != "a@binding.test-y.org" {
		t.Errorf("user %+v", u)
	}
	change(second, "target@example.com", "654321").Want(t, 200)
	if u := current(t, second).User; u.Email != "target@example.com" || !u.EmailVerified {
		t.Errorf("user %+v", u)
	}
}

func TestChangeEmailExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newServer(t, emailotp.Config{AllowEmailChange: true, ExpiresIn: time.Minute})
		browser := s.SignIn(t)
		browser.Post(t, "/email-otp/request-email-change", object{"newEmail": "late@test.com"}).Want(t, 200)
		time.Sleep(61 * time.Second)
		browser.Post(t, "/email-otp/change-email", object{"newEmail": "late@test.com", "otp": s.mails.Last(t).Code}).WantError(t, 400, emailotp.ErrCodeExpired)
	})
}

// watcher hears of resets like a plugin that has given out tokens.
type watcher struct {
	reset func(ctx context.Context, userID string) error
}

func (*watcher) ID() string { return "watcher" }
func (w *watcher) Register(reg *betterauth.Registry) error {
	reg.OnPasswordReset(w.reset)
	return nil
}

// Plugins hear of a reset when all of it is stored, and before the application.
func TestPluginsAfterReset(t *testing.T) {
	t.Parallel()
	var (
		s     *server
		steps []string
		fail  error
	)
	s = newServer(t, emailotp.Config{}, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, &watcher{func(_ context.Context, userID string) error {
			u, err := s.Users.Get(t.Context(), userID) // outside the transaction of the reset
			if err != nil || !u.EmailVerified {
				t.Errorf("user %+v, %v", u, err)
			}
			steps = append(steps, "plugin")
			return fail
		}})
		c.EmailPassword.OnPasswordReset = func(context.Context, *betterauth.User) error {
			steps = append(steps, "application")
			return nil
		}
	})
	s.reset(t, testUser.Email, s.send(t, testUser.Email, emailotp.ResetPassword), "new-password").Want(t, 200)
	if !slices.Equal(steps, []string{"plugin", "application"}) {
		t.Errorf("steps %v", steps)
	}
	steps, fail = nil, errors.New("token store unavailable")
	s.reset(t, testUser.Email, s.send(t, testUser.Email, emailotp.ResetPassword), "newer-password").Want(t, 500)
	if !slices.Equal(steps, []string{"plugin"}) || !passwordWorks(t, s, testUser.Email, "newer-password") {
		t.Errorf("steps %v", steps)
	}
}
