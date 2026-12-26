package phonenumber_test

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
)

// These tests are about numbers that the application or an administrator has set, so
// nobody has proved them yet.

func (s *server) user(t *testing.T, email string) *betterauth.User {
	t.Helper()
	u, err := s.Users.ByEmail(t.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// join returns a browser of a new user and the user, who has the number if it is not
// empty.
func (s *server) join(t *testing.T, email, number string) (*betterauthtest.Client, *betterauth.User) {
	t.Helper()
	browser := s.Client()
	browser.SignUp(t, betterauthtest.Credentials{Name: "X", Email: email, Password: "password-1234"})
	u := s.user(t, email)
	if number == "" {
		return browser, u
	}
	u, err := s.Users.Update(t.Context(), u.ID, db.Patch{"phoneNumber": number})
	if err != nil {
		t.Fatal(err)
	}
	return browser, u
}

const proofCookie = "better-auth.phone_credential_proof"

func proofOf(r *betterauthtest.Reply) *cookie.Cookie {
	for _, c := range r.Cookies() {
		if c.Name == proofCookie {
			return &c
		}
	}
	return nil
}

// bring returns a new browser with a proof.
func (s *server) bring(proof string) *betterauthtest.Client {
	browser := s.Client()
	browser.SetCookie(proofCookie, proof)
	return browser
}

func TestVerifyClaimedNumber(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]phonenumber.Config{
		"own codes":    {SignUp: signUp},
		"custom codes": {SignUp: signUp, VerifyCode: func(context.Context, phonenumber.Message) (bool, error) { return true, nil }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newServer(t, c, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true })
			owner, u := s.join(t, "owner@example.com", number)
			stranger, _ := s.join(t, "stranger@example.com", "")
			revoked := owner.Clone()
			if err := s.Sessions.DeleteByUser(t.Context(), u.ID); err != nil {
				t.Fatal(err)
			}
			owner.SignIn(t, "owner@example.com", "password-1234")

			for who, browser := range map[string]*betterauthtest.Client{"nobody": s.Client(), "somebody else": stranger, "a revoked session": revoked} {
				for _, more := range []object{{}, {"disableSession": true}} {
					in := object{"phoneNumber": number, "code": s.send(t, number)}
					for k, v := range more {
						in[k] = v
					}
					browser.Post(t, "/phone-number/verify", in).WantError(t, 400, phonenumber.ErrPendingVerification)
					if c.VerifyCode == nil {
						s.verify(t, number, in["code"].(string)).WantError(t, 400, phonenumber.ErrCodeNotFound)
					}
					if phonenumber.Verified(s.user(t, u.Email)) || s.verified.Len() != 0 {
						t.Errorf("%s has verified the number", who)
					}
				}
			}

			res := owner.Post(t, "/phone-number/verify", object{"phoneNumber": number, "code": s.send(t, number), "disableSession": true}).Want(t, 200).Decode[session](t)
			if res.Token != nil || res.User.ID != u.ID || !phonenumber.Verified(&res.User) || s.verified.Len() != 1 {
				t.Errorf("result %+v, OnVerify ran %d times", res, s.verified.Len())
			}
			// From now on the number itself is a way to sign in.
			if res := s.verify(t, number, s.send(t, number)).Want(t, 200).Decode[session](t); res.Token == nil || res.User.ID != u.ID {
				t.Errorf("result %+v", res)
			}
			// And a new one still creates a user.
			if res := s.verify(t, other, s.send(t, other)).Want(t, 200).Decode[session](t); res.User.ID == u.ID || !phonenumber.Verified(&res.User) {
				t.Errorf("result %+v", res)
			}
		})
	}
}

func TestMoveClaimedNumber(t *testing.T) {
	t.Parallel()
	refuse := false
	s := newServer(t, phonenumber.Config{}, func(c *betterauth.Config) {
		c.DatabaseHooks.User.BeforeUpdate = func(_ context.Context, u *betterauth.Update[betterauth.User]) error {
			if refuse && u.Set["phoneNumberVerified"] == true {
				return betterauth.ErrCancelWrite
			}
			return nil
		}
	})
	claimant, _ := s.join(t, "claimant@example.com", number)
	owner, u := s.join(t, "owner@example.com", "")
	prove := func(b *betterauthtest.Client) *betterauthtest.Reply {
		t.Helper()
		return b.Post(t, "/phone-number/verify", object{"phoneNumber": number, "code": s.send(t, number), "updatePhoneNumber": true})
	}

	refuse = true
	prove(owner).WantError(t, 500, betterauth.ErrFailedToUpdateUser)
	wantNumber(t, s.user(t, "claimant@example.com"), number, false)
	wantNumber(t, s.user(t, "owner@example.com"), "", false)
	refuse = false

	if res := prove(owner).Want(t, 200).Decode[session](t); res.User.ID != u.ID || s.verified.Len() != 1 {
		t.Errorf("result %+v", res)
	}
	wantNumber(t, s.user(t, "claimant@example.com"), "", false)
	wantNumber(t, s.user(t, "owner@example.com"), number, true)
	prove(claimant).WantError(t, 400, phonenumber.ErrPhoneNumberExists)

	// A claim of one's own is no obstacle.
	self, _ := s.join(t, "self@example.com", other)
	self.Post(t, "/phone-number/verify", object{"phoneNumber": other, "code": s.send(t, other), "updatePhoneNumber": true}).Want(t, 200)
	wantNumber(t, s.user(t, "self@example.com"), other, true)
}

func TestCredentialProof(t *testing.T) {
	t.Parallel()
	newServer := func(t *testing.T, c phonenumber.Config, configure ...func(*betterauth.Config)) *server {
		c.RequireVerification = true
		return newServer(t, c, configure...)
	}
	attempt := func(t *testing.T, s *server, browser *betterauthtest.Client, number string) *betterauthtest.Reply {
		t.Helper()
		return browser.Post(t, "/sign-in/phone-number", object{"phoneNumber": number, "password": "password-1234"}).WantError(t, 401, phonenumber.ErrNotVerified)
	}
	verify := func(t *testing.T, browser *betterauthtest.Client, number, code string) *betterauthtest.Reply {
		t.Helper()
		return browser.Post(t, "/phone-number/verify", object{"phoneNumber": number, "code": code})
	}
	t.Run("success", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, phonenumber.Config{})
		_, u := s.join(t, "owner@example.com", number)
		browser := s.Client()
		// A wrong password says nothing about the number and sends nothing.
		r := browser.Post(t, "/sign-in/phone-number", object{"phoneNumber": number, "password": "wrong-password"}).WantError(t, 401, phonenumber.ErrInvalidNumberOrPassword)
		if s.sent.Len() != 0 || len(r.Cookies()) != 0 {
			t.Errorf("codes %+v, cookies %v", s.sent.All(), r.Cookies())
		}
		proof := proofOf(attempt(t, s, browser, number))
		if proof == nil || proof.MaxAge != 5*time.Minute || !proof.HTTPOnly {
			t.Fatalf("cookie %+v", proof)
		}
		rows, err := s.DB().Find[betterauth.Verification](t.Context(), db.HasPrefix("identifier", "phone-credential-proof:"))
		if err != nil || len(rows) != 1 || rows[0].Value != `{"userId":"`+u.ID+`","phoneNumber":"`+number+`"}` {
			t.Fatalf("values %+v, %v", rows, err)
		}
		code := s.sent.Last(t).Code
		r = verify(t, browser, number, code).Want(t, 200)
		if res := r.Decode[session](t); res.Token == nil || res.User.ID != u.ID || !phonenumber.Verified(&res.User) {
			t.Errorf("result %+v", res)
		}
		if gone := proofOf(r); gone == nil || gone.MaxAge >= 0 {
			t.Errorf("cookie %+v", gone)
		}
		if n, err := s.DB().Count[betterauth.Verification](t.Context()); n != 0 || err != nil {
			t.Errorf("%d values are left, %v", n, err)
		}
		s.signIn(t, number, "password-1234").Want(t, 200)
	})
	t.Run("of another user", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, phonenumber.Config{})
		s.join(t, "first@example.com", number)
		s.join(t, "second@example.com", other)
		browser := s.Client()
		attempt(t, s, browser, number)
		again := browser.Clone()
		if gone := proofOf(verify(t, browser, other, s.send(t, other)).WantError(t, 400, phonenumber.ErrPendingVerification)); gone == nil || gone.MaxAge >= 0 {
			t.Errorf("cookie %+v", gone)
		}
		wantNumber(t, s.user(t, "second@example.com"), other, false)
		// It is good for one attempt.
		verify(t, again, number, s.send(t, number)).WantError(t, 400, phonenumber.ErrPendingVerification)
	})
	t.Run("of a number that has changed", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, phonenumber.Config{})
		_, u := s.join(t, "owner@example.com", number)
		browser := s.Client()
		attempt(t, s, browser, number)
		if _, err := s.Users.Update(t.Context(), u.ID, db.Patch{"phoneNumber": other}); err != nil {
			t.Fatal(err)
		}
		verify(t, browser, other, s.send(t, other)).WantError(t, 400, phonenumber.ErrPendingVerification)
	})
	t.Run("another value in the cookie", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, phonenumber.Config{})
		s.join(t, "owner@example.com", number)
		for _, change := range []func(proof string) string{
			func(string) string { return "phone-credential-proof:made-up" },
			func(proof string) string { return proof + "x" },
		} {
			browser := s.Client()
			attempt(t, s, browser, number)
			verify(t, s.bring(change(browser.Cookie(proofCookie))), number, s.sent.Last(t).Code).WantError(t, 400, phonenumber.ErrPendingVerification)
		}
	})
	t.Run("lifetime", func(t *testing.T) {
		t.Parallel()
		for expires, want := range map[time.Duration]time.Duration{time.Minute: time.Minute, time.Hour: 5 * time.Minute} {
			synctest.Test(t, func(t *testing.T) {
				s := newServer(t, phonenumber.Config{ExpiresIn: expires})
				s.join(t, "owner@example.com", number)
				browser := s.Client()
				proof := proofOf(attempt(t, s, browser, number))
				if proof.MaxAge != want {
					t.Errorf("cookie %+v", proof)
				}
				late := s.bring(browser.Cookie(proofCookie))
				time.Sleep(want + time.Second)
				verify(t, late, number, s.send(t, number)).WantError(t, 400, phonenumber.ErrPendingVerification)
			})
		}
	})
	t.Run("refused by a hook", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, phonenumber.Config{}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(_ context.Context, v *betterauth.Verification) error {
				if strings.HasPrefix(v.Identifier, "phone-credential-proof:") {
					return betterauth.ErrCancelWrite
				}
				return nil
			}
		})
		s.join(t, "owner@example.com", number)
		r := s.signIn(t, number, "password-1234").WantError(t, 500, betterauth.ErrFailedToCreateVerification)
		if s.sent.Len() != 0 || proofOf(r) != nil {
			t.Errorf("codes %+v, cookies %v", s.sent.All(), r.Cookies())
		}
	})
	t.Run("nothing to send with", func(t *testing.T) {
		t.Parallel()
		p := phonenumber.New(phonenumber.Config{RequireVerification: true})
		s := &server{Instance: betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{p} }), plugin: p}
		s.join(t, "owner@example.com", number)
		s.signIn(t, number, "wrong-password").WantError(t, 401, phonenumber.ErrInvalidNumberOrPassword)
		if r := s.signIn(t, number, "password-1234").WantError(t, 501, phonenumber.ErrSendNotImplemented); len(r.Cookies()) != 0 {
			t.Errorf("cookies %v", r.Cookies())
		}
		if n, err := s.DB().Count[betterauth.Verification](t.Context()); n != 0 || err != nil {
			t.Errorf("%d values, %v", n, err)
		}
	})
}

// The number of somebody who has never proved it does not reset the password.
func TestResetClaimedNumber(t *testing.T) {
	t.Parallel()
	s := newServer(t, phonenumber.Config{})
	s.join(t, "owner@example.com", number)
	r := s.Client().Post(t, "/phone-number/request-password-reset", object{"phoneNumber": number}).Want(t, 200)
	unknown := s.Client().Post(t, "/phone-number/request-password-reset", object{"phoneNumber": other}).Want(t, 200)
	if s.resets.Len() != 0 || string(r.Body) != string(unknown.Body) {
		t.Errorf("codes %+v, answers %s and %s", s.resets.All(), r.Body, unknown.Body)
	}
	code := s.stored(t, "phone-number-reset-"+number)[:6]
	s.reset(t, number, code, "new-password").WantError(t, 400, phonenumber.ErrPendingVerification)
	s.Client().SignIn(t, "owner@example.com", "password-1234")
}

func TestPluginsAfterReset(t *testing.T) {
	t.Parallel()
	watch := &watcher{}
	s := newServer(t, phonenumber.Config{SignUp: signUp}, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, watch) })
	s.register(t, number)
	s.reset(t, number, s.requestReset(t, number), "new-password").Want(t, 200)
	u, err := s.DB().First[betterauth.User](t.Context(), db.Eq("phoneNumber", number))
	if err != nil {
		t.Fatal(err)
	}
	if watch.Len() != 1 || watch.Last(t) != u.ID {
		t.Errorf("the plugin heard of %v, want %s", watch.All(), u.ID)
	}
}

// watcher records which passwords were reset.
type watcher struct {
	betterauthtest.Recorder[string]
}

func (*watcher) ID() string { return "watcher" }
func (w *watcher) Register(reg *betterauth.Registry) error {
	reg.OnPasswordReset(w.Record)
	return nil
}
