package phonenumber_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

type object = map[string]any

const (
	number = "+251911121314"
	other  = "+0123456789"
)

var testUser = betterauthtest.TestUser()

type server struct {
	*betterauthtest.Instance
	plugin   *phonenumber.Plugin
	sent     *betterauthtest.Recorder[phonenumber.Message]
	resets   *betterauthtest.Recorder[phonenumber.Message]
	verified *betterauthtest.Recorder[*betterauth.User]
}

func newServer(t *testing.T, c phonenumber.Config, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	return newServerOn(t, "", c, configure...)
}

func newServerOn(t *testing.T, database string, c phonenumber.Config, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	s := &server{
		sent: &betterauthtest.Recorder[phonenumber.Message]{}, resets: &betterauthtest.Recorder[phonenumber.Message]{},
		verified: &betterauthtest.Recorder[*betterauth.User]{},
	}
	if c.Send == nil {
		c.Send = s.sent.Record
	}
	c.SendReset, c.OnVerify = s.resets.Record, s.verified.Record
	s.plugin = phonenumber.New(c)
	s.Instance = betterauthtest.Options{Database: betterauthtest.Database(database)}.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, s.plugin)
	}}, configure...)...)
	return s
}

// signUp lets strangers sign up with their number.
var signUp = &phonenumber.SignUp{GenerateEmail: func(_ context.Context, number string) (string, error) {
	return "temp-" + number + "@example.com", nil
}}

func (s *server) send(t *testing.T, number string) string {
	t.Helper()
	n := s.sent.Len()
	reply := s.Client().Post(t, "/phone-number/send-otp", object{"phoneNumber": number}).Want(t, 200)
	if reply.Message() != "code sent" || s.sent.Len() != n+1 || s.sent.Last(t).PhoneNumber != number {
		t.Fatalf("answer %s, codes %+v", reply.Body, s.sent.All())
	}
	return s.sent.Last(t).Code
}

func (s *server) verify(t *testing.T, number, code string) *betterauthtest.Reply {
	t.Helper()
	return s.Client().Post(t, "/phone-number/verify", object{"phoneNumber": number, "code": code})
}

// register returns a browser of a new user who has verified the number.
func (s *server) register(t *testing.T, number string) *betterauthtest.Client {
	t.Helper()
	browser := s.Client()
	browser.Post(t, "/phone-number/verify", object{"phoneNumber": number, "code": s.send(t, number)}).Want(t, 200)
	return browser
}

func (s *server) requestReset(t *testing.T, number string) string {
	t.Helper()
	n := s.resets.Len()
	s.Client().Post(t, "/phone-number/request-password-reset", object{"phoneNumber": number}).Want(t, 200)
	if s.resets.Len() != n+1 {
		t.Fatal("no code was sent")
	}
	return s.resets.Last(t).Code
}

func (s *server) reset(t *testing.T, number, code, password string) *betterauthtest.Reply {
	t.Helper()
	return s.Client().Post(t, "/phone-number/reset-password", object{"phoneNumber": number, "otp": code, "newPassword": password})
}

func (s *server) signIn(t *testing.T, number, password string) *betterauthtest.Reply {
	t.Helper()
	return s.Client().Post(t, "/sign-in/phone-number", object{"phoneNumber": number, "password": password})
}

func (s *server) stored(t *testing.T, identifier string) string {
	t.Helper()
	v, err := s.Verifications.Get(t.Context(), identifier)
	if errors.Is(err, db.ErrNotFound) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return v.Value
}

// count returns the number of users with a number.
func (s *server) count(t *testing.T, number string) int {
	t.Helper()
	n, err := s.DB().Count[betterauth.User](t.Context(), db.Eq("phoneNumber", number))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// give sets the number of the test user without verifying it.
func (s *server) give(t *testing.T, number string, more ...db.Patch) *betterauth.User {
	t.Helper()
	u, err := s.Users.ByEmail(t.Context(), testUser.Email)
	if err != nil {
		t.Fatal(err)
	}
	set := db.Patch{"phoneNumber": number}
	for _, p := range more {
		for k, v := range p {
			set[k] = v
		}
	}
	if u, err = s.Users.Update(t.Context(), u.ID, set); err != nil {
		t.Fatal(err)
	}
	return u
}

type session struct {
	Status  bool               `json:"status"`
	Token   *string            `json:"token"`
	Session betterauth.Session `json:"session"`
	User    betterauth.User    `json:"user"`
}

func current(t *testing.T, browser *betterauthtest.Client) *session {
	t.Helper()
	return browser.Get(t, "/get-session").Want(t, 200).Decode[*session](t)
}

func wantNumber(t *testing.T, u *betterauth.User, number string, verified bool) {
	t.Helper()
	if phonenumber.PhoneNumber(u) != number || phonenumber.Verified(u) != verified {
		t.Errorf("number %q, verified %v, want %q, %v", phonenumber.PhoneNumber(u), phonenumber.Verified(u), number, verified)
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()
	s := newServer(t, phonenumber.Config{SignUp: signUp})
	code := s.send(t, number)
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		t.Errorf("code %q", code)
	}
	browser := s.Client()
	res := browser.Post(t, "/phone-number/verify", object{"phoneNumber": number, "code": code}).Want(t, 200).Decode[session](t)
	now := current(t, browser)
	if now == nil || !res.Status || res.Token == nil || *res.Token != now.Session.Token || now.User.Email != "temp-"+number+"@example.com" || now.User.Name != number {
		t.Fatalf("result %+v, session %+v", res, now)
	}
	wantNumber(t, &res.User, number, true)
	wantNumber(t, &now.User, number, true)
	if s.verified.Len() != 1 {
		t.Errorf("OnVerify ran %d times", s.verified.Len())
	}
	wantNumber(t, s.verified.Last(t), number, true)
	s.verify(t, number, code).WantError(t, 400, phonenumber.ErrCodeNotFound) // used

	t.Run("known user", func(t *testing.T) {
		browser := s.register(t, number)
		if again := current(t, browser); again.User.ID != now.User.ID {
			t.Errorf("another user: %+v", again.User)
		}
	})
	t.Run("without a session", func(t *testing.T) {
		reply := s.Client().Post(t, "/phone-number/verify", object{"phoneNumber": number, "code": s.send(t, number), "disableSession": true}).Want(t, 200)
		if res := reply.Decode[session](t); res.Token != nil || len(reply.Cookies()) != 0 {
			t.Errorf("result %+v, cookies %v", res, reply.Cookies())
		}
	})
	t.Run("name", func(t *testing.T) {
		s := newServer(t, phonenumber.Config{SignUp: &phonenumber.SignUp{GenerateEmail: signUp.GenerateEmail, GenerateName: func(_ context.Context, n string) (string, error) { return "User " + n, nil }}})
		if u := current(t, s.register(t, number)).User; u.Name != "User "+number {
			t.Errorf("name %q", u.Name)
		}
	})
	t.Run("strangers may not sign up", func(t *testing.T) {
		s := newServer(t, phonenumber.Config{})
		s.verify(t, number, s.send(t, number)).WantError(t, 400, phonenumber.ErrPhoneNumberUnknown)
	})
	t.Run("last of several codes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newServer(t, phonenumber.Config{SignUp: signUp})
			s.send(t, number)
			time.Sleep(time.Second)
			s.send(t, number)
			time.Sleep(time.Second)
			s.verify(t, number, s.send(t, number)).Want(t, 200)
		})
	})
	t.Run("expired", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newServer(t, phonenumber.Config{SignUp: signUp})
			code := s.send(t, number)
			time.Sleep(5*time.Minute + time.Millisecond)
			s.verify(t, number, code).WantError(t, 400, phonenumber.ErrCodeExpired)

			s = newServer(t, phonenumber.Config{SignUp: signUp, ExpiresIn: time.Minute, Digits: 4})
			if code = s.send(t, number); len(code) != 4 {
				t.Errorf("code %q", code)
			}
			time.Sleep(time.Minute + time.Millisecond)
			s.verify(t, number, code).WantError(t, 400, phonenumber.ErrCodeExpired)
		})
	})
	t.Run("additional columns", func(t *testing.T) {
		s := betterauthtest.Options{DisableTestUser: true}
		var sent betterauthtest.Recorder[phonenumber.Message]
		srv := s.New(t, func(c *betterauth.Config) {
			c.Plugins = []betterauth.Plugin{phonenumber.New(phonenumber.Config{Send: sent.Record, SignUp: signUp})}
			c.User.Table.Extra = []*db.Column{{Name: "lastName", Kind: db.KindString}, {Name: "dateOfBirth", Kind: db.KindTime, Nullable: true}}
		})
		verify := func(more object) *betterauthtest.Reply {
			srv.Client().Post(t, "/phone-number/send-otp", object{"phoneNumber": number}).Want(t, 200)
			body := object{"phoneNumber": number, "code": sent.Last(t).Code}
			for k, v := range more {
				body[k] = v
			}
			return srv.Client().Post(t, "/phone-number/verify", body)
		}
		verify(nil).WantError(t, 400, betterauth.ErrMissingField)
		verify(object{"lastName": "Doe", "phoneNumberVerified": true}).WantError(t, 400, betterauth.ErrFieldNotAllowed)
		if u := verify(object{"lastName": "Doe"}).Want(t, 200).Decode[session](t).User; u.Extra["lastName"] != "Doe" {
			t.Errorf("user %+v", u)
		}
	})
	t.Run("sign-up refused by policy", func(t *testing.T) {
		s := newServer(t, phonenumber.Config{SignUp: signUp}, func(c *betterauth.Config) {
			c.User.Validate = func(_ context.Context, src betterauth.Provisioning) error {
				if src.Method != "phone-number" {
					return nil
				}
				if src.Action != betterauth.ActionCreateUser {
					t.Errorf("action %q", src.Action)
				}
				return &betterauth.Rejection{Reason: "phone_blocked", Description: "Phone sign-up is not allowed"}
			}
		})
		if code := s.verify(t, number, s.send(t, number)).Want(t, 403).Code(); code != "phone_blocked" {
			t.Errorf("code %q", code)
		}
	})
	t.Run("writes refused by hooks", func(t *testing.T) {
		refuse := ""
		veto := func(what string) error {
			if refuse == what {
				return betterauth.ErrCancelWrite
			}
			return nil
		}
		s := newServer(t, phonenumber.Config{SignUp: signUp}, func(c *betterauth.Config) {
			c.DatabaseHooks.User.BeforeCreate = func(context.Context, *betterauth.User) error { return veto("user") }
			c.DatabaseHooks.User.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.User]) error { return veto("update") }
			c.DatabaseHooks.Session.BeforeCreate = func(context.Context, *betterauth.Session) error { return veto("session") }
		})
		refuse = "user"
		s.verify(t, number, s.send(t, number)).WantError(t, 500, betterauth.ErrFailedToCreateUser)
		refuse = "session"
		s.verify(t, number, s.send(t, number)).WantError(t, 500, betterauth.ErrFailedToCreateSession)
		refuse = "update"
		s.verify(t, number, s.send(t, number)).WantError(t, 500, betterauth.ErrFailedToUpdateUser)
	})
}

func TestUpdateNumber(t *testing.T) {
	t.Parallel()
	s := newServer(t, phonenumber.Config{SignUp: signUp})
	browser := s.register(t, number)
	s.verified.Reset()
	update := func(b *betterauthtest.Client, number string) *betterauthtest.Reply {
		return b.Post(t, "/phone-number/verify", object{"phoneNumber": number, "code": s.send(t, number), "updatePhoneNumber": true})
	}
	token := current(t, browser).Session.Token
	res := update(browser, other).Want(t, 200).Decode[session](t)
	if res.Token == nil || *res.Token != token {
		t.Errorf("result %+v", res)
	}
	wantNumber(t, &res.User, other, true)
	wantNumber(t, &current(t, browser).User, other, true)
	if s.verified.Len() != 1 {
		t.Errorf("OnVerify ran %d times", s.verified.Len())
	}
	wantNumber(t, s.verified.Last(t), other, true)

	update(browser, other).WantError(t, 400, phonenumber.ErrPhoneNumberExists)
	update(s.SignIn(t), other).WantError(t, 400, phonenumber.ErrPhoneNumberExists)
	update(s.Client(), "+15550000000").WantError(t, 401, betterauth.ErrUserNotFound)

	t.Run("revoked session in the cookie cache", func(t *testing.T) {
		s := newServer(t, phonenumber.Config{}, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true })
		browser := s.SignIn(t)
		if err := s.Sessions.DeleteByUser(t.Context(), current(t, browser).User.ID); err != nil {
			t.Fatal(err)
		}
		browser.Post(t, "/phone-number/verify", object{"phoneNumber": number, "code": s.send(t, number), "updatePhoneNumber": true}).
			WantError(t, 401, betterauth.ErrUserNotFound)
		if s.count(t, number) != 0 {
			t.Error("a revoked session has set the number")
		}
	})
	// An API key must not change how its owner signs in.
	t.Run("session that is not stored", func(t *testing.T) {
		var user *betterauth.User
		s := newServer(t, phonenumber.Config{}, func(c *betterauth.Config) {
			c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
				if r.Header.Get("X-Key") != "" {
					r.SetTransientSession(&betterauth.SessionUser{Session: betterauth.Session{Token: "key"}, User: *user})
				}
				return nil
			}
		})
		user = s.give(t, "+1")
		s.Client().Post(t, "/phone-number/verify", object{"phoneNumber": number, "code": s.send(t, number), "updatePhoneNumber": true},
			betterauthtest.WithHeader("X-Key", "1")).WantError(t, 401, betterauth.ErrUserNotFound)
		if s.count(t, number) != 0 {
			t.Error("the number was set")
		}
	})
	t.Run("release and claim", func(t *testing.T) {
		browser.Post(t, "/update-user", object{"phoneNumber": "+9876543210"}).WantError(t, 400, phonenumber.ErrCannotBeUpdated)
		wantNumber(t, &current(t, browser).User, other, true)
		browser.Post(t, "/update-user", object{"phoneNumber": nil}).Want(t, 200)
		u := current(t, browser).User
		if v, ok := u.Extra["phoneNumberVerified"]; !ok || v != false {
			t.Errorf("verified %v", v)
		}
		wantNumber(t, &u, "", false)
		claimer := s.SignIn(t)
		update(claimer, other).Want(t, 200)
		wantNumber(t, &current(t, claimer).User, other, true)
		wantNumber(t, &current(t, browser).User, "", false)
	})
	t.Run("request without a body", func(t *testing.T) {
		browser := s.SignIn(t)
		for _, body := range []any{nil, betterauthtest.Raw{ContentType: "application/json", Data: "null"}, betterauthtest.Raw{ContentType: "application/json", Data: `"phoneNumber"`}} {
			browser.Post(t, "/update-user", body).Want(t, 400)
		}
	})
}

func TestSendCode(t *testing.T) {
	t.Parallel()
	down := errors.New("SMS provider error")
	t.Run("failure", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, phonenumber.Config{Send: func(context.Context, phonenumber.Message) error { return down }})
		if reply := s.Client().Post(t, "/phone-number/send-otp", object{"phoneNumber": number}).Want(t, 500); len(reply.Body) != 0 {
			t.Errorf("body %s", reply.Body)
		}
	})
	t.Run("failure in the background", func(t *testing.T) {
		t.Parallel()
		called := make(chan struct{}, 1)
		s := newServer(t, phonenumber.Config{Send: func(context.Context, phonenumber.Message) error { called <- struct{}{}; return down }},
			func(c *betterauth.Config) { c.Advanced.RunInBackground = true })
		if m := s.Client().Post(t, "/phone-number/send-otp", object{"phoneNumber": number}).Want(t, 200).Message(); m != "code sent" {
			t.Errorf("message %q", m)
		}
		<-called
	})
	t.Run("not configured", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{phonenumber.New(phonenumber.Config{})} })
		srv.Client().Post(t, "/phone-number/send-otp", object{"phoneNumber": number}).WantError(t, 501, phonenumber.ErrSendNotImplemented)
	})
	t.Run("number", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, phonenumber.Config{Validate: func(_ context.Context, n string) (bool, error) {
			if n == "fail" {
				return false, down
			}
			return strings.HasPrefix(n, "+"), nil
		}})
		s.send(t, number)
		for _, path := range []string{"/phone-number/send-otp", "/sign-in/phone-number"} {
			s.Client().Post(t, path, object{"phoneNumber": "0170", "password": "password"}).WantError(t, 400, phonenumber.ErrInvalidPhoneNumber)
			s.Client().Post(t, path, object{"phoneNumber": "fail", "password": "password"}).Want(t, 500)
		}
	})
	t.Run("code refused by a hook", func(t *testing.T) {
		t.Parallel()
		refuse := false
		s := newServer(t, phonenumber.Config{RequireVerification: true}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error {
				if refuse {
					return betterauth.ErrCancelWrite
				}
				return nil
			}
		})
		s.give(t, number)
		refuse = true
		s.Client().Post(t, "/phone-number/send-otp", object{"phoneNumber": number}).WantError(t, 500, betterauth.ErrFailedToCreateVerification)
		s.signIn(t, number, testUser.Password).WantError(t, 500, betterauth.ErrFailedToCreateVerification)
		s.give(t, number, db.Patch{"phoneNumberVerified": true})
		request := func(number string) string {
			return string(s.Client().Post(t, "/phone-number/request-password-reset", object{"phoneNumber": number}).Want(t, 200).Body)
		}
		if known, unknown := request(number), request("+251900000000"); known != unknown {
			t.Errorf("answers %s and %s", known, unknown)
		}
		if s.sent.Len()+s.resets.Len() != 0 {
			t.Error("a code was sent that is not stored")
		}
	})
	t.Run("replacement refused after a concurrent send", func(t *testing.T) {
		t.Parallel()
		var s *server
		collide := true
		s = newServerOn(t, "memory", phonenumber.Config{}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(ctx context.Context, v *betterauth.Verification) error {
				if !collide {
					return nil
				}
				collide = false
				used := *v // under the same id, with no attempts left
				used.Value = "000000:3"
				return s.DB().InsertWithID(ctx, &used)
			}
			c.DatabaseHooks.Verification.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.Verification]) error {
				return betterauth.ErrCancelWrite
			}
		})
		s.Client().Post(t, "/phone-number/send-otp", object{"phoneNumber": number}).WantError(t, 500, betterauth.ErrFailedToCreateVerification)
		if collide || s.sent.Len() != 0 {
			t.Errorf("codes %+v", s.sent.All())
		}
	})
}

func TestConsumeCode(t *testing.T) {
	t.Parallel()
	s := newServer(t, phonenumber.Config{})
	consume := func(s *server, number, code string) error {
		t.Helper()
		res, err := s.plugin.API.ConsumeCode.Call(t.Context(), phonenumber.ConsumeCodeInput{PhoneNumber: number, Code: code})
		if (err == nil) != res.Status {
			t.Errorf("status %v, error %v", res.Status, err)
		}
		return err
	}
	code := s.send(t, number)
	if err := consume(s, number, "x"); !errors.Is(err, phonenumber.ErrInvalidCode) {
		t.Errorf("wrong code: %v", err)
	}
	if err := consume(s, number, code); err != nil {
		t.Error(err)
	}
	if err := consume(s, number, code); !errors.Is(err, phonenumber.ErrCodeNotFound) {
		t.Errorf("used code: %v", err)
	}
	if s.verified.Len() != 0 || s.count(t, number) != 0 {
		t.Error("consuming a code has changed a user")
	}
	s.Client().Post(t, "/phone-number/consume-otp", object{"phoneNumber": number, "code": "123456"}).Want(t, 404)

	t.Run("a number that looks like another flow", func(t *testing.T) {
		lookalike := number + "-request-password-reset"
		code := s.send(t, lookalike)
		s.Client().Post(t, "/phone-number/request-password-reset", object{"phoneNumber": number}).Want(t, 200)
		if err := consume(s, lookalike, code); err != nil {
			t.Error(err)
		}
	})
	t.Run("damaged counter", func(t *testing.T) {
		code := s.send(t, number)
		if _, err := s.Verifications.Update(t.Context(), "phone-number-otp-"+number, db.Patch{"value": code + ":not-a-number"}); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			s.verify(t, number, "wrong").WantError(t, 400, phonenumber.ErrInvalidCode)
		}
		s.verify(t, number, code).WantError(t, 403, phonenumber.ErrTooManyAttempts)
	})
	t.Run("no attempts", func(t *testing.T) {
		s := newServer(t, phonenumber.Config{MaxAttempts: -1})
		if err := consume(s, number, s.send(t, number)); !errors.Is(err, phonenumber.ErrTooManyAttempts) {
			t.Errorf("error %v", err)
		}
	})
}

func TestSignIn(t *testing.T) {
	t.Parallel()
	s := newServer(t, phonenumber.Config{SignUp: signUp}, func(c *betterauth.Config) {
		c.User.ChangeEmail.Enabled, c.User.ChangeEmail.UpdateWithoutVerification = true, true
	})
	browser := s.register(t, number)
	id := current(t, browser).User.ID
	s.signIn(t, number, "password").WantError(t, 401, phonenumber.ErrInvalidNumberOrPassword) // none yet
	_, err := s.API.SetPassword.Call(t.Context(), betterauth.SetPasswordInput{NewPassword: "password"}, betterauth.WithHeader(browser.Header()))
	if err != nil {
		t.Fatal(err)
	}
	if acc, err := s.Accounts.Credential(t.Context(), id); err != nil || acc.AccountID != id {
		t.Errorf("account %+v, %v", acc, err)
	}
	browser.Post(t, "/change-email", object{"newEmail": "new-email@email.com"}).Want(t, 200)
	if u := s.Client().SignIn(t, "new-email@email.com", "password").Decode[session](t).User; u.ID != id {
		t.Errorf("user %+v", u)
	}

	browser = s.Client()
	res := browser.Post(t, "/sign-in/phone-number", object{"phoneNumber": number, "password": "password"}).Want(t, 200).Decode[session](t)
	if now := current(t, browser); now == nil || res.Token == nil || *res.Token != now.Session.Token || now.User.ID != id {
		t.Errorf("result %+v, session %+v", res, now)
	}
	reply := s.Client().Post(t, "/sign-in/phone-number", object{"phoneNumber": number, "password": "password", "rememberMe": false}).Want(t, 200)
	if c, _ := reply.Cookie("better-auth.session_token"); c.Value == "" || c.MaxAge != 0 {
		t.Errorf("cookie %+v", c)
	}
	s.signIn(t, number, "wrong password").WantError(t, 401, phonenumber.ErrInvalidNumberOrPassword)
	s.signIn(t, "+251900000000", "password").WantError(t, 401, phonenumber.ErrInvalidNumberOrPassword)
}

// countingHasher records how often a password is processed.
type countingHasher struct {
	betterauthtest.Hasher
	n atomic.Int64
}

func (h *countingHasher) Hash(ctx context.Context, p string) (string, error) {
	h.n.Add(1)
	return h.Hasher.Hash(ctx, p)
}

func (h *countingHasher) Verify(ctx context.Context, hash, p string) (bool, error) {
	h.n.Add(1)
	return hash == "" || h.verify(ctx, hash, p), nil
}

func (h *countingHasher) verify(ctx context.Context, hash, p string) bool {
	ok, _ := h.Hasher.Verify(ctx, hash, p)
	return ok
}

func TestSignInWork(t *testing.T) {
	t.Parallel()
	hasher := &countingHasher{}
	s := newServer(t, phonenumber.Config{}, func(c *betterauth.Config) { c.EmailPassword.Hasher = hasher })
	s.give(t, number)
	for _, test := range []struct {
		number, password string
		status           int
		hashes           int64
	}{
		{number, strings.Repeat("x", 129), 400, 0}, {number, "wrong password", 401, 1}, {other, "wrong password", 401, 1},
	} {
		hasher.n.Store(0)
		s.signIn(t, test.number, test.password).Want(t, test.status)
		if n := hasher.n.Load(); n != test.hashes {
			t.Errorf("%s: %d hashes, want %d", test.number, n, test.hashes)
		}
	}
}

func TestRequireVerification(t *testing.T) {
	t.Parallel()
	s := newServer(t, phonenumber.Config{RequireVerification: true, SignUp: signUp})
	u := s.give(t, number)
	s.signIn(t, number, testUser.Password).WantError(t, 401, phonenumber.ErrNotVerified)
	if len(s.sent.Last(t).Code) != 6 {
		t.Errorf("codes %+v", s.sent.All())
	}

	// No code is sent to reset the password, and a guessed one is useless.
	s.Client().Post(t, "/phone-number/request-password-reset", object{"phoneNumber": number}).Want(t, 200)
	if s.resets.Len() != 0 {
		t.Errorf("codes %+v", s.resets.All())
	}
	code, _, _ := strings.Cut(s.stored(t, "phone-number-reset-"+number), ":")
	s.reset(t, number, code, "new-password").WantError(t, 400, phonenumber.ErrPendingVerification)
	s.Client().SignIn(t, testUser.Email, testUser.Password)

	if err := s.Accounts.DeleteByUser(t.Context(), u.ID); err != nil {
		t.Fatal(err)
	}
	s.Client().Post(t, "/phone-number/request-password-reset", object{"phoneNumber": number}).Want(t, 200)
	code, _, _ = strings.Cut(s.stored(t, "phone-number-reset-"+number), ":")
	s.reset(t, number, code, "new-password").WantError(t, 400, phonenumber.ErrPendingVerification)
	if acc, err := s.Accounts.Credential(t.Context(), u.ID); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("account %+v, %v", acc, err)
	}

	s.give(t, number, db.Patch{"phoneNumberVerified": true})
	s.reset(t, number, s.requestReset(t, number), "new-password").Want(t, 200)
	s.signIn(t, number, "new-password").Want(t, 200)
}

// Only the plugin itself sets numbers, since an unproved one could belong to
// somebody else, who would not be able to use it anymore.
func TestNumbersAreProved(t *testing.T) {
	t.Parallel()
	var mails betterauthtest.Recorder[emailotp.Mail]
	mapped := number
	s := newServer(t, phonenumber.Config{}, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, emailotp.New(emailotp.Config{Send: mails.Record}))
		c.Account.Linking.UpdateUserInfo = true
		c.Social = []oauth.Provider{social.Google(social.GoogleConfig{
			ClientID: "test", ClientSecret: "test",
			MapProfile: func(_ context.Context, p *oauth.Profile) error { p.Extra = object{"phoneNumber": mapped}; return nil },
		})}
	})
	post := func(path string, body object) *betterauthtest.Reply { return s.Client().Post(t, path, body) }
	post("/sign-up/email", object{"email": "claimant@test.com", "password": "password123", "name": "X", "phoneNumber": number}).
		WantError(t, 400, phonenumber.ErrCannotBeSet)
	for _, email := range []string{"empty-1@test.com", "empty-2@test.com"} {
		u := post("/sign-up/email", object{"email": email, "password": "password123", "name": "X", "phoneNumber": ""}).Want(t, 200).Decode[session](t).User
		if u.Extra["phoneNumber"] != nil || u.Extra["phoneNumberVerified"] != false {
			t.Errorf("user %+v", u)
		}
	}
	post("/email-otp/send-verification-otp", object{"email": "otp@test.com", "type": "sign-in"}).Want(t, 200)
	post("/sign-in/email-otp", object{"email": "otp@test.com", "otp": mails.Last(t).Code, "phoneNumber": number}).WantError(t, 400, phonenumber.ErrCannotBeSet)

	google := func(email string) *betterauth.User {
		t.Helper()
		s.Google.SetUser(object{"sub": email, "email": email, "email_verified": true, "name": "Somebody"})
		if to := s.Client().SignInSocial(t, "google", "/done").Location(); to != "/done" {
			t.Fatalf("redirect to %q", to)
		}
		u, err := s.Users.ByEmail(t.Context(), email)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	wantNumber(t, google("social@test.com"), "", false)

	// The same for an existing user whose account is linked.
	link := func(email string, set db.Patch) *betterauth.User {
		t.Helper()
		u := &betterauth.User{Name: "Linked", Email: email, EmailVerified: true}
		if err := s.Users.Create(t.Context(), u, betterauth.ProvisioningSource{Method: "test"}); err != nil {
			t.Fatal(err)
		}
		if set != nil {
			if _, err := s.Users.Update(t.Context(), u.ID, set); err != nil {
				t.Fatal(err)
			}
		}
		linked := google(email)
		if linked.ID != u.ID {
			t.Fatal("not linked")
		}
		return linked
	}
	wantNumber(t, link("linked-1@test.com", nil), "", false)
	if s.count(t, number) != 0 {
		t.Error("somebody has the number")
	}
	verified := db.Patch{"phoneNumber": number, "phoneNumberVerified": true}
	wantNumber(t, link("linked-2@test.com", verified), number, true)
	mapped = ""
	verified = db.Patch{"phoneNumber": other, "phoneNumberVerified": true}
	wantNumber(t, link("linked-3@test.com", verified), other, true)

	// The application may do what it likes.
	wantNumber(t, s.give(t, "+15550000001"), "+15550000001", false)
}

func TestAdmin(t *testing.T) {
	t.Parallel()
	s := newServer(t, phonenumber.Config{}, func(c *betterauth.Config) {
		c.Advanced.IDs = db.SerialIDs
		c.Plugins = append(c.Plugins, admin.New(admin.Config{AdminUserIDs: []string{"1"}}))
	})
	root := s.SignIn(t) // the first user
	browser := s.Client()
	browser.SignUp(t, betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: "password1234"})
	update := func(set object) *betterauthtest.Reply {
		return root.Post(t, "/admin/update-user", object{"userId": "2", "data": set})
	}
	update(object{"phoneNumber": number}).Want(t, 200)
	wantNumber(t, &current(t, browser).User, number, false)
	update(object{"phoneNumber": nil}).Want(t, 200)
	wantNumber(t, &current(t, browser).User, "", false)
}

func TestResetPassword(t *testing.T) {
	t.Parallel()
	var done betterauthtest.Recorder[*betterauth.User]
	s := newServer(t, phonenumber.Config{SignUp: signUp}, func(c *betterauth.Config) { c.EmailPassword.OnPasswordReset = done.Record })
	s.register(t, number)
	code := s.requestReset(t, number)
	for range 3 {
		s.reset(t, number, "wrong", "password").WantError(t, 400, phonenumber.ErrInvalidCode)
	}
	if m := s.reset(t, number, code, "password").WantError(t, 403, phonenumber.ErrTooManyAttempts).Message(); m != "Too many attempts" {
		t.Errorf("message %q", m)
	}
	code = s.requestReset(t, number)
	s.reset(t, number, code, "short").WantError(t, 400, betterauth.ErrPasswordTooShort)
	s.reset(t, number, code, "password").Want(t, 200)
	s.reset(t, number, code, "password").WantError(t, 400, phonenumber.ErrCodeNotFound)
	s.signIn(t, number, "password").Want(t, 200)
	if done.Len() != 1 {
		t.Errorf("OnPasswordReset ran %d times", done.Len())
	}
	wantNumber(t, done.Last(t), number, true)

	t.Run("user without a password", func(t *testing.T) {
		u := &betterauth.User{Name: "X", Email: "test-user2@email.com"}
		if err := s.Users.Create(t.Context(), u, betterauth.ProvisioningSource{Method: "test"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Users.Update(t.Context(), u.ID, db.Patch{"phoneNumber": other, "phoneNumberVerified": true}); err != nil {
			t.Fatal(err)
		}
		s.reset(t, other, s.requestReset(t, other), "password").Want(t, 200)
		s.Client().SignIn(t, "test-user2@email.com", "password")
		if acc, err := s.Accounts.Credential(t.Context(), u.ID); err != nil || acc.AccountID != u.ID {
			t.Errorf("account %+v, %v", acc, err)
		}
	})
	t.Run("unknown number", func(t *testing.T) {
		known := s.Client().Post(t, "/phone-number/request-password-reset", object{"phoneNumber": number}).Want(t, 200)
		n := s.resets.Len()
		unknown := s.Client().Post(t, "/phone-number/request-password-reset", object{"phoneNumber": "+251900000000"}).Want(t, 200)
		if string(known.Body) != string(unknown.Body) || s.resets.Len() != n {
			t.Errorf("answers %s and %s", known.Body, unknown.Body)
		}
		code, _, _ := strings.Cut(s.stored(t, "phone-number-reset-+251900000000"), ":")
		s.reset(t, "+251900000000", code, "password").WantError(t, 400, phonenumber.ErrUnexpected)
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

func TestResetPasswordSessions(t *testing.T) {
	t.Parallel()
	for _, database := range []string{"sqlite", "postgres"} {
		t.Run(database, func(t *testing.T) {
			t.Parallel()
			failing := false
			s := newServerOn(t, database, phonenumber.Config{SignUp: signUp}, func(c *betterauth.Config) {
				c.EmailPassword.RevokeSessionsOnReset = true
				c.EmailPassword.Hasher = failingHasher{}
				c.DatabaseHooks.Session.BeforeDelete = func(context.Context, *betterauth.Session) error {
					if failing {
						return errors.New("session store unavailable")
					}
					return nil
				}
			})
			browser := s.register(t, number)
			code := s.requestReset(t, number)
			failing = true
			s.reset(t, number, code, "new-secure-password").Want(t, 500)
			failing = false
			s.signIn(t, number, "new-secure-password").Want(t, 401)
			if current(t, browser) == nil {
				t.Error("signed out although the reset failed")
			}
			s.reset(t, number, code, "pwned-password").Want(t, 500)
			s.reset(t, number, code, "new-secure-password").Want(t, 200)
			if current(t, browser) != nil {
				t.Error("still signed in")
			}
			s.signIn(t, number, "new-secure-password").Want(t, 200)
		})
	}
}

func TestCustomVerify(t *testing.T) {
	t.Parallel()
	valid := false
	var asked betterauthtest.Recorder[phonenumber.Message]
	s := newServer(t, phonenumber.Config{SignUp: signUp, VerifyCode: func(ctx context.Context, m phonenumber.Message) (bool, error) {
		if m.Code == "fail" {
			return false, errors.New("provider down")
		}
		return valid, asked.Record(ctx, m)
	}})
	want := func(number, code string) {
		t.Helper()
		if got := (phonenumber.Message{PhoneNumber: number, Code: code}); asked.Last(t) != got {
			t.Errorf("Verify got %+v, want %+v", asked.Last(t), got)
		}
	}
	s.send(t, number)
	valid = true
	browser := s.Client()
	browser.Post(t, "/phone-number/verify", object{"phoneNumber": number, "code": "any code"}).Want(t, 200)
	want(number, "any code")
	if got := s.stored(t, "phone-number-otp-"+number); got != "" {
		t.Errorf("the code %q that was not used is still stored", got)
	}
	s.verify(t, "+5555555555", "external-code").Want(t, 200) // none was sent here
	want("+5555555555", "external-code")
	browser.Post(t, "/phone-number/verify", object{"phoneNumber": "+1111111111", "code": "1", "updatePhoneNumber": true}).Want(t, 200)
	wantNumber(t, &current(t, browser).User, "+1111111111", true)
	if _, err := s.plugin.API.ConsumeCode.Call(t.Context(), phonenumber.ConsumeCodeInput{PhoneNumber: "+12223334444", Code: "x"}); err != nil {
		t.Error(err)
	}
	want("+12223334444", "x")
	s.verify(t, number, "fail").Want(t, 500)

	valid = false
	s.verify(t, "+9876543210", s.send(t, "+9876543210")).WantError(t, 400, phonenumber.ErrInvalidCode)

	code := s.requestReset(t, "+5555555555")
	s.reset(t, "+5555555555", code, "new-password-123").WantError(t, 400, phonenumber.ErrInvalidCode)
	want("+5555555555", code)
	valid = true
	asked.Reset()
	s.reset(t, "+5555555555", "999999", "short").WantError(t, 400, betterauth.ErrPasswordTooShort)
	if asked.Len() != 0 {
		t.Error("the provider was asked before the password was checked")
	}
	s.reset(t, "+5555555555", "999999", "new-password-123").Want(t, 200)
	want("+5555555555", "999999")
	s.signIn(t, "+5555555555", "new-password-123").Want(t, 200)
}

func TestRateLimit(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newServer(t, phonenumber.Config{}, func(c *betterauth.Config) {
			c.RateLimit.Enabled = betterauth.On
			c.Advanced.Development = true // for a client address
		})
		for i := range 11 {
			if got := s.verify(t, number, "x").Status; (got == 429) != (i == 10) {
				t.Errorf("request %d has status %d", i+1, got)
			}
		}
		time.Sleep(61 * time.Second)
		s.verify(t, number, "x").Want(t, 400)
	})
}

func TestConfig(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]phonenumber.Config{"no address": {SignUp: &phonenumber.SignUp{}}, "negative digits": {Digits: -1}} {
		_, err := betterauth.New(t.Context(), betterauth.Config{
			Secret: betterauthtest.Secret, BaseURL: betterauthtest.BaseURL, Plugins: []betterauth.Plugin{phonenumber.New(c)},
		})
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func secondary(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() }

func eachStore(t *testing.T, test func(t *testing.T, s *server)) {
	for name, store := range map[string]struct {
		database  string
		configure func(*betterauth.Config)
	}{
		"memory": {"memory", nil}, "sqlite": {"sqlite", nil}, "postgres": {"postgres", nil}, "secondary": {"", secondary},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t, newServerOn(t, store.database, phonenumber.Config{SignUp: signUp}, store.configure))
		})
	}
}

func TestAttempts(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, s *server) {
		code := s.send(t, number)
		for i := range 2 {
			if m := s.verify(t, number, "000000x").WantError(t, 400, phonenumber.ErrInvalidCode).Message(); m != "Invalid OTP" {
				t.Errorf("message %q", m)
			}
			if got, want := s.stored(t, "phone-number-otp-"+number), code+":"+string(rune('1'+i)); got != want {
				t.Errorf("stored value %q, want %q", got, want)
			}
		}
		s.verify(t, number, code).Want(t, 200)
		if got := s.stored(t, "phone-number-otp-"+number); got != "" {
			t.Errorf("stored value %q of a used code", got)
		}
		code = s.send(t, number)
		for range 3 {
			s.verify(t, number, "000000x").WantError(t, 400, phonenumber.ErrInvalidCode)
		}
		if m := s.verify(t, number, code).WantError(t, 403, phonenumber.ErrTooManyAttempts).Message(); m != "Too many attempts" {
			t.Errorf("message %q", m)
		}
	})
}

func TestConcurrentRequests(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, s *server) {
		s.register(t, number)
		identifier := "phone-number-reset-" + number
		// burst sends the guesses at the same time and returns how many were
		// accepted.
		burst := func(guesses []string, try func(code string) *betterauthtest.Reply) int64 {
			var wg sync.WaitGroup
			var accepted atomic.Int64
			for _, guess := range guesses {
				wg.Go(func() {
					switch reply := try(guess); reply.Status {
					case 200:
						accepted.Add(1)
					case 400, 403:
					default:
						t.Errorf("status %d: %s", reply.Status, reply.Body)
					}
				})
			}
			wg.Wait()
			return accepted.Load()
		}
		repeat := func(code string, n int) []string { return strings.Fields(strings.Repeat(code+" ", n)) }
		verify := func(code string) *betterauthtest.Reply { return s.verify(t, number, code) }
		reset := func(code string) *betterauthtest.Reply { return s.reset(t, number, code, "new-password") }

		if n := burst(repeat(s.send(t, number), 12), verify); n != 1 {
			t.Errorf("a code was accepted %d times", n)
		}
		if n := burst(repeat(s.requestReset(t, number), 12), reset); n > 1 {
			t.Errorf("a code to reset the password was accepted %d times", n)
		}
		// After more wrong guesses than allowed the code is gone or the counter
		// says so. What is left of it does not suffice for the right code.
		code := s.requestReset(t, number)
		for range 3 {
			burst(repeat("wrong", 12), reset)
		}
		if got := s.stored(t, identifier); got != "" && got != code+":3" {
			t.Errorf("stored value %q after 36 wrong guesses", got)
		}
		if reset(code).Status == 200 {
			t.Error("the code was accepted after its attempts were used up")
		}
	})
}

// While one request holds the code, guesses of others are not compared with it
// and do not count.
func TestHeldCode(t *testing.T) {
	t.Parallel()
	s := newServerOn(t, "memory", phonenumber.Config{SignUp: signUp})
	s.register(t, number)
	code := s.requestReset(t, number)
	held, err := s.Verifications.Take(t.Context(), "phone-number-reset-"+number)
	if err != nil {
		t.Fatal(err)
	}
	for _, guess := range []string{"wrong", "wrong", "wrong", "wrong", code} {
		s.reset(t, number, guess, "new-password").Want(t, 400)
	}
	if _, err := s.Verifications.Restore(t.Context(), held); err != nil {
		t.Fatal(err)
	}
	if got := s.stored(t, "phone-number-reset-"+number); got != code+":0" {
		t.Errorf("stored value %q", got)
	}
}

// consumeKV runs a function right after a value was taken.
type consumeKV struct {
	*db.MemoryKV
	after func()
}

func (k *consumeKV) GetAndDelete(ctx context.Context, key string) (string, bool, error) {
	v, ok, err := k.MemoryKV.GetAndDelete(ctx, key)
	if after := k.after; after != nil {
		k.after = nil
		after()
	}
	return v, ok, err
}

func TestSendDuringCheck(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name  string
		kv    bool
		tries int // wrong guesses before
		hook  string
	}{
		{"after the code was taken", false, 0, "after"},
		{"after the code was taken from secondary storage", true, 0, ""},
		{"when the attempts are used up", false, 3, "before"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var s *server
			during := false
			send := func() {
				if during {
					during = false
					s.send(t, number)
				}
			}
			kv := &consumeKV{MemoryKV: db.NewMemoryKV()}
			s = newServerOn(t, "memory", phonenumber.Config{SignUp: signUp}, func(c *betterauth.Config) {
				hook := func(when string) func(context.Context, *betterauth.Verification) error {
					return func(context.Context, *betterauth.Verification) error {
						if when == test.hook {
							send()
						}
						return nil
					}
				}
				c.DatabaseHooks.Verification.BeforeDelete, c.DatabaseHooks.Verification.AfterDelete = hook("before"), hook("after")
				if test.kv {
					c.SecondaryStorage = kv
				}
			})
			s.send(t, number)
			for range test.tries {
				s.verify(t, number, "wrong").WantError(t, 400, phonenumber.ErrInvalidCode)
			}
			during, kv.after = true, send
			s.verify(t, number, "wrong").WantError(t, 400, phonenumber.ErrInvalidCode)
			if s.sent.Len() != 2 {
				t.Fatalf("codes %+v", s.sent.All())
			}
			// The new code may have been the one the guess was compared with.
			latest := s.sent.Last(t).Code
			if got := s.stored(t, "phone-number-otp-"+number); got != latest+":0" && (test.hook != "before" || got != latest+":1") {
				t.Errorf("stored value %q, the latest code is %s", got, latest)
			}
			s.verify(t, number, latest).Want(t, 200)
		})
	}
}

func TestConcurrentSend(t *testing.T) {
	t.Parallel()
	var arrivals atomic.Int64
	both := make(chan struct{})
	s := newServer(t, phonenumber.Config{SignUp: signUp}, func(c *betterauth.Config) {
		c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error {
			switch arrivals.Add(1) {
			case 1:
				<-both
			case 2:
				close(both)
			}
			return nil
		}
	})
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { s.Client().Post(t, "/phone-number/send-otp", object{"phoneNumber": number}).Want(t, 200) })
	}
	wg.Wait()
	sent := s.sent.All()
	if len(sent) != 2 || sent[0] != sent[1] {
		t.Fatalf("codes %+v", sent)
	}
	s.verify(t, number, sent[0].Code).Want(t, 200)
}

func TestRows(t *testing.T) {
	t.Parallel()
	s := newServer(t, phonenumber.Config{RequireVerification: true})
	s.give(t, number)
	for _, test := range []struct {
		path, prefix string
		status       int
	}{
		{"/phone-number/send-otp", "phone-number-otp-", 200},
		{"/phone-number/request-password-reset", "phone-number-reset-", 200},
		{"/sign-in/phone-number", "phone-number-otp-", 401},
	} {
		for range 2 {
			s.Client().Post(t, test.path, object{"phoneNumber": number, "password": testUser.Password}).Want(t, test.status)
		}
		n, err := s.DB().Count[betterauth.Verification](t.Context(), db.Eq("identifier", test.prefix+number))
		if n != 1 || err != nil {
			t.Errorf("%s: %d rows, %v", test.path, n, err)
		}
	}

	t.Run("none with secondary storage", func(t *testing.T) {
		kv := db.NewMemoryKV()
		s := newServer(t, phonenumber.Config{}, func(c *betterauth.Config) { c.SecondaryStorage = kv })
		if s.Schema().Table("verification") != nil {
			t.Error("the schema has a table that is not used")
		}
		s.send(t, number)
		if _, ok, err := kv.Get(t.Context(), "verification:phone-number-otp-"+number); !ok || err != nil {
			t.Errorf("no value in secondary storage, %v", err)
		}
	})
}
