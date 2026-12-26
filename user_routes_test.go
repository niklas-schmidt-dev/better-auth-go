package betterauth_test

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

func TestUpdateUser(t *testing.T) {
	t.Parallel()
	columns := []*db.Column{
		{Name: "plan", Kind: db.KindString, Default: func() any { return "free" }},
		{Name: "locked", Kind: db.KindString, ReadOnly: true, Default: func() any { return "default" }},
	}
	t.Run("changes what is given", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.User.Table.Extra = columns })
		browser := srv.SignedIn(t)
		update := func(body map[string]any) *betterauth.User {
			t.Helper()
			r := browser.Post(t, "/update-user", body).Want(t, http.StatusOK)
			if string(r.Body) != `{"status":true}` {
				t.Errorf("reply %s", r.Body)
			}
			return &emailSession(t, browser).User
		}
		u := update(map[string]any{"name": "newName", "image": "https://example.com/image.jpg", "plan": "pro"})
		if u.Name != "newName" || u.Image == nil || *u.Image != "https://example.com/image.jpg" || u.Extra["plan"] != "pro" {
			t.Errorf("user %+v", u)
		}
		// Neither other fields nor defaults change.
		if u = update(map[string]any{"name": ""}); u.Name != "" || u.Image == nil || u.Extra["plan"] != "pro" {
			t.Errorf("user %+v", u)
		}
		if u = update(map[string]any{"image": nil}); u.Image != nil {
			t.Errorf("image %v", *u.Image)
		}
		if _, err := srv.API.UpdateUser.Call(t.Context(), betterauth.UpdateUserInput{Image: opt.Of("i"), Extra: map[string]any{"plan": "team"}}, betterauth.WithHeader(browser.Header())); err != nil {
			t.Error(err)
		}
		if u := signUpUser(t, srv, betterauthtest.TestUser.Email); *u.Image != "i" || u.Extra["plan"] != "team" {
			t.Errorf("user %+v", u)
		}
	})
	t.Run("refuses", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.User.Table.Extra = columns })
		browser := srv.SignedIn(t)
		for name, tt := range map[string]struct {
			body    any
			code    string
			message string
		}{
			"nothing":          {map[string]any{}, "", "No fields to update"},
			"unknown members":  {map[string]any{"id": "x", "emailVerified": true, "createdAt": "2020-01-01T00:00:00Z", "nope": 1}, "", "No fields to update"},
			"address":          {map[string]any{"email": "new@test.com", "name": "x"}, "EMAIL_CAN_NOT_BE_UPDATED", "Email can not be updated"},
			"read-only column": {map[string]any{"locked": "new"}, "FIELD_NOT_ALLOWED", "locked is not allowed to be set"},
			"list":             {[]any{}, "VALIDATION_ERROR", "[body] Invalid input: expected record, received array"},
			"text":             {"x", "VALIDATION_ERROR", "[body] Invalid input: expected record, received string"},
			"no name":          {map[string]any{"name": nil}, "VALIDATION_ERROR", "[body.name] Invalid input: expected string, received null"},
		} {
			r := browser.Post(t, "/update-user", tt.body).Want(t, http.StatusBadRequest)
			if r.Code() != tt.code || r.Message() != tt.message {
				t.Errorf("%s: %s", name, r.Body)
			}
		}
		srv.Client().Post(t, "/update-user", map[string]any{"name": "x"}).Want(t, http.StatusUnauthorized)
	})
	t.Run("reaches all sessions", func(t *testing.T) {
		t.Parallel()
		writes := &userWrites{MemoryKV: db.NewMemoryKV(), keys: map[string]int{}}
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.SecondaryStorage = writes })
		one, two := srv.SignedIn(t), srv.SignedIn(t)
		token := emailSession(t, one).Session.Token
		writes.reset()
		one.Post(t, "/update-user", map[string]any{"name": "updatedName"}).Want(t, http.StatusOK)
		if n := writes.keys[token]; n != 1 {
			t.Errorf("the session was written %d times", n)
		}
		for _, c := range []*betterauthtest.Client{one, two} {
			if s := emailSession(t, c); s == nil || s.User.Name != "updatedName" {
				t.Errorf("session %+v", s)
			}
		}
	})
	// The process that serves the request need not be the one that knows the
	// user.
	t.Run("stateless server", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.Database = nil
			c.User.Table.Extra = columns
		})
		browser := srv.SignedIn(t)
		if err := srv.Users.Delete(t.Context(), emailSession(t, browser).User.ID); err != nil {
			t.Fatal(err)
		}
		browser.Post(t, "/update-user", map[string]any{"name": "newName", "image": "i", "plan": "pro"}).Want(t, http.StatusOK)
		if s := emailSession(t, browser); s == nil || s.User.Name != "newName" || s.User.Image == nil || s.User.Extra["plan"] != "pro" || s.User.Email != betterauthtest.TestUser.Email {
			t.Errorf("session %+v", s)
		}
	})
}

type userWrites struct {
	*db.MemoryKV
	mu   sync.Mutex
	keys map[string]int
}

func (kv *userWrites) reset() {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	clear(kv.keys)
}

func (kv *userWrites) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	kv.mu.Lock()
	kv.keys[key]++
	kv.mu.Unlock()
	return kv.MemoryKV.Set(ctx, key, value, ttl)
}

func userVerified(t *testing.T, srv *betterauthtest.Instance, email string) string {
	t.Helper()
	u, err := srv.Users.Update(t.Context(), signUpUser(t, srv, email).ID, db.Patch{"emailVerified": true})
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func TestChangeEmail(t *testing.T) {
	t.Parallel()
	user := betterauthtest.TestUser
	change := func(t *testing.T, c *betterauthtest.Client, email string) *betterauthtest.Reply {
		t.Helper()
		return c.Post(t, "/change-email", map[string]any{"newEmail": email, "callbackURL": "/settings?tab=a&from=b"})
	}
	enable := func(c *betterauth.Config) { c.User.ChangeEmail.Enabled = true }

	bothAddresses := func(t *testing.T, configure func(*betterauth.Config)) {
		t.Parallel()
		var confirmations betterauthtest.Recorder[betterauth.ChangeEmailMail]
		var after betterauthtest.Recorder[*betterauth.User]
		srv, mails := emailServer(t, enable, func(c *betterauth.Config) {
			c.User.ChangeEmail.SendConfirmation, c.EmailVerification.AfterVerify = confirmations.Record, after.Record
		}, configure)
		id := userVerified(t, srv, user.Email)
		browser := srv.SignedIn(t)
		change(t, browser, "New@Test.com").Want(t, http.StatusOK)
		m := confirmations.Last(t)
		if m.User.Email != user.Email || m.NewEmail != "new@test.com" || !strings.HasSuffix(m.URL, "&callbackURL=%2Fsettings%3Ftab%3Da%26from%3Db") || mails.Len() != 0 {
			t.Errorf("confirmation %+v, %d other mails", m, mails.Len())
		}
		if r := browser.Open(t, m.URL).Want(t, http.StatusFound); r.Location() != "/settings?tab=a&from=b" {
			t.Errorf("leads to %s", r.Location())
		}
		if emailSession(t, browser).User.Email != user.Email || after.Len() != 0 {
			t.Error("changed before the new address was proven")
		}
		if to := mails.Last(t).User; to.Email != "new@test.com" || to.ID != id {
			t.Errorf("mail to %+v", to)
		}
		r := emailVerify(t, browser, mails.Last(t).Token).Want(t, http.StatusOK)
		if got := r.Decode[signUpReply](t).User; got["email"] != "new@test.com" || got["emailVerified"] != true {
			t.Errorf("reply %s", r.Body)
		}
		if s := emailSession(t, browser); s.User.Email != "new@test.com" || !s.User.EmailVerified {
			t.Errorf("session %+v", s)
		}
		if after.Len() != 1 || after.Last(t).Email != "new@test.com" {
			t.Errorf("callback got %+v", after.All())
		}
		srv.Client().SignIn(t, "new@test.com", user.Password)
	}
	t.Run("confirmed at both addresses", func(t *testing.T) {
		bothAddresses(t, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true })
	})
	t.Run("confirmed at both addresses with secondary storage", func(t *testing.T) {
		bothAddresses(t, func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() })
	})
	t.Run("confirmed at the new address", func(t *testing.T) {
		t.Parallel()
		var after betterauthtest.Recorder[*betterauth.User]
		srv, mails := emailServer(t, enable, func(c *betterauth.Config) { c.EmailVerification.AfterVerify = after.Record })
		change(t, srv.SignedIn(t), "new@test.com").Want(t, http.StatusOK)
		// Another browser: the change works, but does not sign in.
		stranger := srv.Client()
		if r := emailVerify(t, stranger, mails.Last(t).Token).Want(t, http.StatusOK); len(r.Cookies()) > 0 {
			t.Errorf("cookies %v", r.Cookies())
		}
		// The current address was never proven, so the new one does not count
		// as verified.
		if u := signUpUser(t, srv, "new@test.com"); u.EmailVerified || after.Len() != 0 {
			t.Errorf("user %+v", u)
		}
		emailVerify(t, stranger, mails.Last(t).Token).WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidToken)
	})
	t.Run("at once", func(t *testing.T) {
		t.Parallel()
		srv, mails := emailServer(t, enable, func(c *betterauth.Config) {
			c.User.ChangeEmail.UpdateWithoutVerification, c.Session.CookieCache.Enabled = true, true
		})
		browser := srv.SignedIn(t)
		change(t, browser, "new@test.com").Want(t, http.StatusOK)
		if s := emailSession(t, browser); s.User.Email != "new@test.com" || s.User.EmailVerified {
			t.Errorf("session %+v", s)
		}
		accounts, err := srv.Accounts.ByUser(t.Context(), signUpUser(t, srv, "new@test.com").ID)
		if err != nil || len(accounts) != 1 {
			t.Errorf("accounts %+v, %v", accounts, err)
		}
		srv.Client().Post(t, "/sign-in/email", signInBody(user.Email, user.Password)).Want(t, http.StatusUnauthorized)
		srv.Client().SignIn(t, "new@test.com", user.Password)
		if m := mails.Last(t); m.User.Email != "new@test.com" {
			t.Errorf("mail to %s", m.User.Email)
		}
		browser.Open(t, mails.Last(t).URL).Want(t, http.StatusFound)
		if !signUpUser(t, srv, "new@test.com").EmailVerified {
			t.Error("not verified")
		}
		// A verified address needs a confirmation again.
		change(t, browser, "third@test.com").Want(t, http.StatusOK)
		signUpNoUser(t, srv, "third@test.com")
	})
	t.Run("does not reveal who has an account", func(t *testing.T) {
		t.Parallel()
		srv, mails := emailServer(t, enable)
		srv.Client().SignUp(t, betterauthtest.Credentials{Name: "Other", Email: "taken@test.com", Password: "password123"})
		browser := srv.SignedIn(t)
		taken, free := change(t, browser, "TAKEN@test.com").Want(t, http.StatusOK), change(t, browser, "free@test.com").Want(t, http.StatusOK)
		if string(taken.Body) != string(free.Body) || mails.Len() != 1 || emailSession(t, browser).User.Email != user.Email {
			t.Errorf("replies %s and %s, %d mails", taken.Body, free.Body, mails.Len())
		}

		// Nor when no change is possible.
		for name, verified := range map[string]bool{"unverified user": false, "verified user": true} {
			srv := betterauthtest.New(t, enable, func(c *betterauth.Config) {
				c.User.ChangeEmail.SendConfirmation = func(context.Context, betterauth.ChangeEmailMail) error { return nil }
			})
			srv.Client().SignUp(t, betterauthtest.Credentials{Name: "Other", Email: "taken@test.com", Password: "password123"})
			if verified {
				userVerified(t, srv, user.Email)
			}
			browser := srv.SignedIn(t)
			for _, email := range []string{"taken@test.com", "free@test.com"} {
				if r := change(t, browser, email).Want(t, http.StatusBadRequest); r.Message() != "Verification email isn't enabled" {
					t.Errorf("%s, %s: %s", name, email, r.Body)
				}
			}
		}
	})
	t.Run("refuses", func(t *testing.T) {
		t.Parallel()
		srv, _ := emailServer(t, enable)
		if r := change(t, srv.SignedIn(t), "TEST@test.com").Want(t, http.StatusBadRequest); r.Message() != "Email is the same" {
			t.Errorf("same address: %s", r.Body)
		}
		change(t, srv.SignedIn(t), "bad").WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
		change(t, srv.Client(), "new@test.com").Want(t, http.StatusUnauthorized)
		off, _ := emailServer(t)
		change(t, off.SignedIn(t), "new@test.com").WantError(t, http.StatusBadRequest, betterauth.ErrChangeEmailDisabled)
	})
}

// A token of a change is void once the user or the address it names has moved on.
func TestChangeEmailTokenBinding(t *testing.T) {
	t.Parallel()
	srv, mails := emailServer(t, func(c *betterauth.Config) { c.User.ChangeEmail.Enabled = true })
	signUp := func(t *testing.T, email string) (*betterauthtest.Client, string) {
		browser := srv.Client()
		browser.SignUp(t, betterauthtest.Credentials{Name: "user", Email: email, Password: "password123"})
		return browser, signUpUser(t, srv, email).ID
	}
	request := func(t *testing.T, c *betterauthtest.Client, email string) string {
		c.Post(t, "/change-email", map[string]any{"newEmail": email}).Want(t, http.StatusOK)
		for _, m := range mails.All() {
			if m.User.Email == email {
				return m.Token
			}
		}
		t.Fatalf("no mail to %s", email)
		return ""
	}
	want := func(t *testing.T, id, email string) {
		t.Helper()
		if u, err := srv.Users.Get(t.Context(), id); err != nil || u.Email != email {
			t.Errorf("user %+v, %v, want the address %s", u, err, email)
		}
	}

	t.Run("later owner of the address", func(t *testing.T) {
		t.Parallel()
		browser, id := signUp(t, "original@test.com")
		stale, applied := request(t, browser, "first@test.com"), request(t, browser, "second@test.com")
		emailVerify(t, srv.Client(), applied).Want(t, http.StatusOK)
		want(t, id, "second@test.com")
		_, successor := signUp(t, "original@test.com")
		if r := emailVerify(t, srv.Client(), stale).WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidToken); len(r.Cookies()) > 0 {
			t.Errorf("cookies %v", r.Cookies())
		}
		want(t, successor, "original@test.com")
		want(t, id, "second@test.com")
	})
	t.Run("address has changed", func(t *testing.T) {
		t.Parallel()
		browser, id := signUp(t, "start@test.com")
		stale, applied := request(t, browser, "one@test.com"), request(t, browser, "two@test.com")
		emailVerify(t, srv.Client(), applied).Want(t, http.StatusOK)
		emailVerify(t, srv.Client(), stale).WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidToken)
		emailVerify(t, srv.Client(), applied).WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidToken)
		want(t, id, "two@test.com")
	})
	t.Run("another user", func(t *testing.T) {
		t.Parallel()
		browser, id := signUp(t, "owner@test.com")
		other, _ := signUp(t, "other@test.com")
		token := request(t, browser, "owner-new@test.com")
		emailVerify(t, other, token).WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidUser)
		want(t, id, "owner@test.com")
	})
}

func TestDeleteUser(t *testing.T) {
	t.Parallel()
	user := betterauthtest.TestUser
	type mails = betterauthtest.Recorder[betterauth.DeleteUserMail]
	enable := func(c *betterauth.Config) { c.User.DeleteUser.Enabled = true }
	remove := func(t *testing.T, c *betterauthtest.Client, body map[string]any) *betterauthtest.Reply {
		t.Helper()
		if body == nil {
			body = map[string]any{}
		}
		return c.Post(t, "/delete-user", body)
	}
	const deleted, sent = `{"success":true,"message":"User deleted"}`, `{"success":true,"message":"Verification email sent"}`
	count := func(t *testing.T, srv *betterauthtest.Instance) (n [3]int) {
		t.Helper()
		var errs [3]error
		n[0], errs[0] = srv.DB().Count[betterauth.User](t.Context())
		n[1], errs[1] = srv.DB().Count[betterauth.Account](t.Context())
		n[2], errs[2] = srv.DB().Count[betterauth.Session](t.Context())
		if err := errors.Join(errs[:]...); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("with a fresh session", func(t *testing.T) {
		t.Parallel()
		var before, after betterauthtest.Recorder[*betterauth.User]
		srv := betterauthtest.New(t, enable, func(c *betterauth.Config) {
			c.User.DeleteUser.BeforeDelete, c.User.DeleteUser.AfterDelete = before.Record, after.Record
		})
		browser, other := srv.SignedIn(t), srv.SignedIn(t)
		if r := remove(t, browser, nil).Want(t, http.StatusOK); string(r.Body) != deleted {
			t.Errorf("reply %s", r.Body)
		}
		if n := count(t, srv); n != [3]int{} {
			t.Errorf("%v users, accounts and sessions are left", n)
		}
		if passwordSignedIn(t, browser) || passwordSignedIn(t, other) || browser.Cookie("better-auth.session_token") != "" {
			t.Error("still signed in")
		}
		if before.Len() != 1 || after.Len() != 1 || after.Last(t).Email != user.Email {
			t.Errorf("callbacks got %v and %v", before.All(), after.All())
		}
	})
	t.Run("with an old session", func(t *testing.T) {
		t.Parallel()
		for name, tt := range map[string]struct {
			noFreshAge bool
			body       map[string]any
			ok         bool
		}{
			"refused":              {},
			"password":             {body: map[string]any{"password": user.Password}, ok: true},
			"no limit is in place": {noFreshAge: true, ok: true},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				srv := betterauthtest.New(t, enable, func(c *betterauth.Config) {
					c.Session.FreshAge, c.Session.NoFreshAge = time.Second, tt.noFreshAge
				})
				browser := srv.SignedIn(t)
				if _, err := srv.DB().UpdateAll[betterauth.Session](t.Context(), db.Patch{"createdAt": time.Now().Add(-5 * time.Second)}, db.Everything()); err != nil {
					t.Fatal(err)
				}
				if r := remove(t, browser, tt.body); tt.ok {
					r.Want(t, http.StatusOK)
				} else {
					r.WantError(t, http.StatusBadRequest, betterauth.ErrSessionExpired)
				}
			})
		}
	})
	t.Run("refuses", func(t *testing.T) {
		t.Parallel()
		h := &passwordCounter{}
		srv := betterauthtest.New(t, enable, func(c *betterauth.Config) { c.EmailPassword.Hasher = h })
		browser := srv.SignedIn(t)
		remove(t, browser, map[string]any{"password": "wrong-password"}).WantError(t, http.StatusBadRequest, betterauth.ErrInvalidPassword)
		remove(t, browser, map[string]any{"token": "x"}).WantError(t, http.StatusNotFound, betterauth.ErrInvalidToken)
		remove(t, srv.Client(), nil).Want(t, http.StatusUnauthorized)
		before := h.work()
		remove(t, browser, map[string]any{"password": strings.Repeat("x", 129)}).WantError(t, http.StatusBadRequest, betterauth.ErrPasswordTooLong)
		if h.work() != before {
			t.Error("a password that is too long was hashed")
		}
		if !passwordSignedIn(t, browser) {
			t.Error("the session has ended")
		}

		off := betterauthtest.New(t)
		browser = off.SignedIn(t)
		if r := remove(t, browser, nil).Want(t, http.StatusNotFound); r.Code() != "" {
			t.Errorf("turned off: %s", r.Body)
		}
		if r := browser.Open(t, "/delete-user/callback?token=x").Want(t, http.StatusNotFound); r.Code() != "NOT_FOUND" || r.Message() != "Not found" {
			t.Errorf("turned off: %s", r.Body)
		}
		if !passwordSignedIn(t, browser) {
			t.Error("the session has ended")
		}
	})
	t.Run("with a mailed token", func(t *testing.T) {
		t.Parallel()
		var m mails
		srv := betterauthtest.New(t, enable, func(c *betterauth.Config) {
			c.User.DeleteUser.SendVerification = m.Record
			c.Session.CookieCache.Enabled = true
		})
		browser := srv.SignedIn(t)
		if r := remove(t, browser, map[string]any{"password": user.Password, "callbackURL": "/bye?a=1"}).Want(t, http.StatusOK); string(r.Body) != sent {
			t.Errorf("reply %s", r.Body)
		}
		mail := m.Last(t)
		if want := srv.BaseURL + "/delete-user/callback?token=" + mail.Token + "&callbackURL=%2Fbye%3Fa%3D1"; mail.URL != want || !regexp.MustCompile(`^[a-z0-9]{32}$`).MatchString(mail.Token) {
			t.Errorf("link %s, want %s", mail.URL, want)
		}
		if !passwordSignedIn(t, browser) {
			t.Error("deleted without the token")
		}
		if r := remove(t, browser, map[string]any{"token": mail.Token}).Want(t, http.StatusOK); string(r.Body) != deleted {
			t.Errorf("reply %s", r.Body)
		}
		if passwordSignedIn(t, browser) {
			t.Error("the cached session is still served")
		}
	})
	t.Run("with the mailed link", func(t *testing.T) {
		t.Parallel()
		var m mails
		srv := betterauthtest.New(t, enable, func(c *betterauth.Config) { c.User.DeleteUser.SendVerification = m.Record })
		browser := srv.SignedIn(t)
		remove(t, browser, nil).Want(t, http.StatusOK)
		srv.Client().Open(t, m.Last(t).URL).WantError(t, http.StatusNotFound, betterauth.ErrFailedToGetUserInfo)
		browser.Open(t, "/delete-user/callback?token=wrong").WantError(t, http.StatusNotFound, betterauth.ErrInvalidToken)
		browser.Open(t, "/delete-user/callback?token=x&callbackURL=http%3A%2F%2Fmalicious.com").WantError(t, http.StatusForbidden, betterauth.ErrInvalidCallbackURL)
		if r := browser.Open(t, m.Last(t).URL).Want(t, http.StatusFound); r.Location() != "/" {
			t.Errorf("leads to %s", r.Location())
		}
		signUpNoUser(t, srv, user.Email)
	})
	t.Run("with the token of somebody else", func(t *testing.T) {
		t.Parallel()
		var m mails
		srv := betterauthtest.New(t, enable, func(c *betterauth.Config) { c.User.DeleteUser.SendVerification = m.Record })
		remove(t, srv.SignedIn(t), nil).Want(t, http.StatusOK)
		other := srv.Client()
		other.SignUp(t, betterauthtest.Credentials{Name: "Other", Email: "other@test.com", Password: "password123"})
		remove(t, other, map[string]any{"token": m.Last(t).Token}).WantError(t, http.StatusNotFound, betterauth.ErrInvalidToken)
		// It is burned.
		remove(t, srv.SignedIn(t), map[string]any{"token": m.Last(t).Token}).WantError(t, http.StatusNotFound, betterauth.ErrInvalidToken)
	})
	t.Run("only once", func(t *testing.T) {
		t.Parallel()
		var m mails
		var before, after betterauthtest.Recorder[*betterauth.User]
		srv := betterauthtest.New(t, enable, func(c *betterauth.Config) {
			c.User.DeleteUser.SendVerification = m.Record
			c.User.DeleteUser.BeforeDelete, c.User.DeleteUser.AfterDelete = before.Record, after.Record
		})
		browser := srv.SignedIn(t)
		remove(t, browser, nil).Want(t, http.StatusOK)
		one, two := browser.Clone(), browser.Clone()
		var replies [2]*betterauthtest.Reply
		var wg sync.WaitGroup
		for i, c := range []*betterauthtest.Client{one, two} {
			wg.Go(func() { replies[i] = remove(t, c, map[string]any{"token": m.Last(t).Token}) })
		}
		wg.Wait()
		if (replies[0].Status == http.StatusOK) == (replies[1].Status == http.StatusOK) {
			t.Errorf("statuses %d and %d", replies[0].Status, replies[1].Status)
		}
		if before.Len() != 1 || after.Len() != 1 {
			t.Errorf("callbacks ran %d and %d times", before.Len(), after.Len())
		}
		if n, err := srv.DB().Count[betterauth.Verification](t.Context()); n != 0 || err != nil {
			t.Errorf("%d tokens are left, %v", n, err)
		}
	})
	t.Run("after the session was revoked", func(t *testing.T) {
		t.Parallel()
		var m mails
		srv := betterauthtest.New(t, enable, func(c *betterauth.Config) {
			c.User.DeleteUser.SendVerification, c.Session.CookieCache.Enabled = m.Record, true
		})
		browser := srv.SignedIn(t)
		remove(t, browser, nil).Want(t, http.StatusOK)
		if err := srv.Sessions.Delete(t.Context(), emailSession(t, browser).Session.Token); err != nil {
			t.Fatal(err)
		}
		browser.Open(t, m.Last(t).URL).Want(t, http.StatusNotFound)
		signUpUser(t, srv, user.Email)
	})
	t.Run("nothing is left in secondary storage", func(t *testing.T) {
		t.Parallel()
		kv := db.NewMemoryKV()
		srv := betterauthtest.New(t, enable, func(c *betterauth.Config) { c.SecondaryStorage = kv })
		browser, other := srv.SignedIn(t), srv.SignedIn(t)
		tokens := []string{emailSession(t, browser).Session.Token, emailSession(t, other).Session.Token}
		id := emailSession(t, browser).User.ID
		remove(t, browser, nil).Want(t, http.StatusOK)
		for _, key := range append(tokens, "active-sessions-"+id) {
			if v, ok, err := kv.Get(t.Context(), key); ok || err != nil {
				t.Errorf("%s: %q, %v", key, v, err)
			}
		}
	})
	t.Run("fails without traces", func(t *testing.T) {
		t.Parallel()
		broken := errors.New("unavailable")
		for name, tt := range map[string]struct {
			configure func(*betterauth.Config)
			status    int
		}{
			"hook vetoes": {func(c *betterauth.Config) {
				c.DatabaseHooks.User.BeforeDelete = func(context.Context, *betterauth.User) error { return betterauth.ErrCancelWrite }
			}, http.StatusBadRequest},
			"user hook fails": {func(c *betterauth.Config) {
				c.DatabaseHooks.User.BeforeDelete = func(context.Context, *betterauth.User) error { return broken }
			}, http.StatusInternalServerError},
			"account hook fails": {func(c *betterauth.Config) {
				c.DatabaseHooks.Account.BeforeDelete = func(context.Context, *betterauth.Account) error { return broken }
			}, http.StatusInternalServerError},
			"callback refuses": {func(c *betterauth.Config) {
				c.User.DeleteUser.BeforeDelete = func(context.Context, *betterauth.User) error {
					return betterauth.Status(http.StatusConflict, "not now")
				}
			}, http.StatusConflict},
			"user lookup fails": {func(c *betterauth.Config) {
				c.Database = userBroken{c.Database, "select user", broken}
			}, http.StatusInternalServerError},
			"account lookup fails": {func(c *betterauth.Config) {
				c.Database = userBroken{c.Database, "select account", broken}
				// Only hooks need to know what is deleted.
				c.DatabaseHooks.Account.AfterDelete = func(context.Context, *betterauth.Account) error { return nil }
			}, http.StatusInternalServerError},
			"account deletion fails": {func(c *betterauth.Config) {
				c.Database = userBroken{c.Database, "delete account", broken}
			}, http.StatusInternalServerError},
			"user deletion fails": {func(c *betterauth.Config) {
				c.Database = userBroken{c.Database, "delete user", broken}
			}, http.StatusInternalServerError},
			"database skips the deletion": {func(c *betterauth.Config) {
				c.Database = userBroken{c.Database, "delete user", nil}
			}, http.StatusBadRequest},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var after betterauthtest.Recorder[*betterauth.User]
				srv := betterauthtest.New(t, enable, tt.configure, func(c *betterauth.Config) { c.User.DeleteUser.AfterDelete = after.Record })
				browser := srv.SignedIn(t)
				before := count(t, srv)
				r := remove(t, browser, nil).Want(t, tt.status)
				if tt.status == http.StatusBadRequest {
					r.WantError(t, tt.status, betterauth.ErrFailedToDeleteUser)
				}
				if n := count(t, srv); n != before {
					t.Errorf("%v users, accounts and sessions, before %v", n, before)
				}
				if !passwordSignedIn(t, browser) || after.Len() != 0 {
					t.Error("the failure has left traces")
				}
			})
		}
	})
}

// userBroken is a database on which one kind of statement does not work inside
// a transaction: it fails with err or, if that is nil, has no effect, like a
// trigger can achieve.
type userBroken struct {
	db.Opener
	statement string // "select user", "delete account"
	err       error
}

func (o userBroken) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	d, err := o.Opener.Open(ctx, opts)
	if err != nil {
		return nil, err
	}
	// The wrapper hides this capability.
	if m, ok := d.(db.Migrator); ok {
		plan, err := m.PlanMigration(ctx)
		if err != nil {
			return nil, err
		}
		if err := plan.Apply(ctx); err != nil {
			return nil, err
		}
	}
	return userBrokenDriver{d, o}, nil
}

type userBrokenDriver struct {
	db.Driver
	broken userBroken
}

func (d userBrokenDriver) Begin(ctx context.Context) (db.Tx, error) {
	tx, err := d.Driver.Begin(ctx)
	return userBrokenTx{tx, d.broken}, err
}

type userBrokenTx struct {
	db.Tx
	broken userBroken
}

func (tx userBrokenTx) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	if tx.broken.statement == "select "+q.Table.Key {
		return nil, tx.broken.err
	}
	return tx.Tx.Select(ctx, q)
}

func (tx userBrokenTx) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	if tx.broken.statement == "delete "+q.Table.Key {
		return nil, 0, tx.broken.err
	}
	return tx.Tx.Delete(ctx, q)
}
