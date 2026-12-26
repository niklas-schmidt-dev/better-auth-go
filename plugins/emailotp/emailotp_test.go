package emailotp_test

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
)

func TestVerifyEmail(t *testing.T) {
	t.Parallel()
	var before, after betterauthtest.Recorder[*betterauth.User]
	s := newServer(t, emailotp.Config{}, func(c *betterauth.Config) {
		c.EmailVerification.BeforeVerify, c.EmailVerification.AfterVerify = before.Record, after.Record
	})
	code := s.send(t, testUser.Email, emailotp.VerifyEmail)
	if !regexp.MustCompile(`^[0-9]{6}$`).MatchString(code) {
		t.Errorf("code %q", code)
	}
	type result struct {
		Status bool            `json:"status"`
		Token  *string         `json:"token"`
		User   betterauth.User `json:"user"`
	}
	res := s.verify(t, testUser.Email, code).Want(t, 200).Decode[result](t)
	if !res.Status || res.Token != nil || !res.User.EmailVerified || !s.user(t, testUser.Email).EmailVerified {
		t.Errorf("result %+v", res)
	}
	if before.Len() != 1 || before.Last(t).EmailVerified || after.Len() != 1 || !after.Last(t).EmailVerified {
		t.Errorf("hooks got %+v and %+v", before.All(), after.All())
	}
	if s.stored(t, emailotp.VerifyEmail, testUser.Email) != "" {
		t.Error("the code is still stored")
	}
	s.verify(t, testUser.Email, code).WantError(t, 400, emailotp.ErrInvalid)

	t.Run("with sign-in", func(t *testing.T) {
		s := newServer(t, emailotp.Config{}, func(c *betterauth.Config) { c.EmailVerification.AutoSignIn = true })
		code := s.send(t, testUser.Email, emailotp.VerifyEmail)
		browser := s.Client()
		res := browser.Post(t, "/email-otp/verify-email", object{"email": testUser.Email, "otp": code}).Want(t, 200).Decode[result](t)
		if now := current(t, browser); res.Token == nil || now == nil || now.Session.Token != *res.Token || !now.User.EmailVerified {
			t.Errorf("result %+v, session %+v", res, now)
		}
	})
	t.Run("leftover code", func(t *testing.T) {
		// A code that was never used must not sign in to an account that has been
		// verified in another way.
		var after betterauthtest.Recorder[*betterauth.User]
		s := newServer(t, emailotp.Config{}, func(c *betterauth.Config) {
			c.EmailVerification.AutoSignIn, c.EmailVerification.AfterVerify = true, after.Record
		})
		leftover := s.send(t, testUser.Email, emailotp.VerifyEmail)
		s.signIn(t, testUser.Email, s.send(t, testUser.Email, emailotp.SignIn)).Want(t, 200)
		sessions := func() int {
			list, err := s.Sessions.AllByUser(t.Context(), s.user(t, testUser.Email).ID)
			if err != nil {
				t.Fatal(err)
			}
			return len(list)
		}
		n := sessions()
		after.Reset()
		reply := s.verify(t, testUser.Email, leftover).Want(t, 200)
		if res := reply.Decode[result](t); !res.Status || res.Token != nil || len(reply.Cookies()) != 0 || sessions() != n || after.Len() != 0 {
			t.Errorf("result %+v, cookies %v, %d sessions more, %d hooks", res, reply.Cookies(), sessions()-n, after.Len())
		}
	})
	t.Run("no user", func(t *testing.T) {
		code, err := s.plugin.API.CreateCode.Call(t.Context(), emailotp.SendCodeInput{Email: "nobody@example.com", Purpose: emailotp.VerifyEmail})
		if err != nil {
			t.Fatal(err)
		}
		s.verify(t, "nobody@example.com", code).WantError(t, 400, betterauth.ErrUserNotFound)
	})
}

// Verifying the address of one user must not mark the one who is signed in.
func TestVerifyEmailCookieCache(t *testing.T) {
	t.Parallel()
	s := newServer(t, emailotp.Config{}, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true })
	browser := s.signUp(t, "user-b@test.com")
	browser.Post(t, "/email-otp/verify-email", object{"email": testUser.Email, "otp": s.send(t, testUser.Email, emailotp.VerifyEmail)}).Want(t, 200)
	if now := current(t, browser); now.User.Email != "user-b@test.com" || now.User.EmailVerified {
		t.Errorf("session of the other user: %+v", now.User)
	}
	browser.Post(t, "/email-otp/verify-email", object{"email": "user-b@test.com", "otp": s.send(t, "user-b@test.com", emailotp.VerifyEmail)}).Want(t, 200)
	if now := current(t, browser); !now.User.EmailVerified {
		t.Errorf("the copy in the cookie is stale: %+v", now.User)
	}
}

func TestSignIn(t *testing.T) {
	t.Parallel()
	s := newServer(t, emailotp.Config{}, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{
			{Name: "lang", Kind: db.KindString, Nullable: true},
			{Name: "isAdmin", Kind: db.KindBool, ReadOnly: true, Default: func() any { return false }},
		}
	})
	browser := s.Client()
	code := s.send(t, testUser.Email, emailotp.SignIn)
	res := browser.Post(t, "/sign-in/email-otp", object{"email": testUser.Email, "otp": code}).Want(t, 200).Decode[session](t)
	if now := current(t, browser); now == nil || res.Token == "" || now.Session.Token != res.Token {
		t.Errorf("result %+v, session %+v", res, now)
	}
	if s.stored(t, emailotp.SignIn, testUser.Email) != "" {
		t.Error("the code is still stored")
	}
	s.signIn(t, testUser.Email, code).WantError(t, 400, emailotp.ErrInvalid)

	t.Run("new user", func(t *testing.T) {
		code := s.send(t, "New@Example.com", emailotp.SignIn)
		if to := s.mails.Last(t).Email; to != "new@example.com" {
			t.Errorf("mail to %q", to)
		}
		u := s.signIn(t, "NEW@example.COM", code).Want(t, 200).Decode[session](t).User
		if u.Email != "new@example.com" || !u.EmailVerified || u.Name != "" || u.Image != nil || u.Extra["isAdmin"] != false {
			t.Errorf("user %+v", u)
		}
	})
	t.Run("new user with a profile", func(t *testing.T) {
		browser := s.Client()
		browser.Post(t, "/sign-in/email-otp", object{
			"email": "profile@example.com", "otp": s.send(t, "profile@example.com", emailotp.SignIn),
			"name": "Test User", "image": "https://example.com/avatar.png", "lang": "ko", "isAdmin": true, "unknown": 1,
		}).Want(t, 200)
		u := current(t, browser).User
		if u.Name != "Test User" || u.Image == nil || *u.Image != "https://example.com/avatar.png" || u.Extra["lang"] != "ko" || u.Extra["isAdmin"] != false {
			t.Errorf("user %+v", u)
		}
	})
	t.Run("known user keeps the profile", func(t *testing.T) {
		s.Client().Post(t, "/sign-in/email-otp", object{
			"email": testUser.Email, "otp": s.send(t, testUser.Email, emailotp.SignIn), "name": "Other",
		}).Want(t, 200)
		if u := s.user(t, testUser.Email); u.Name != testUser.Name {
			t.Errorf("name %q", u.Name)
		}
	})
	t.Run("sign-up refused by policy", func(t *testing.T) {
		s := newServer(t, emailotp.Config{}, func(c *betterauth.Config) {
			c.User.Validate = func(_ context.Context, src betterauth.Provisioning) error {
				u := src.User
				if src.Method == "email-otp" && strings.HasSuffix(u.Email, "@blocked.com") {
					return &betterauth.Rejection{Reason: "email_otp_blocked", Description: "OTP sign-up is not allowed"}
				}
				return nil
			}
		})
		reply := s.signIn(t, "new@blocked.com", s.send(t, "new@blocked.com", emailotp.SignIn)).Want(t, 403)
		if reply.Code() != "email_otp_blocked" || reply.Message() != "OTP sign-up is not allowed" {
			t.Errorf("reply %s", reply.Body)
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
		s := newServer(t, emailotp.Config{}, func(c *betterauth.Config) {
			c.DatabaseHooks.User.BeforeCreate = func(context.Context, *betterauth.User) error { return veto("user") }
			c.DatabaseHooks.User.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.User]) error { return veto("update") }
			c.DatabaseHooks.Session.BeforeCreate = func(context.Context, *betterauth.Session) error { return veto("session") }
		})
		code := s.send(t, "new@example.com", emailotp.SignIn)
		refuse = "user"
		s.signIn(t, "new@example.com", code).WantError(t, 500, betterauth.ErrFailedToCreateUser)
		refuse = ""
		code = s.send(t, testUser.Email, emailotp.SignIn)
		refuse = "update"
		s.signIn(t, testUser.Email, code).WantError(t, 400, emailotp.ErrInvalid)
		code = s.send(t, testUser.Email, emailotp.VerifyEmail)
		s.verify(t, testUser.Email, code).WantError(t, 500, betterauth.ErrFailedToUpdateUser)
		refuse = "session"
		s.signIn(t, "new@example.com", s.send(t, "new@example.com", emailotp.SignIn)).WantError(t, 500, betterauth.ErrFailedToCreateSession)
	})
}

// Whoever registered an address without proving it loses access when the owner
// signs in.
func TestSignInTakesOver(t *testing.T) {
	t.Parallel()
	s := newServer(t, emailotp.Config{})
	squatter := s.SignIn(t)
	id := s.user(t, testUser.Email).ID
	if err := s.Accounts.Create(t.Context(), &betterauth.Account{UserID: id, ProviderID: "google", AccountID: "attacker"}); err != nil {
		t.Fatal(err)
	}
	u := s.signIn(t, testUser.Email, s.send(t, testUser.Email, emailotp.SignIn)).Want(t, 200).Decode[session](t).User
	if u.ID != id || !u.EmailVerified || !s.user(t, testUser.Email).EmailVerified {
		t.Errorf("user %+v", u)
	}
	if accounts, err := s.Accounts.ByUser(t.Context(), id); len(accounts) != 0 || err != nil {
		t.Errorf("accounts %+v, %v", accounts, err)
	}
	if passwordWorks(t, s, testUser.Email, testUser.Password) || current(t, squatter) != nil {
		t.Error("the squatter still has access")
	}
}

func TestSendAfterSignUp(t *testing.T) {
	t.Parallel()
	type generated struct {
		email   string
		purpose emailotp.Purpose
	}
	var asked []generated
	s := newServer(t, emailotp.Config{SendOnSignUp: true, Generate: func(_ context.Context, email string, p emailotp.Purpose) (string, error) {
		asked = append(asked, generated{email, p})
		return "123456", nil
	}})
	s.mails.Reset()
	asked = nil
	s.signUp(t, "test8@email.com")
	want := emailotp.Mail{Email: "test8@email.com", Code: "123456", Purpose: emailotp.VerifyEmail}
	if s.mails.Len() != 1 || s.mails.Last(t) != want || !slices.Equal(asked, []generated{{want.Email, want.Purpose}}) {
		t.Errorf("mails %+v, codes for %+v", s.mails.All(), asked)
	}
	s.verify(t, want.Email, want.Code).Want(t, 200)
	s.Client().Post(t, "/sign-up/email", object{"email": want.Email, "password": "password1234", "name": "X"}).Want(t, 422)
	if s.mails.Len() != 1 {
		t.Error("a failed sign-up sent a code")
	}

	t.Run("code refused by a hook", func(t *testing.T) {
		refuse := false
		s := newServer(t, emailotp.Config{SendOnSignUp: true}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error {
				if refuse {
					return betterauth.ErrCancelWrite
				}
				return nil
			}
		})
		s.mails.Reset()
		refuse = true
		s.signUp(t, "new@test.com")
		if s.user(t, "new@test.com") == nil || s.mails.Len() != 0 {
			t.Errorf("%d mails", s.mails.Len())
		}
	})
}

func TestOverrideEmailVerification(t *testing.T) {
	t.Parallel()
	var after betterauthtest.Recorder[*betterauth.User]
	s := newServer(t, emailotp.Config{OverrideEmailVerification: true, SendOnSignUp: true}, func(c *betterauth.Config) {
		c.EmailVerification.SendOnSignUp, c.EmailVerification.AfterVerify = betterauth.On, after.Record
	})
	s.mails.Reset()
	s.signUp(t, "test-otp-override@email.com")
	if m := s.mails.All(); len(m) != 1 || m[0].Email != "test-otp-override@email.com" || m[0].Purpose != emailotp.VerifyEmail || len(m[0].Code) != 6 {
		t.Fatalf("mails %+v", m)
	}
	if u := s.verify(t, "test-otp-override@email.com", s.mails.Last(t).Code).Want(t, 200).Decode[session](t).User; !u.EmailVerified {
		t.Errorf("user %+v", u)
	}
	if after.Len() != 1 || after.Last(t).Email != "test-otp-override@email.com" || !after.Last(t).EmailVerified {
		t.Errorf("AfterVerify got %+v", after.All())
	}
	s.Client().Post(t, "/send-verification-email", object{"email": testUser.Email}).Want(t, 200)
	s.verify(t, testUser.Email, s.mails.Last(t).Code).Want(t, 200)

	t.Run("off", func(t *testing.T) {
		for _, override := range []bool{false, true} {
			// A function of the application wins.
			var links betterauthtest.Recorder[betterauth.VerificationMail]
			s := newServer(t, emailotp.Config{OverrideEmailVerification: override}, func(c *betterauth.Config) {
				c.EmailVerification.SendOnSignUp, c.EmailVerification.Send = betterauth.On, links.Record
			})
			if links.Len() != 1 || s.mails.Len() != 0 {
				t.Errorf("%d links and %d codes", links.Len(), s.mails.Len())
			}
		}
	})
}

func TestSendCode(t *testing.T) {
	t.Parallel()
	s := newServer(t, emailotp.Config{DisableSignUp: true})
	send := func(email string, purpose any) *betterauthtest.Reply {
		return s.Client().Post(t, "/email-otp/send-verification-otp", object{"email": email, "type": purpose})
	}
	send("invalid-email", emailotp.VerifyEmail).WantError(t, 400, betterauth.ErrInvalidEmail)
	send(testUser.Email, "other").WantError(t, 400, betterauth.ErrValidationError)
	if m := send(testUser.Email, emailotp.ChangeEmail).Want(t, 400).Message(); m != "Invalid OTP type" {
		t.Errorf("message %q", m)
	}
	// The answer is the same for an unknown address, but nothing is sent.
	for _, purpose := range []emailotp.Purpose{emailotp.SignIn, emailotp.VerifyEmail, emailotp.ResetPassword} {
		s.mails.Reset()
		unknown := send("non-existent@domain.com", purpose).Want(t, 200)
		if s.mails.Len() != 0 || s.stored(t, purpose, "non-existent@domain.com") != "" {
			t.Errorf("%s: a code for an unknown address was sent or stored", purpose)
		}
		known := send(testUser.Email, purpose).Want(t, 200)
		if s.mails.Len() != 1 || string(known.Body) != string(unknown.Body) {
			t.Errorf("%s: %d mails, answers %s and %s", purpose, s.mails.Len(), known.Body, unknown.Body)
		}
	}
	// So are the answers to a wrong code.
	known, unknown := s.check(t, testUser.Email, emailotp.VerifyEmail, "x"), s.check(t, "non-existent@domain.com", emailotp.VerifyEmail, "x")
	if known.WantError(t, 400, emailotp.ErrInvalid); string(known.Body) != string(unknown.WantError(t, 400, emailotp.ErrInvalid).Body) {
		t.Errorf("answers %s and %s", known.Body, unknown.Body)
	}
	// A code for an address without a user does not create one.
	code, err := s.plugin.API.CreateCode.Call(t.Context(), emailotp.SendCodeInput{Email: "new@example.com", Purpose: emailotp.SignIn})
	if err != nil {
		t.Fatal(err)
	}
	s.signIn(t, "new@example.com", code).WantError(t, 400, emailotp.ErrInvalid)

	t.Run("failing mail", func(t *testing.T) {
		s.mails.Fail(errors.New("mail server down"))
		send(testUser.Email, emailotp.SignIn).Want(t, 200)
	})
	t.Run("no mail function", func(t *testing.T) {
		p := emailotp.New(emailotp.Config{SendOnSignUp: true})
		s := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{p} })
		reply := s.Client().Post(t, "/email-otp/send-verification-otp", object{"email": testUser.Email, "type": "sign-in"}).Want(t, 400)
		if reply.Message() != "send email verification is not implemented" {
			t.Errorf("message %q", reply.Message())
		}
		// Codes that the application delivers itself still work.
		code, err := p.API.CreateCode.Call(t.Context(), emailotp.SendCodeInput{Email: testUser.Email, Purpose: emailotp.SignIn})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.API.SignIn.Call(t.Context(), emailotp.SignInInput{Email: testUser.Email, Code: code}); err != nil {
			t.Error(err)
		}
	})
}

func TestSendCodeOrigins(t *testing.T) {
	t.Parallel()
	s := newServer(t, emailotp.Config{})
	header := betterauthtest.WithHeader
	body := object{"email": "attacker@evil.com", "type": "sign-in"}
	const path = "/email-otp/send-verification-otp"
	s.Client().Post(t, path, body, header("Origin", "https://evil.com"),
		header("Sec-Fetch-Site", "cross-site"), header("Sec-Fetch-Mode", "navigate"), header("Sec-Fetch-Dest", "document")).
		WantError(t, 403, betterauth.ErrCrossSiteNavigationLoginBlocked)
	none := []betterauthtest.RequestOption{header("Sec-Fetch-Site", ""), header("Sec-Fetch-Mode", ""), header("Sec-Fetch-Dest", "")}
	s.Client().Post(t, path, body, append(none, header("Origin", "https://evil.com"))...).WantError(t, 403, betterauth.ErrInvalidOrigin)
	if s.mails.Len() != 0 {
		t.Error("another site has sent a mail")
	}
	s.Client().Post(t, path, body, append(none, header("Origin", ""))...).Want(t, 200)
	if s.mails.Len() != 1 {
		t.Errorf("%d mails", s.mails.Len())
	}
}

func TestServerCodes(t *testing.T) {
	t.Parallel()
	custom := func(_ context.Context, code string) (string, error) { return code + "encrypted", nil }
	for _, test := range []struct {
		name     string
		storage  emailotp.Storage
		readable bool
	}{
		{"plain", emailotp.Storage{}, true},
		{"hashed", emailotp.Storage{Hashed: true}, false},
		{"encrypted", emailotp.Storage{Encrypted: true}, true},
		{"custom cipher", emailotp.Storage{Encrypt: custom, Decrypt: func(_ context.Context, v string) (string, error) {
			return strings.TrimSuffix(v, "encrypted"), nil
		}}, true},
		{"custom hash", emailotp.Storage{Hash: custom}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			s := newServer(t, emailotp.Config{Storage: test.storage})
			ctx := t.Context()
			in := emailotp.GetCodeInput{Email: "New@Example.com", Purpose: emailotp.SignIn}
			if res, err := s.plugin.API.GetCode.Call(ctx, in); err != nil || res.Code != nil {
				t.Errorf("GetCode without a code = %v, %v", res.Code, err)
			}
			code := s.send(t, "new@example.com", emailotp.SignIn)
			value := s.stored(t, emailotp.SignIn, "new@example.com")
			if sealed, attempts, _ := strings.Cut(value, ":"); attempts != "0" || (sealed == code) != (test.name == "plain") {
				t.Errorf("stored value %q of the code %s", value, code)
			}
			res, err := s.plugin.API.GetCode.Call(ctx, in)
			if test.readable && (err != nil || res.Code == nil || *res.Code != code) {
				t.Errorf("GetCode = %v, %v, want %s", res.Code, err, code)
			}
			if e, ok := errors.AsType[*betterauth.Error](err); !test.readable && (!ok || e.Status != 400 || e.Message != "OTP is hashed, cannot return the plain text OTP") {
				t.Errorf("GetCode of a hashed code: %v", err)
			}
			if u := s.signIn(t, "new@example.com", code).Want(t, 200).Decode[session](t).User; u.Email != "new@example.com" {
				t.Errorf("user %+v", u)
			}

			create := emailotp.SendCodeInput{Email: "New@example.com", Purpose: emailotp.SignIn}
			first, err := s.plugin.API.CreateCode.Call(ctx, create)
			second, err2 := s.plugin.API.CreateCode.Call(ctx, create)
			if err != nil || err2 != nil || len(first) != 6 || len(second) != 6 {
				t.Fatalf("CreateCode = %q, %v and %q, %v", first, err, second, err2)
			}
			s.signIn(t, "new@example.com", second).Want(t, 200)
		})
	}

	// Neither is reachable over HTTP.
	s := newServer(t, emailotp.Config{})
	s.Client().Post(t, "/email-otp/create-verification-otp", object{"email": "a@example.com", "type": "sign-in"}).Want(t, 404)
	s.Client().Get(t, "/email-otp/get-verification-otp?email=a@example.com&type=sign-in").Want(t, 404)
}

func TestGenerate(t *testing.T) {
	t.Parallel()
	next, fail := "123456", error(nil)
	s := newServer(t, emailotp.Config{Digits: 8, Generate: func(context.Context, string, emailotp.Purpose) (string, error) { return next, fail }})
	if code := s.send(t, testUser.Email, emailotp.VerifyEmail); code != "123456" {
		t.Errorf("code %q", code)
	}
	s.verify(t, testUser.Email, "123456").Want(t, 200)
	next = ""
	if code := s.send(t, testUser.Email, emailotp.SignIn); len(code) != 8 {
		t.Errorf("code %q instead of a random one", code)
	}
	fail = errors.New("down")
	s.Client().Post(t, "/email-otp/send-verification-otp", object{"email": testUser.Email, "type": "sign-in"}).Want(t, 500)
}

func TestExpiry(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newServer(t, emailotp.Config{})
		code := s.send(t, testUser.Email, emailotp.VerifyEmail)
		time.Sleep(6 * time.Minute)
		s.verify(t, testUser.Email, code).WantError(t, 400, emailotp.ErrExpired)
		code = s.send(t, testUser.Email, emailotp.VerifyEmail)
		time.Sleep(4 * time.Minute)
		s.verify(t, testUser.Email, code).Want(t, 200)

		s = newServer(t, emailotp.Config{ExpiresIn: 10 * time.Second, Digits: 8})
		if code = s.send(t, testUser.Email, emailotp.VerifyEmail); len(code) != 8 {
			t.Errorf("code %q", code)
		}
		time.Sleep(11 * time.Second)
		s.verify(t, testUser.Email, code).WantError(t, 400, emailotp.ErrExpired)
	})
}

func TestReuse(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newServer(t, emailotp.Config{Reuse: true, MaxAttempts: 2})
		first := s.send(t, testUser.Email, emailotp.VerifyEmail)
		if again := s.send(t, testUser.Email, emailotp.VerifyEmail); again != first {
			t.Errorf("codes %s and %s", first, again)
		}
		if other := s.send(t, testUser.Email, emailotp.SignIn); other == first {
			t.Error("two purposes share a code")
		}
		time.Sleep(6 * time.Minute)
		second := s.send(t, testUser.Email, emailotp.VerifyEmail)
		if second == first {
			t.Error("an expired code was sent again")
		}
		s.verify(t, testUser.Email, "wrong1").WantError(t, 400, emailotp.ErrInvalid)
		s.verify(t, testUser.Email, "wrong2").WantError(t, 400, emailotp.ErrInvalid)
		if third := s.send(t, testUser.Email, emailotp.VerifyEmail); third == second {
			t.Error("a code without attempts was sent again")
		}
	})
	for name, storage := range map[string]emailotp.Storage{
		"hashed":      {Hashed: true},
		"custom hash": {Hash: func(_ context.Context, code string) (string, error) { return "hashed-" + code, nil }},
	} {
		s := newServer(t, emailotp.Config{Reuse: true, Storage: storage})
		if a, b := s.send(t, testUser.Email, emailotp.VerifyEmail), s.send(t, testUser.Email, emailotp.VerifyEmail); a == b {
			t.Errorf("%s: a code that cannot be read was sent again", name)
		}
	}
	t.Run("no user", func(t *testing.T) {
		s := newServer(t, emailotp.Config{Reuse: true, DisableSignUp: true})
		s.Client().Post(t, "/email-otp/send-verification-otp", object{"email": "nonexistent@test.com", "type": "email-verification"}).Want(t, 200)
		if s.mails.Len() != 0 {
			t.Error("a code was sent")
		}
	})
	t.Run("used while its life is extended", func(t *testing.T) {
		consume := false
		var s *server
		s = newServer(t, emailotp.Config{Reuse: true}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeUpdate = func(ctx context.Context, _ *betterauth.Update[betterauth.Verification]) error {
				if !consume {
					return nil
				}
				consume = false
				return s.Verifications.Delete(ctx, "sign-in-otp-"+testUser.Email)
			}
		})
		first := s.send(t, testUser.Email, emailotp.SignIn)
		consume = true
		second := s.send(t, testUser.Email, emailotp.SignIn)
		if first == second {
			t.Error("a code that was used was sent again")
		}
		s.check(t, testUser.Email, emailotp.SignIn, second).Want(t, 200)
	})
}

func TestRateLimit(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		config emailotp.Config
		max    int
		window time.Duration
	}{
		"default": {emailotp.Config{}, 3, time.Minute},
		"custom":  {emailotp.Config{RateLimitMax: 1, RateLimitWindow: 10 * time.Second}, 1, 10 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := newServer(t, test.config, func(c *betterauth.Config) {
					c.RateLimit.Enabled = betterauth.On
					c.Advanced.Development = true // for a client address
				})
				for _, path := range []string{
					"/email-otp/send-verification-otp", "/email-otp/check-verification-otp", "/email-otp/verify-email", "/sign-in/email-otp",
					"/email-otp/request-password-reset", "/email-otp/reset-password", "/forget-password/email-otp",
					"/email-otp/request-email-change", "/email-otp/change-email",
				} {
					post := func() int {
						return s.Client().Post(t, path, object{"email": "test@email.com", "otp": "12312", "type": "sign-in"}).Status
					}
					for i := range test.max + 1 {
						if got := post(); (got == 429) != (i == test.max) {
							t.Errorf("%s: request %d has status %d", path, i+1, got)
						}
					}
					time.Sleep(test.window + time.Second)
					if got := post(); got == 429 {
						t.Errorf("%s: still limited", path)
					}
					time.Sleep(test.window + time.Second)
				}
			})
		})
	}
}

func TestConfig(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]emailotp.Config{
		"two forms of storage": {Storage: emailotp.Storage{Hashed: true, Encrypted: true}},
		"half a cipher":        {Storage: emailotp.Storage{Encrypt: func(_ context.Context, v string) (string, error) { return v, nil }}},
		"negative digits":      {Digits: -1},
	} {
		_, err := betterauth.New(t.Context(), betterauth.Config{
			Secret: betterauthtest.Secret, BaseURL: betterauthtest.BaseURL, Plugins: []betterauth.Plugin{emailotp.New(c)},
		})
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
