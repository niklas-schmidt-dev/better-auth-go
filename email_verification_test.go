package betterauth_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

type emailMails = betterauthtest.Recorder[betterauth.VerificationMail]

func emailServer(t *testing.T, configure ...func(*betterauth.Config)) (*betterauthtest.Instance, *emailMails) {
	t.Helper()
	mails := &emailMails{}
	srv := betterauthtest.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.EmailVerification.Send = mails.Record
	}}, configure...)...)
	mails.Reset()
	return srv, mails
}

// emailToken returns a verification token for the test user without the delay
// of the endpoint.
func emailToken(t *testing.T, srv *betterauthtest.Instance, token betterauth.EmailToken) string {
	t.Helper()
	s, err := srv.SignEmailToken(token)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func emailVerify(t *testing.T, c *betterauthtest.Client, token string) *betterauthtest.Reply {
	t.Helper()
	return c.Get(t, "/verify-email?token="+url.QueryEscape(token))
}

func emailSession(t *testing.T, c *betterauthtest.Client) *betterauth.SessionUser {
	t.Helper()
	return c.Get(t, "/get-session").Want(t, http.StatusOK).Decode[*betterauth.SessionUser](t)
}

func TestEmailToken(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	for want, token := range map[string]betterauth.EmailToken{
		`{"email":"a@test.com","userId":"u"`: {Email: "A@Test.com", UserID: "u"},
		`{"email":"a@test.com"`:              {Email: "a@test.com"},
		`{"email":"a@test.com","updateTo":"b@test.com","requestType":"change-email-confirmation","userId":"u"`: {Email: "a@test.com", NewEmail: "B@Test.com", Purpose: betterauth.ConfirmEmailChange, UserID: "u"},
	} {
		parts := strings.Split(emailToken(t, srv, token), ".")
		header, _ := base64.RawURLEncoding.DecodeString(parts[0])
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		if string(header) != `{"alg":"HS256"}` || !strings.HasPrefix(string(payload), want+`,"iat":`) {
			t.Errorf("token %s.%s, want %s", header, payload, want)
		}
	}
}

func TestSendVerificationEmail(t *testing.T) {
	t.Parallel()
	user := betterauthtest.TestUser()
	in := func(email string) map[string]any { return map[string]any{"email": email} }

	// Without a session the answer and its time are the same for everybody.
	t.Run("anonymous", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			mails := &emailMails{}
			srv := betterauthtest.Options{Database: "memory"}.New(t, func(c *betterauth.Config) {
				c.EmailVerification.Send = func(ctx context.Context, m betterauth.VerificationMail) error {
					time.Sleep(200 * time.Millisecond)
					return mails.Record(ctx, m)
				}
			})
			verified := betterauth.User{Name: "v", Email: "verified@test.com", EmailVerified: true}
			if err := srv.Users.Create(t.Context(), &verified, betterauth.ProvisioningSource{Method: "admin"}); err != nil {
				t.Fatal(err)
			}
			for _, tt := range []struct {
				email string
				mails int
			}{{strings.ToUpper(user.Email), 1}, {"missing@test.com", 0}, {verified.Email, 0}} {
				mails.Reset()
				start := time.Now()
				r := srv.Client().Post(t, "/send-verification-email", in(tt.email)).Want(t, http.StatusOK)
				if took := time.Since(start); took != 500*time.Millisecond || string(r.Body) != `{"status":true}` || mails.Len() != tt.mails {
					t.Errorf("%s: %s after %v, %d mails", tt.email, r.Body, took, mails.Len())
				}
			}
			mails.Fail(&betterauth.Error{Status: http.StatusTooManyRequests, Code: "RATE_LIMIT_EXCEEDED", Message: "Too many requests."})
			start := time.Now()
			r := srv.Client().Post(t, "/send-verification-email", in(user.Email)).Want(t, http.StatusTooManyRequests)
			if took := time.Since(start); r.Code() != "RATE_LIMIT_EXCEEDED" || took != 500*time.Millisecond {
				t.Errorf("a failure: %s after %v", r.Body, took)
			}
		})
	})
	t.Run("signed in", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv, mails := emailServer(t)
			browser := srv.SignIn(t)
			callbackURL := "http://localhost:3000/app?redirect=/dashboard&tab=settings"
			start := time.Now()
			browser.Post(t, "/send-verification-email", map[string]any{"email": strings.ToUpper(user.Email), "callbackURL": callbackURL}).Want(t, http.StatusOK)
			if took := time.Since(start); took > 400*time.Millisecond {
				t.Errorf("a signed-in user has to wait %v", took)
			}
			m := mails.Last(t)
			link, err := url.Parse(m.URL)
			if err != nil || link.Query().Get("callbackURL") != callbackURL || link.Query().Get("token") != m.Token || m.User.Email != user.Email {
				t.Errorf("mail %+v, %v", m, err)
			}
			browser.Post(t, "/send-verification-email", in("other@test.com")).WantError(t, http.StatusBadRequest, betterauth.ErrEmailMismatch)
			browser.Post(t, "/send-verification-email", in("nobody")).WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
			browser.Open(t, m.URL).Want(t, http.StatusFound)
			browser.Post(t, "/send-verification-email", in(user.Email)).WantError(t, http.StatusBadRequest, betterauth.ErrEmailAlreadyVerified)
			if mails.Len() != 1 {
				t.Errorf("%d mails", mails.Len())
			}
		})
	})
	t.Run("without a sender", func(t *testing.T) {
		t.Parallel()
		betterauthtest.New(t).Client().Post(t, "/send-verification-email", in(user.Email)).
			WantError(t, http.StatusBadRequest, betterauth.ErrVerificationEmailNotEnabled)
	})
}

func TestVerifyEmail(t *testing.T) {
	t.Parallel()
	user := betterauthtest.TestUser()

	t.Run("verifies", func(t *testing.T) {
		t.Parallel()
		var before, after betterauthtest.Recorder[*betterauth.User]
		srv, _ := emailServer(t, func(c *betterauth.Config) {
			c.EmailVerification.BeforeVerify, c.EmailVerification.AfterVerify = before.Record, after.Record
		})
		token := emailToken(t, srv, betterauth.EmailToken{Email: user.Email, UserID: signUpUser(t, srv, user.Email).ID})
		for i := range 2 {
			r := emailVerify(t, srv.Client(), token).Want(t, http.StatusOK)
			if string(r.Body) != `{"status":true,"user":null}` || len(r.Cookies()) > 0 {
				t.Errorf("use %d: %s, cookies %v", i+1, r.Body, r.Cookies())
			}
		}
		if !signUpUser(t, srv, user.Email).EmailVerified {
			t.Error("not verified")
		}
		if before.Len() != 1 || before.Last(t).EmailVerified || after.Len() != 1 || !after.Last(t).EmailVerified || after.Last(t).Email != user.Email {
			t.Errorf("callbacks got %+v and %+v", before.All(), after.All())
		}
	})
	t.Run("redirects", func(t *testing.T) {
		t.Parallel()
		srv, _ := emailServer(t)
		good := emailToken(t, srv, betterauth.EmailToken{Email: user.Email})
		for _, tt := range []struct{ token, callbackURL, want string }{
			{good, "/callback", "/callback"},
			{good, "/sign-in?verifiedEmail=test%2Buser%40example.com", "/sign-in?verifiedEmail=test%2Buser%40example.com"},
			{"wrong", "/callback", "/callback?error=INVALID_TOKEN"},
			{"wrong", "/callback?a=%2F#top", "/callback?a=%2F&error=INVALID_TOKEN#top"},
			{emailToken(t, srv, betterauth.EmailToken{Email: "missing@test.com"}), "http://localhost:3000/", "http://localhost:3000/?error=USER_NOT_FOUND"},
		} {
			r := srv.Client().Open(t, "/verify-email?token="+tt.token+"&callbackURL="+url.QueryEscape(tt.callbackURL)).Want(t, http.StatusFound)
			if r.Location() != tt.want {
				t.Errorf("%s leads to %s, want %s", tt.callbackURL, r.Location(), tt.want)
			}
		}
		srv.Client().Open(t, "/verify-email?token="+good+"&callbackURL=http%3A%2F%2Fmalicious.com").WantError(t, http.StatusForbidden, betterauth.ErrInvalidCallbackURL)
	})
	t.Run("refuses", func(t *testing.T) {
		t.Parallel()
		srv, _ := emailServer(t)
		sign := func(claims map[string]any) string {
			s, err := jose.SignFor(jose.SecretKey(srv.Keys()), claims, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		for name, tt := range map[string]struct {
			token string
			want  *betterauth.Error
		}{
			"no token":                 {"x", betterauth.ErrInvalidToken},
			"other signature":          {emailToken(t, srv, betterauth.EmailToken{Email: user.Email}) + "x", betterauth.ErrInvalidToken},
			"unknown address":          {emailToken(t, srv, betterauth.EmailToken{Email: "missing@test.com"}), betterauth.ErrUserNotFound},
			"another user":             {emailToken(t, srv, betterauth.EmailToken{Email: user.Email, UserID: "earlier-owner"}), betterauth.ErrInvalidToken},
			"JWT for other uses":       {sign(map[string]any{"session": map[string]any{}}), betterauth.ErrInvalidToken},
			"claims of a wrong type":   {sign(map[string]any{"email": 5}), betterauth.ErrInvalidToken},
			"change without a user":    {emailToken(t, srv, betterauth.EmailToken{Email: user.Email, NewEmail: "new@test.com"}), betterauth.ErrInvalidToken},
			"change of a missing user": {emailToken(t, srv, betterauth.EmailToken{Email: user.Email, NewEmail: "new@test.com", UserID: "x"}), betterauth.ErrUserNotFound},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				emailVerify(t, srv.Client(), tt.token).WantError(t, http.StatusUnauthorized, tt.want)
			})
		}
	})
	t.Run("expires", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := betterauthtest.Options{Database: "memory"}.New(t, func(c *betterauth.Config) { c.EmailVerification.ExpiresIn = 10 * time.Second })
			token := emailToken(t, srv, betterauth.EmailToken{Email: user.Email})
			time.Sleep(10 * time.Second)
			emailVerify(t, srv.Client(), token).WantError(t, http.StatusUnauthorized, betterauth.ErrTokenExpired)
			token = emailToken(t, srv, betterauth.EmailToken{Email: user.Email})
			time.Sleep(9 * time.Second)
			emailVerify(t, srv.Client(), token).Want(t, http.StatusOK)
		})
	})
	t.Run("signs in", func(t *testing.T) {
		t.Parallel()
		srv, _ := emailServer(t, func(c *betterauth.Config) { c.EmailVerification.AutoSignIn = true })
		id := signUpUser(t, srv, user.Email).ID
		token := emailToken(t, srv, betterauth.EmailToken{Email: user.Email, UserID: id})
		browser := srv.Client()
		emailVerify(t, browser, token).Want(t, http.StatusOK)
		if s := emailSession(t, browser); s == nil || !s.User.EmailVerified || s.User.ID != id {
			t.Errorf("session %+v", s)
		}
		// A link that has done its work does not sign in again.
		if r := emailVerify(t, srv.Client(), token).Want(t, http.StatusOK); len(r.Cookies()) > 0 {
			t.Errorf("cookies %v", r.Cookies())
		}
	})
	t.Run("keeps the session of the user", func(t *testing.T) {
		t.Parallel()
		srv, _ := emailServer(t, func(c *betterauth.Config) {
			c.EmailVerification.AutoSignIn, c.Session.CookieCache.Enabled = true, true
		})
		browser := srv.SignIn(t)
		before := emailSession(t, browser)
		emailVerify(t, browser, emailToken(t, srv, betterauth.EmailToken{Email: user.Email})).Want(t, http.StatusOK)
		if s := emailSession(t, browser); s == nil || s.Session.Token != before.Session.Token || !s.User.EmailVerified {
			t.Errorf("session %+v", s)
		}
	})
	t.Run("replaces the session of another user", func(t *testing.T) {
		t.Parallel()
		srv, _ := emailServer(t, func(c *betterauth.Config) { c.EmailVerification.AutoSignIn = true })
		browser := srv.Client()
		browser.SignUp(t, betterauthtest.Credentials{Name: "Other", Email: "other@test.com", Password: "password123"})
		emailVerify(t, browser, emailToken(t, srv, betterauth.EmailToken{Email: user.Email})).Want(t, http.StatusOK)
		if s := emailSession(t, browser); s == nil || s.User.Email != user.Email {
			t.Errorf("session %+v", s)
		}
	})
	t.Run("callback fails", func(t *testing.T) {
		t.Parallel()
		srv, _ := emailServer(t, func(c *betterauth.Config) {
			c.EmailVerification.BeforeVerify = func(context.Context, *betterauth.User) error { return errors.New("not today") }
		})
		emailVerify(t, srv.Client(), emailToken(t, srv, betterauth.EmailToken{Email: user.Email})).Want(t, http.StatusInternalServerError)
		if signUpUser(t, srv, user.Email).EmailVerified {
			t.Error("verified all the same")
		}
	})
	t.Run("reaches all sessions in secondary storage", func(t *testing.T) {
		t.Parallel()
		srv, _ := emailServer(t, func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() })
		one, two := srv.SignIn(t), srv.SignIn(t)
		emailVerify(t, one, emailToken(t, srv, betterauth.EmailToken{Email: user.Email})).Want(t, http.StatusOK)
		for _, c := range []*betterauthtest.Client{one, two} {
			if s := emailSession(t, c); s == nil || !s.User.EmailVerified {
				t.Errorf("session %+v", s)
			}
		}
	})
}

// Callbacks find the request that caused a mail in the context, with its body.
func TestMailCallbacksSeeTheRequest(t *testing.T) {
	t.Parallel()
	type seen struct{ path, email, raw string }
	var got betterauthtest.Recorder[seen]
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.EmailPassword.RequireEmailVerification = true
		c.EmailVerification.SendOnSignIn = true
		c.EmailVerification.Send = func(ctx context.Context, m betterauth.VerificationMail) error {
			r, ok := betterauth.RequestFrom(ctx)
			if !ok {
				return errors.New("no request")
			}
			email, _ := r.Body()["email"].(string)
			return got.Record(ctx, seen{r.Path, email, string(r.RawBody())})
		}
	})
	for path, body := range map[string]map[string]any{
		"/sign-up/email":           signUpBody("new@test.com"),
		"/sign-in/email":           signInBody(betterauthtest.TestUser().Email, betterauthtest.TestUser().Password),
		"/send-verification-email": {"email": betterauthtest.TestUser().Email},
	} {
		srv.Client().Post(t, path, body)
		if s := got.Last(t); s.path != path || s.email != body["email"] || !strings.Contains(s.raw, s.email) {
			t.Errorf("%s: callback saw %+v", path, s)
		}
	}
}
