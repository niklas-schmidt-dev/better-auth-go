package betterauth_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

type signInReply struct {
	Redirect bool           `json:"redirect"`
	Token    string         `json:"token"`
	URL      *string        `json:"url"`
	User     map[string]any `json:"user"`
}

func signInBody(email, password string) map[string]any {
	return map[string]any{"email": email, "password": password}
}

func TestSignInEmail(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.User.Table.Extra = signUpColumns })
	user := betterauthtest.TestUser()

	t.Run("starts a session", func(t *testing.T) {
		t.Parallel()
		browser := srv.Client()
		r := browser.SignIn(t, user.Email, user.Password)
		got := r.Decode[signInReply](t)
		if got.Token == "" || got.Redirect || got.URL != nil || got.User["email"] != user.Email || r.Header.Get("Location") != "" {
			t.Errorf("reply %s", r.Body)
		}
		if strings.Contains(string(r.Body), `"url"`) {
			t.Error("url is in the reply")
		}
		if c, ok := r.Cookie("better-auth.session_token"); !ok || c.MaxAge == 0 {
			t.Errorf("cookie %+v", c)
		}
		if c := browser.Get(t, "/get-session").Want(t, http.StatusOK).Decode[*betterauth.SessionUser](t); c == nil || c.Session.Token != got.Token {
			t.Errorf("session %+v", c)
		}
	})
	t.Run("client address and user agent", func(t *testing.T) {
		t.Parallel()
		header := http.Header{"X-Forwarded-For": {"127.0.0.1"}, "User-Agent": {"Test"}}
		res, err := srv.API.SignInEmail.Call(t.Context(), betterauth.SignInEmailInput{Email: user.Email, Password: user.Password}, betterauth.WithHeader(header))
		if err != nil {
			t.Fatal(err)
		}
		s, err := srv.Sessions.Get(t.Context(), res.Token)
		if err != nil || *s.Session.UserAgent != "Test" || *s.Session.IPAddress != "127.0.0.1" {
			t.Errorf("session %+v, %v", s, err)
		}
	})
	t.Run("callback URL", func(t *testing.T) {
		t.Parallel()
		body := signInBody(user.Email, user.Password)
		body["callbackURL"] = "/dashboard"
		r := srv.Client().Post(t, "/sign-in/email", body).Want(t, http.StatusOK)
		if got := r.Decode[signInReply](t); !got.Redirect || got.URL == nil || *got.URL != "/dashboard" || r.Header.Get("Location") != "/dashboard" {
			t.Errorf("reply %s, location %q", r.Body, r.Header.Get("Location"))
		}
		body["callbackURL"] = "https://evil.com"
		srv.Client().Post(t, "/sign-in/email", body).WantError(t, http.StatusForbidden, betterauth.ErrInvalidCallbackURL)
	})
	t.Run("remember me", func(t *testing.T) {
		t.Parallel()
		browser := srv.Client()
		body := signInBody(user.Email, user.Password)
		body["rememberMe"] = false
		r := browser.Post(t, "/sign-in/email", body).Want(t, http.StatusOK)
		if c, ok := r.Cookie("better-auth.session_token"); !ok || c.MaxAge != 0 {
			t.Errorf("cookie %+v", c)
		}
		if browser.Cookie("better-auth.dont_remember") == "" {
			t.Error("the choice is not kept")
		}
		body["rememberMe"] = true
		r = browser.Post(t, "/sign-in/email", body).Want(t, http.StatusOK)
		if c, ok := r.Cookie("better-auth.session_token"); !ok || c.MaxAge == 0 {
			t.Errorf("cookie %+v", c)
		}
		if browser.Cookie("better-auth.dont_remember") != "" {
			t.Error("the earlier choice is still there")
		}
	})
	t.Run("additional columns", func(t *testing.T) {
		t.Parallel()
		srv.Client().Post(t, "/sign-up/email", signUpBody("extra@test.com", map[string]any{"newField": "value", "note": "internal"})).Want(t, http.StatusOK)
		u := srv.Client().SignIn(t, "extra@test.com", "password123").Decode[signInReply](t).User
		if _, ok := u["note"]; ok || u["newField"] != "value" || u["isAdmin"] != true {
			t.Errorf("user %v", u)
		}
	})
}

func TestSignInRefused(t *testing.T) {
	t.Parallel()
	h := &passwordCounter{}
	var logs bytes.Buffer
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.EmailPassword.Hasher = h
		c.EmailPassword.SendResetPassword = func(context.Context, betterauth.ResetPasswordMail) error { return nil }
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	social := betterauth.User{Name: "s", Email: "social@test.com"}
	if err := srv.Users.Create(t.Context(), &social, betterauth.ProvisioningSource{Method: "oauth", ProviderID: "google"}); err != nil {
		t.Fatal(err)
	}
	empty := betterauth.User{Name: "e", Email: "empty@test.com"}
	account := &betterauth.Account{ProviderID: betterauth.CredentialProvider}
	if err := srv.Users.Create(t.Context(), &empty, betterauth.ProvisioningSource{Method: "admin"}); err != nil {
		t.Fatal(err)
	}
	account.UserID, account.AccountID = empty.ID, empty.ID
	if err := srv.Accounts.Create(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 129)
	for _, tt := range []struct {
		name, email, password string
		status                int
		want                  *betterauth.Error
		work                  int32
		log                   string
	}{
		{"wrong password", betterauthtest.TestUser().Email, "wrong-password", 401, betterauth.ErrInvalidEmailOrPassword, 1, "Invalid password"},
		{"unknown address", "missing@test.com", "password", 401, betterauth.ErrInvalidEmailOrPassword, 1, "User not found"},
		{"no password account", "social@test.com", "password", 401, betterauth.ErrInvalidEmailOrPassword, 1, "User not found"},
		{"account without password", "empty@test.com", "password", 401, betterauth.ErrInvalidEmailOrPassword, 1, "User not found"},
		{"no address", "nobody", "password", 400, betterauth.ErrInvalidEmail, 0, ""},
		{"too long", betterauthtest.TestUser().Email, long, 400, betterauth.ErrPasswordTooLong, 0, "Password is too long"},
		{"too long for an unknown address", "missing@test.com", long, 400, betterauth.ErrPasswordTooLong, 0, "Password is too long"},
	} {
		// The hasher and the log are shared, so one after the other.
		t.Run(tt.name, func(t *testing.T) {
			before := h.work()
			logs.Reset()
			r := srv.Client().Post(t, "/sign-in/email", signInBody(tt.email, tt.password)).WantError(t, tt.status, tt.want)
			if len(r.Cookies()) > 0 {
				t.Errorf("cookies %v", r.Cookies())
			}
			if n := h.work() - before; n != tt.work {
				t.Errorf("%d hashes, want %d", n, tt.work)
			}
			signInLogged(t, &logs, tt.log)
		})
	}
	t.Run("sign-up and reset log warnings too", func(t *testing.T) {
		logs.Reset()
		srv.Client().Post(t, "/sign-up/email", signUpBody("short@test.com", map[string]any{"password": "short"})).WantError(t, 400, betterauth.ErrPasswordTooShort)
		signInLogged(t, &logs, "Password is too short")
		logs.Reset()
		srv.Client().Post(t, "/request-password-reset", map[string]any{"email": "missing@test.com"}).Want(t, http.StatusOK)
		signInLogged(t, &logs, "User not found")
	})
	t.Run("password sign-in is off", func(t *testing.T) {
		off := betterauthtest.New(t, func(c *betterauth.Config) { c.EmailPassword.Enabled = false })
		if r := off.Client().Post(t, "/sign-in/email", signInBody("a@test.com", "password")).Want(t, 400); r.Code() != "EMAIL_PASSWORD_DISABLED" {
			t.Errorf("%s", r.Body)
		}
	})
	t.Run("session is vetoed", func(t *testing.T) {
		veto := false
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Session.BeforeCreate = func(context.Context, *betterauth.Session) error {
				if veto {
					return betterauth.ErrCancelWrite
				}
				return nil
			}
		})
		veto = true
		srv.Client().Post(t, "/sign-in/email", signInBody(betterauthtest.TestUser().Email, betterauthtest.TestUser().Password)).
			WantError(t, http.StatusUnauthorized, betterauth.ErrFailedToCreateSession)
	})
}

// signInLogged checks that an ordinary refusal is a warning and no error.
func signInLogged(t *testing.T, logs *bytes.Buffer, message string) {
	t.Helper()
	text := logs.String()
	if message != "" && (!strings.Contains(text, "level=WARN") || !strings.Contains(text, message)) || strings.Contains(text, "level=ERROR") {
		t.Errorf("log %q, want a warning with %q", text, message)
	}
}

// Some databases find the user and the password with one query. The accounts a user
// has decide in the same way on all of them.
func TestSignInAccounts(t *testing.T) {
	t.Parallel()
	for _, name := range []betterauthtest.Database{"sqlite", "memory", "postgres", "mysql", "mssql", "mongodb"} {
		t.Run(string(name), func(t *testing.T) {
			t.Parallel()
			var statements atomic.Int32
			srv := betterauthtest.Options{Database: name}.New(t, func(c *betterauth.Config) {
				c.Trace = func(ctx context.Context, op betterauth.Operation) (context.Context, func(betterauth.Outcome)) {
					if op.Attribute(betterauth.AttrDBOperation) != nil {
						statements.Add(1)
					}
					return ctx, func(betterauth.Outcome) {}
				}
			})
			user, conn := betterauthtest.TestUser(), srv.DB()
			signIn := func(what, email string, want int) {
				t.Helper()
				if r := srv.Client().Post(t, "/sign-in/email", signInBody(email, user.Password)); r.Status != want {
					t.Errorf("%s: status %d: %s", what, r.Status, r.Body)
				}
			}
			statements.Store(0)
			signIn("own address", user.Email, 200)
			most := int32(4) // the user, the accounts, the password once more and the new session
			if name == "postgres" || name == "mysql" || name == "mssql" {
				most = 3
			}
			if n := statements.Load(); n > most {
				t.Errorf("%d statements, want %d", n, most)
			}
			signIn("address in upper case", strings.ToUpper(user.Email), 200)
			signIn("unknown address", "nobody@example.com", 401)

			u, err := srv.Users.ByEmail(t.Context(), user.Email)
			if err != nil {
				t.Fatal(err)
			}
			own, err := srv.Accounts.Credential(t.Context(), u.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, tt := range []struct {
				name     string
				accounts []betterauth.Account
				want     int
			}{
				{"no account", nil, 401},
				{"other provider", []betterauth.Account{{ProviderID: "github", AccountID: u.ID, Password: own.Password}}, 401},
				{"provider in upper case", []betterauth.Account{{ProviderID: "CREDENTIAL", AccountID: u.ID, Password: own.Password}}, 401},
				{"no password", []betterauth.Account{{ProviderID: "credential", AccountID: u.ID}}, 401},
				{"account of another user", []betterauth.Account{{ProviderID: "credential", AccountID: "other", Password: own.Password}}, 401},
				{"several accounts", []betterauth.Account{
					{ProviderID: "credential", AccountID: "other", Password: new("x")}, {ProviderID: "github", AccountID: "1"}, {ProviderID: "credential", AccountID: u.ID, Password: own.Password},
				}, 200},
			} {
				if _, err := conn.Delete[betterauth.Account](t.Context(), db.Eq("userId", u.ID)); err != nil {
					t.Fatal(err)
				}
				for _, acc := range tt.accounts {
					acc.UserID, acc.CreatedAt, acc.UpdatedAt = u.ID, own.CreatedAt, own.UpdatedAt
					if err := conn.Insert(t.Context(), &acc); err != nil {
						t.Fatal(err)
					}
				}
				signIn(tt.name, user.Email, tt.want)
			}
		})
	}
}

func TestSignInUnverified(t *testing.T) {
	t.Parallel()
	user := betterauthtest.TestUser()
	for name, tt := range map[string]struct {
		onSignIn bool
		noSender bool
		mails    int
	}{
		"sends a new link":     {onSignIn: true, mails: 1},
		"does not send a link": {},
		"has no sender":        {onSignIn: true, noSender: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mails betterauthtest.Recorder[betterauth.VerificationMail]
			srv := betterauthtest.New(t, func(c *betterauth.Config) {
				c.EmailPassword.RequireEmailVerification = true
				c.EmailVerification.SendOnSignIn = tt.onSignIn
				if !tt.noSender {
					c.EmailVerification.Send = mails.Record
				}
			})
			if want := map[bool]int{true: 0, false: 1}[tt.noSender]; mails.Len() != want {
				t.Fatalf("%d mails after sign-up, want %d", mails.Len(), want)
			}
			mails.Reset()
			body := signInBody(user.Email, user.Password)
			body["callbackURL"] = "/in"
			r := srv.Client().Post(t, "/sign-in/email", body).WantError(t, http.StatusForbidden, betterauth.ErrEmailNotVerified)
			if len(r.Cookies()) > 0 {
				t.Errorf("cookies %v", r.Cookies())
			}
			// A wrong password is not told about the address.
			srv.Client().Post(t, "/sign-in/email", signInBody(user.Email, "wrong-password")).WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidEmailOrPassword)
			if mails.Len() != tt.mails {
				t.Fatalf("%d mails, want %d", mails.Len(), tt.mails)
			}
			if tt.mails == 0 {
				return
			}
			if m := mails.Last(t); m.User.Email != user.Email || !strings.HasSuffix(m.URL, "&callbackURL=%2Fin") {
				t.Errorf("mail %+v", m)
			}
			srv.Client().Open(t, mails.Last(t).URL).Want(t, http.StatusFound)
			srv.Client().SignIn(t, user.Email, user.Password)
		})
	}
}

func TestSignInOrigins(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	user := betterauthtest.TestUser()
	for name, tt := range signUpOrigins {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for kind, body := range map[string]any{
				"json": signInBody(user.Email, user.Password),
				"form": url.Values{"email": {user.Email}, "password": {user.Password}},
			} {
				r := srv.Client().Post(t, "/sign-in/email", body, signUpHeaders(tt.header)...)
				if tt.want != nil {
					r.WantError(t, tt.status, tt.want)
				} else if got := r.Want(t, tt.status).Decode[signInReply](t); got.Token == "" || got.User["email"] != user.Email {
					t.Errorf("%s: %s", kind, r.Body)
				}
			}
		})
	}
}

// A browser sends "Origin: null" for a form on a page with the policy
// no-referrer. Fetch metadata then tell whether it is the server's own.
func TestSignInNullOrigin(t *testing.T) {
	t.Parallel()
	user := betterauthtest.TestUser()
	srv := betterauthtest.New(t)
	proxied := betterauthtest.New(t, func(c *betterauth.Config) {
		c.TrustedOrigins, c.Advanced.TrustProxyHeaders = []string{"https://app.example.com"}, true
	})
	for name, tt := range map[string]struct {
		srv    *betterauthtest.Instance
		header map[string]string
		want   *betterauth.Error
	}{
		"same origin":             {srv, map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-origin"}, nil},
		"through a trusted proxy": {proxied, map[string]string{"Host": "internal:3000", "Origin": "null", "Sec-Fetch-Site": "same-origin", "X-Forwarded-Host": "app.example.com", "X-Forwarded-Proto": "https"}, nil},
		"forwarded host without trust": {
			srv, map[string]string{"Host": "untrusted.example", "Origin": "null", "Sec-Fetch-Site": "same-origin", "X-Forwarded-Host": "localhost:3000", "X-Forwarded-Proto": "http"}, betterauth.ErrInvalidOrigin,
		},
		"untrusted target": {srv, map[string]string{"Host": "untrusted.example", "Origin": "null", "Sec-Fetch-Site": "same-origin"}, betterauth.ErrInvalidOrigin},
		"cross-site":       {srv, map[string]string{"Origin": "null", "Sec-Fetch-Site": "cross-site"}, betterauth.ErrMissingOrNullOrigin},
		"same-site":        {srv, map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-site"}, betterauth.ErrMissingOrNullOrigin},
		"no metadata":      {srv, map[string]string{"Origin": "null", "Sec-Fetch-Site": ""}, betterauth.ErrMissingOrNullOrigin},
		"no origin":        {srv, map[string]string{"Origin": "", "Sec-Fetch-Site": "same-origin"}, betterauth.ErrMissingOrNullOrigin},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			header := map[string]string{"Cookie": "better-auth.session_token=expired", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
			for k, v := range tt.header {
				header[k] = v
			}
			r := tt.srv.Client().Post(t, "/sign-in/email", url.Values{"email": {user.Email}, "password": {user.Password}}, signUpHeaders(header)...)
			if tt.want != nil {
				r.WantError(t, http.StatusForbidden, tt.want)
			} else {
				r.Want(t, http.StatusOK)
			}
		})
	}
}

func TestSignInIDs(t *testing.T) {
	t.Parallel()
	for name, ids := range map[string]db.IDs{"uuid": db.UUIDs, "serial": db.SerialIDs} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Advanced.IDs = ids })
			u := srv.SignIn(t).Get(t, "/get-session").Want(t, http.StatusOK).Decode[*betterauth.SessionUser](t)
			if u == nil || u.User.Email != betterauthtest.TestUser().Email || u.Session.UserID != u.User.ID {
				t.Errorf("session %+v", u)
			}
		})
	}
}
