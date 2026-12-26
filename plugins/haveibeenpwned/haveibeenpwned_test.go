package haveibeenpwned_test

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/haveibeenpwned"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
)

type object = map[string]any

const (
	host     = "api.pwnedpasswords.com"
	breached = "123456789"
	strong   = "Str0ng!P@ssw0rd"
)

func hashOf(password string) string {
	sum := sha1.Sum([]byte(password))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// answer makes the service return body for every range.
func answer(n *betterauthtest.Network, status int, body string) {
	n.Handle(host, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
}

func newServer(t *testing.T, c haveibeenpwned.Config, configure ...func(*betterauth.Config)) *betterauthtest.Instance {
	t.Helper()
	srv := betterauthtest.Options{DisableTestUser: true}.New(t, append([]func(*betterauth.Config){func(cfg *betterauth.Config) {
		cfg.Plugins = append(cfg.Plugins, haveibeenpwned.New(c))
		cfg.OnError.Handle = func(context.Context, error) {}
	}}, configure...)...)
	answer(srv.Network, 200, "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n"+hashOf(breached)[5:]+":42\r\n")
	return srv
}

func TestSignUpAndChange(t *testing.T) {
	t.Parallel()
	srv := newServer(t, haveibeenpwned.Config{})
	c := srv.Client()
	signUp := func(password string) *betterauthtest.Reply {
		return c.Post(t, "/sign-up/email", object{"name": "Ada", "email": "ada@example.com", "password": password})
	}
	signUp(breached).WantError(t, 400, haveibeenpwned.ErrCompromised)
	if _, err := srv.Users.ByEmail(t.Context(), "ada@example.com"); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("the user was created: %v", err)
	}
	signUp(strong).Want(t, 200)
	c.Post(t, "/change-password", object{"currentPassword": strong, "newPassword": breached}).WantError(t, 400, haveibeenpwned.ErrCompromised)
	// Signing in checks nothing, whatever the password is.
	n := len(srv.Network.Requests(host))
	c.SignIn(t, "ada@example.com", strong)
	c.Post(t, "/sign-in/email", object{"email": "ada@example.com", "password": breached}).Want(t, 401)
	if len(srv.Network.Requests(host)) != n {
		t.Error("a sign-in asked the service")
	}

	for _, req := range srv.Network.Requests(host) {
		if req.Method != http.MethodGet || len(req.URL.Path) != len("/range/")+5 || req.Header.Get("Add-Padding") != "true" || req.Header.Get("User-Agent") != "BetterAuth Password Checker" {
			t.Errorf("request %+v", req)
		}
	}
}

func TestOutsideRequest(t *testing.T) {
	t.Parallel()
	srv := newServer(t, haveibeenpwned.Config{})
	hash, err := srv.Hasher().Hash(t.Context(), breached)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := srv.Hasher().Verify(t.Context(), hash, breached); !ok || err != nil {
		t.Errorf("Verify = %t, %v", ok, err)
	}
	if len(srv.Network.Requests(host)) != 0 {
		t.Error("the service was asked")
	}
}

func TestConfig(t *testing.T) {
	t.Parallel()
	signUp := func(t *testing.T, srv *betterauthtest.Instance) *betterauthtest.Reply {
		return srv.Client().Post(t, "/sign-up/email", object{"name": "Ada", "email": "ada@example.com", "password": breached})
	}
	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		signUp(t, newServer(t, haveibeenpwned.Config{Disabled: true})).Want(t, 200)
	})
	t.Run("other paths", func(t *testing.T) {
		t.Parallel()
		signUp(t, newServer(t, haveibeenpwned.Config{Paths: []string{"/change-password"}})).Want(t, 200)
	})
	t.Run("message", func(t *testing.T) {
		t.Parallel()
		if r := signUp(t, newServer(t, haveibeenpwned.Config{Message: "Choose another password."})).WantError(t, 400, haveibeenpwned.ErrCompromised); r.Message() != "Choose another password." {
			t.Errorf("message %q", r.Message())
		}
	})
	t.Run("service is down", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, haveibeenpwned.Config{})
		answer(srv.Network, 503, "")
		if r := signUp(t, srv).Want(t, 500); string(r.Body) != `{"message":"Failed to check password. Status: 503"}` {
			t.Errorf("reply %s", r.Body)
		}
	})
}

func TestReset(t *testing.T) {
	t.Parallel()
	t.Run("email", func(t *testing.T) {
		t.Parallel()
		var mails betterauthtest.Recorder[betterauth.ResetPasswordMail]
		srv := newServer(t, haveibeenpwned.Config{}, func(c *betterauth.Config) { c.EmailPassword.SendResetPassword = mails.Record })
		c := srv.Client()
		c.SignUp(t, betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: strong})
		c.Post(t, "/request-password-reset", object{"email": "ada@example.com"}).Want(t, 200)
		reset := func(password string) *betterauthtest.Reply {
			return c.Post(t, "/reset-password", object{"token": mails.Last(t).Token, "newPassword": password})
		}
		reset(breached).WantError(t, 400, haveibeenpwned.ErrCompromised)
		reset("another-"+strong).Want(t, 200) // the link still works
	})
	t.Run("email otp", func(t *testing.T) {
		t.Parallel()
		var codes betterauthtest.Recorder[emailotp.Mail]
		srv := newServer(t, haveibeenpwned.Config{}, func(c *betterauth.Config) {
			c.Plugins = append(c.Plugins, emailotp.New(emailotp.Config{Send: codes.Record}))
		})
		c := srv.Client()
		c.SignUp(t, betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: strong})
		c.Post(t, "/email-otp/request-password-reset", object{"email": "ada@example.com"}).Want(t, 200)
		c.Post(t, "/email-otp/reset-password", object{"email": "ada@example.com", "otp": codes.Last(t).Code, "password": breached}).WantError(t, 400, haveibeenpwned.ErrCompromised)
	})
	t.Run("phone number", func(t *testing.T) {
		t.Parallel()
		var codes betterauthtest.Recorder[phonenumber.Message]
		srv := newServer(t, haveibeenpwned.Config{}, func(c *betterauth.Config) {
			c.Plugins = append(c.Plugins, phonenumber.New(phonenumber.Config{
				Send: codes.Record, SendReset: codes.Record,
				SignUp: &phonenumber.SignUp{GenerateEmail: func(_ context.Context, number string) (string, error) {
					return "temp-" + number[1:] + "@example.com", nil
				}},
			}))
		})
		c := srv.Client()
		number := object{"phoneNumber": "+15551234567"}
		c.Post(t, "/phone-number/send-otp", number).Want(t, 200)
		c.Post(t, "/phone-number/verify", object{"phoneNumber": "+15551234567", "code": codes.Last(t).Code}).Want(t, 200)
		c.Post(t, "/phone-number/request-password-reset", number).Want(t, 200)
		c.Post(t, "/phone-number/reset-password", object{"phoneNumber": "+15551234567", "otp": codes.Last(t).Code, "newPassword": breached}).WantError(t, 400, haveibeenpwned.ErrCompromised)
	})
}

func TestAdmin(t *testing.T) {
	t.Parallel()
	srv := newServer(t, haveibeenpwned.Config{}, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, admin.New(admin.Config{}))
		c.DatabaseHooks.User.BeforeCreate = func(_ context.Context, u *betterauth.User) error {
			if u.Name == "Admin" {
				u.Extra["role"] = "admin"
			}
			return nil
		}
	})
	c := srv.Client()
	c.SignUp(t, betterauthtest.Credentials{Name: "Admin", Email: "admin@example.com", Password: strong})
	create := func(password string) *betterauthtest.Reply {
		return c.Post(t, "/admin/create-user", object{"name": "Bob", "email": "bob@example.com", "password": password})
	}
	create(breached).WantError(t, 400, haveibeenpwned.ErrCompromised)
	id := create(strong).Want(t, 200).Decode[struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}](t).User.ID
	c.Post(t, "/admin/set-user-password", object{"userId": id, "newPassword": breached}).WantError(t, 400, haveibeenpwned.ErrCompromised)
}

func TestCompromised(t *testing.T) {
	t.Parallel()
	const laterText = "Failed to check password. Please try again later."
	entry := func(password, count string) string { return hashOf(password)[5:] + ":" + count + "\n" }
	for _, tt := range []struct {
		name, password, body string
		status               int
		want                 bool
		err                  string
	}{
		{name: "found", password: "breached", body: entry("breached", "42"), want: true},
		{name: "not found", password: "unique", body: strings.Repeat("0", 35) + ":1\n"},
		{name: "padding", password: "padded", body: entry("padded", "0")},
		{name: "lower case and CRLF", password: "breached", body: strings.ToLower(strings.TrimSpace(entry("breached", "1"))) + "\r\n", want: true},
		{name: "last line without an end", password: "breached", body: "junk\n" + strings.TrimSpace(entry("breached", "1")), want: true},
		{name: "empty password", password: "", body: entry("", "3"), want: true},
		{name: "empty response", password: "x"},
		{name: "refused", password: "x", status: 503, err: "Failed to check password. Status: 503"},
		{name: "no count", password: "x", body: entry("x", ""), err: laterText},
		{name: "blank count", password: "x", body: entry("x", "   "), err: laterText},
		{name: "count is no number", password: "x", body: entry("x", "invalid"), err: laterText},
		{name: "negative count", password: "x", body: entry("x", "-1"), err: laterText},
		{name: "count with a leading zero", password: "x", body: entry("x", "01"), err: laterText},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			n := betterauthtest.NewNetwork()
			status := tt.status
			if status == 0 {
				status = 200
			}
			answer(n, status, tt.body)
			got, err := haveibeenpwned.Compromised(t.Context(), n.Client(), tt.password)
			if got != tt.want || (err != nil) != (tt.err != "") {
				t.Fatalf("Compromised = %t, %v", got, err)
			}
			if e, ok := errors.AsType[*betterauth.Error](err); err != nil && (!ok || e.Message != tt.err || e.Status != 500) {
				t.Errorf("error %#v, want %q", err, tt.err)
			}
			if path := n.Requests(host)[0].URL.Path; path != "/range/"+hashOf(tt.password)[:5] {
				t.Errorf("path %s", path)
			}
		})
	}
	t.Run("not reachable", func(t *testing.T) {
		t.Parallel()
		_, err := haveibeenpwned.Compromised(t.Context(), betterauthtest.NewNetwork().Client(), "password")
		if e, ok := errors.AsType[*betterauth.Error](err); !ok || e.Message != laterText || strings.Contains(err.Error(), hashOf("password")[:5]) {
			t.Errorf("error %v", err)
		}
	})
}
