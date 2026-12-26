package twofactor_test

import (
	"encoding/base32"
	"net/url"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
)

var user = betterauthtest.TestUser()

type object = map[string]any

// server is a test server with the plugin.
type server struct {
	*betterauthtest.Instance
	plugin *twofactor.Plugin
	sent   *betterauthtest.Recorder[twofactor.Message]
}

// newServer starts one that can send codes.
func newServer(t *testing.T, c twofactor.Config, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	return newServerOn(t, "", c, configure...)
}

func newServerOn(t *testing.T, database string, c twofactor.Config, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	s := &server{sent: &betterauthtest.Recorder[twofactor.Message]{}}
	if c.OTP.Send == nil {
		c.OTP.Send = s.sent.Record
	}
	s.start(t, database, c, configure...)
	return s
}

func newServerWithoutOTP(t *testing.T, c twofactor.Config, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	s := &server{sent: &betterauthtest.Recorder[twofactor.Message]{}}
	s.start(t, "", c, configure...)
	return s
}

func (s *server) start(t *testing.T, database string, c twofactor.Config, configure ...func(*betterauth.Config)) {
	t.Helper()
	s.plugin = twofactor.New(c)
	s.Instance = betterauthtest.Options{Database: betterauthtest.Database(database)}.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, s.plugin)
	}}, configure...)...)
}

// code returns the current code for the secret of an otpauth URI.
func (s *server) code(t *testing.T, uri string) string {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.plugin.API.GenerateTOTP.Call(t.Context(), twofactor.GenerateTOTPInput{Secret: string(key)})
	if err != nil {
		t.Fatal(err)
	}
	return res.Code
}

func (s *server) user(t *testing.T) *betterauth.User {
	t.Helper()
	return s.userWith(t, user.Email)
}

func (s *server) userWith(t *testing.T, email string) *betterauth.User {
	t.Helper()
	u, err := s.Users.ByEmail(t.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// factor returns the row of the test user, or nil.
func (s *server) factor(t *testing.T) *twofactor.Factor {
	t.Helper()
	rows, err := s.DB().Find[twofactor.Factor](t.Context(), db.Eq("userId", s.user(t).ID))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		return nil
	}
	return &rows[0]
}

func (s *server) updateFactor(t *testing.T, set db.Patch) {
	t.Helper()
	if _, err := s.DB().Update[twofactor.Factor](t.Context(), set, db.Eq("userId", s.user(t).ID)); err != nil {
		t.Fatal(err)
	}
}

func (s *server) sessions(t *testing.T) int {
	t.Helper()
	list, err := s.Sessions.ByUser(t.Context(), s.user(t).ID)
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}

// enableTOTP starts the setup of an authenticator app.
func enableTOTP(t *testing.T, c *betterauthtest.Client) *twofactor.EnableResult {
	t.Helper()
	res := c.Post(t, "/two-factor/enable", object{"password": user.Password}).Want(t, 200).Decode[twofactor.EnableResult](t)
	if res.Method != twofactor.MethodTOTP || res.TOTPURI == "" {
		t.Fatalf("enable returned %+v", res)
	}
	return &res
}

// enrolled returns a signed-in browser of the test user, who has completed the
// setup of an authenticator app.
func (s *server) enrolled(t *testing.T) (*betterauthtest.Client, *twofactor.EnableResult) {
	t.Helper()
	c := s.SignIn(t)
	res := enableTOTP(t, c)
	c.Post(t, "/two-factor/verify-totp", object{"code": s.code(t, res.TOTPURI)}).Want(t, 200)
	return c, res
}

func enableOTP(t *testing.T, c *betterauthtest.Client) *betterauthtest.Reply {
	t.Helper()
	return c.Post(t, "/two-factor/enable", object{"password": user.Password, "method": "otp"}).Want(t, 200)
}

// challenged returns a browser in the middle of a sign-in.
func (s *server) challenged(t *testing.T) *betterauthtest.Client {
	t.Helper()
	c := s.Client()
	s.challenge(t, c)
	return c
}

func (s *server) challenge(t *testing.T, c *betterauthtest.Client) *betterauthtest.Reply {
	t.Helper()
	r := c.SignIn(t, user.Email, user.Password)
	if !r.Decode[twofactor.Required](t).Redirect {
		t.Fatalf("the sign-in was not challenged: %s", r.Body)
	}
	return r
}

func (s *server) sendCode(t *testing.T, c *betterauthtest.Client) string {
	t.Helper()
	n := s.sent.Len()
	c.Post(t, "/two-factor/send-otp", object{}).Want(t, 200)
	if s.sent.Len() != n+1 {
		t.Fatalf("%d codes were sent", s.sent.Len()-n)
	}
	return s.sent.Last(t).Code
}

// wrong returns a code that differs from code.
func wrong(code string) string {
	if strings.HasPrefix(code, "0") {
		return "1" + code[1:]
	}
	return "0" + code[1:]
}

func verifyTOTP(t *testing.T, c *betterauthtest.Client, code string) *betterauthtest.Reply {
	t.Helper()
	return c.Post(t, "/two-factor/verify-totp", object{"code": code})
}

func verifyOTP(t *testing.T, c *betterauthtest.Client, code string) *betterauthtest.Reply {
	t.Helper()
	return c.Post(t, "/two-factor/verify-otp", object{"code": code})
}

func verifyBackup(t *testing.T, c *betterauthtest.Client, code string) *betterauthtest.Reply {
	t.Helper()
	return c.Post(t, "/two-factor/verify-backup-code", object{"code": code})
}

// current returns the session of a browser, or nil.
func current(t *testing.T, c *betterauthtest.Client) *betterauth.GetSessionResult {
	t.Helper()
	return c.Get(t, "/get-session?disableCookieCache=true").Want(t, 200).Decode[*betterauth.GetSessionResult](t)
}

func cookieCache(c *betterauth.Config) { c.Session.CookieCache.Enabled = true }
