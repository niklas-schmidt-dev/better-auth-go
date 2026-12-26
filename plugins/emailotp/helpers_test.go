package emailotp_test

import (
	"errors"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
)

type object = map[string]any

var testUser = betterauthtest.TestUser()

type server struct {
	*betterauthtest.Instance
	plugin *emailotp.Plugin
	mails  *betterauthtest.Recorder[emailotp.Mail]
}

func newServer(t *testing.T, c emailotp.Config, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	return newServerOn(t, "", c, configure...)
}

func newServerOn(t *testing.T, database string, c emailotp.Config, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	s := &server{mails: &betterauthtest.Recorder[emailotp.Mail]{}}
	if c.Send == nil {
		c.Send = s.mails.Record
	}
	s.plugin = emailotp.New(c)
	s.Instance = betterauthtest.Options{Database: betterauthtest.Database(database)}.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, s.plugin)
	}}, configure...)...)
	return s
}

// send asks for a code and returns the one in the mail.
func (s *server) send(t *testing.T, email string, purpose emailotp.Purpose) string {
	t.Helper()
	n := s.mails.Len()
	res := s.Client().Post(t, "/email-otp/send-verification-otp", object{"email": email, "type": purpose}).Want(t, 200).Decode[betterauth.SuccessResult](t)
	if !res.Success || s.mails.Len() != n+1 {
		t.Fatalf("success %v, %d mails", res.Success, s.mails.Len()-n)
	}
	m := s.mails.Last(t)
	if m.Purpose != purpose || !strings.EqualFold(m.Email, email) {
		t.Fatalf("mail %+v, want a code for %s to %s", m, purpose, email)
	}
	return m.Code
}

func (s *server) check(t *testing.T, email string, purpose emailotp.Purpose, code string) *betterauthtest.Reply {
	t.Helper()
	return s.Client().Post(t, "/email-otp/check-verification-otp", object{"email": email, "type": purpose, "otp": code})
}

func (s *server) signIn(t *testing.T, email, code string) *betterauthtest.Reply {
	t.Helper()
	return s.Client().Post(t, "/sign-in/email-otp", object{"email": email, "otp": code})
}

func (s *server) verify(t *testing.T, email, code string) *betterauthtest.Reply {
	t.Helper()
	return s.Client().Post(t, "/email-otp/verify-email", object{"email": email, "otp": code})
}

func (s *server) reset(t *testing.T, email, code, password string) *betterauthtest.Reply {
	t.Helper()
	return s.Client().Post(t, "/email-otp/reset-password", object{"email": email, "otp": code, "password": password})
}

// stored returns the stored value of a code, or "".
func (s *server) stored(t *testing.T, purpose emailotp.Purpose, email string) string {
	t.Helper()
	v, err := s.Verifications.Get(t.Context(), string(purpose)+"-otp-"+email)
	if errors.Is(err, db.ErrNotFound) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return v.Value
}

func (s *server) user(t *testing.T, email string) *betterauth.User {
	t.Helper()
	u, err := s.Users.ByEmail(t.Context(), email)
	if err != nil {
		t.Fatalf("user %s: %v", email, err)
	}
	return u
}

func (s *server) signUp(t *testing.T, email string) *betterauthtest.Client {
	t.Helper()
	browser := s.Client()
	browser.SignUp(t, betterauthtest.Credentials{Name: "Somebody", Email: email, Password: "password1234"})
	return browser
}

func passwordWorks(t *testing.T, s *server, email, password string) bool {
	t.Helper()
	switch reply := s.Client().Post(t, "/sign-in/email", object{"email": email, "password": password}); reply.Status {
	case 200:
		return true
	case 401:
		return false
	default:
		t.Fatalf("sign-in: status %d: %s", reply.Status, reply.Body)
		return false
	}
}

type session struct {
	Token   string             `json:"token"`
	Session betterauth.Session `json:"session"`
	User    betterauth.User    `json:"user"`
}

// current returns the session of a browser, or nil.
func current(t *testing.T, browser *betterauthtest.Client) *session {
	t.Helper()
	return browser.Get(t, "/get-session").Want(t, 200).Decode[*session](t)
}

// codes returns a generator of the given codes in order.
func codes(list ...string) func() string {
	return func() string {
		code := list[0]
		list = list[1:]
		return code
	}
}
