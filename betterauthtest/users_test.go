package betterauthtest_test

import (
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
)

func TestAddUser(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{{Name: "team", Kind: db.KindString, Nullable: true}}
	})
	u := betterauthtest.AddUser(t, srv.Auth)
	if u.ID == "" || !strings.HasSuffix(u.Email, "@example.com") || u.Name != "Test User" || !u.EmailVerified || u.CreatedAt.IsZero() || u.UpdatedAt.IsZero() {
		t.Errorf("%+v", u)
	}
	custom := betterauthtest.AddUser(t, srv.Auth, func(u *betterauth.User) {
		u.ID, u.Name, u.Email, u.EmailVerified = "my-id", "Custom User", "custom@test.com", false
		u.Extra = db.Values{"team": "red"}
	})
	stored, err := srv.Users.Get(t.Context(), "my-id")
	if err != nil || stored.Email != "custom@test.com" || stored.Name != "Custom User" || stored.EmailVerified || stored.Extra["team"] != "red" || custom.Email == u.Email {
		t.Errorf("%+v, %v", stored, err)
	}
	if err := srv.Users.Delete(t.Context(), "my-id"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Users.Get(t.Context(), "my-id"); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("%v", err)
	}
}

func TestLogIn(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	u := betterauthtest.AddUser(t, srv.Auth, func(u *betterauth.User) { u.Name = "Integration Test User" })
	l := betterauthtest.SignIn(t, srv.Auth, u.ID)
	if l.User.ID != u.ID || l.Session.UserID != u.ID || l.Session.Token == "" {
		t.Errorf("%+v", l)
	}
	c := l.Cookie
	if c.Name != "better-auth.session_token" || !strings.HasPrefix(c.Value, l.Session.Token+".") || c.Domain != "localhost" || c.Path != "/" ||
		!c.HttpOnly || c.SameSite != http.SameSiteLaxMode || !c.Expires.Equal(l.Session.ExpiresAt) {
		t.Errorf("%+v", c)
	}

	// The headers work for the API and for requests, the cookie in a browser.
	res, err := srv.API.GetSession.Call(t.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(l.Header()))
	if err != nil || res == nil || res.User.ID != u.ID || res.User.Name != "Integration Test User" {
		t.Errorf("%+v, %v", res, err)
	}
	if su, err := srv.Session(&http.Request{Method: "GET", URL: &url.URL{Path: "/"}, Header: l.Header()}); err != nil || su == nil || su.User.ID != u.ID {
		t.Errorf("%+v, %v", su, err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse(srv.BaseURL)
	jar.SetCookies(base, []*http.Cookie{c})
	if got := jar.Cookies(base); len(got) != 1 || got[0].Value != c.Value {
		t.Errorf("%v", got)
	}
	srv.SignInAs(t, u.ID).Post(t, "/update-user", map[string]any{"name": "Ada"}).Want(t, 200)
}

func TestLogInDomain(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.BaseURL = "https://auth.example.com"
		c.Advanced.Cookies.CrossSubDomain = true
		c.Advanced.Cookies.Domain = "example.com"
	})
	u := betterauthtest.AddUser(t, srv.Auth)
	if c := betterauthtest.SignIn(t, srv.Auth, u.ID).Cookie; c.Domain != "example.com" || !c.Secure || c.Name != "__Secure-better-auth.session_token" {
		t.Errorf("%+v", c)
	}
}

func TestLogInWithColumns(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.Options{DisableTestUser: true}.New(t, func(c *betterauth.Config) {
		c.Session.Table.Extra = []*db.Column{
			{Name: "providerToken", Kind: db.KindString, ReadOnly: true},
			{Name: "label", Kind: db.KindString, Default: func() any { return "default" }},
		}
	})
	u := betterauthtest.AddUser(t, srv.Auth)
	l := betterauthtest.SignIn(t, srv.Auth, u.ID, func(s *betterauth.Session) { s.ID, s.Extra["providerToken"] = "supplied", "fixture" })
	if l.Session.Extra["providerToken"] != "fixture" || l.Session.Extra["label"] != "default" || l.Session.ID == "supplied" || *l.Session.IPAddress != "" || *l.Session.UserAgent != "" || !l.Session.ExpiresAt.After(time.Now()) {
		t.Errorf("%+v", l.Session)
	}
	l = betterauthtest.SignIn(t, srv.Auth, u.ID, func(s *betterauth.Session) { s.Extra["providerToken"], s.Extra["label"] = "second", "" })
	su, err := srv.Session(&http.Request{Method: "GET", URL: &url.URL{Path: "/"}, Header: l.Header()})
	if err != nil || su == nil || su.User.ID != u.ID || su.Session.Extra["providerToken"] != "second" || su.Session.Extra["label"] != "" {
		t.Errorf("%+v, %v", su, err)
	}
	// An expired session is a useful fixture, too.
	l = betterauthtest.SignIn(t, srv.Auth, u.ID, func(s *betterauth.Session) {
		s.ExpiresAt, s.Extra["providerToken"] = time.Now().Add(-time.Minute), "third"
	})
	if su, err := srv.Session(&http.Request{Method: "GET", URL: &url.URL{Path: "/"}, Header: l.Header()}); err != nil || su != nil {
		t.Errorf("%+v, %v", su, err)
	}
}

func TestCodes(t *testing.T) {
	t.Parallel()
	codes := &betterauthtest.Codes{}
	var mails betterauthtest.Recorder[emailotp.Mail]
	var messages betterauthtest.Recorder[phonenumber.Message]
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, codes, emailotp.New(emailotp.Config{Send: mails.Record}), phonenumber.New(phonenumber.Config{Send: messages.Record}))
	})
	u := betterauthtest.AddUser(t, srv.Auth)
	browser := srv.Client()
	browser.Post(t, "/email-otp/send-verification-otp", map[string]any{"email": u.Email, "type": "sign-in"}).Want(t, 200)
	code := codes.For(t, u.Email)
	if !regexp.MustCompile(`^\d{6}$`).MatchString(code) || mails.Last(t).Code != code {
		t.Errorf("%q, mail %+v", code, mails.Last(t))
	}
	browser.Post(t, "/sign-in/email-otp", map[string]any{"email": u.Email, "otp": code}).Want(t, 200)
	browser.Post(t, "/phone-number/send-otp", map[string]any{"phoneNumber": "+491234"}).Want(t, 200)
	if got := codes.For(t, "+491234"); got != messages.Last(t).Code {
		t.Errorf("%q, sent %+v", got, messages.Last(t))
	}
	codes.Reset()
	browser.Post(t, "/phone-number/send-otp", map[string]any{"phoneNumber": "+49"}).Want(t, 200)
	if got := codes.For(t, "+49"); got != messages.Last(t).Code {
		t.Errorf("%q", got)
	}
}
