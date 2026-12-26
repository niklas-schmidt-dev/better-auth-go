package betterauthtest

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// AddUser stores a user with a verified address of its own and no password. The
// functions may change it before. Like [SignIn] it works with any server, for
// example with that of an application that has its own test database.
//
//	u := betterauthtest.AddUser(t, srv.Auth, func(u *betterauth.User) { u.Name = "Ada" })
//	browser := srv.SignInAs(t, u.ID)
//
// An error fails the test. Users.Delete removes the user, if the database outlives
// the test.
func AddUser(tb testing.TB, auth *betterauth.Auth, change ...func(*betterauth.User)) *betterauth.User {
	tb.Helper()
	u := &betterauth.User{Name: "Test User", Email: "test-" + strings.ToLower(secret.RandomString(16)) + "@example.com", EmailVerified: true}
	for _, f := range change {
		f(u)
	}
	if err := auth.Users.Create(tb.Context(), u, betterauth.ProvisioningSource{Method: "test"}); err != nil {
		tb.Fatalf("add a user: %v", err)
	}
	return u
}

// SignedInUser is a user with a session that began without a request to the server.
type SignedInUser struct {
	User    *betterauth.User
	Session *betterauth.Session
	// Cookie is what a browser would have. Its domain is the host of the base
	// URL. It fits a cookiejar and, attribute by attribute, tools that control a
	// real browser.
	Cookie *http.Cookie
}

// SignIn starts a session for a user without signing in. The functions may change
// it before it is stored, for example to set Extra columns or an expiry. An error
// fails the test.
func SignIn(tb testing.TB, auth *betterauth.Auth, userID string, change ...func(*betterauth.Session)) *SignedInUser {
	tb.Helper()
	u, err := auth.Users.Get(tb.Context(), userID) // before there is a session without a user
	if err != nil {
		tb.Fatalf("log in as the user %q: %v", userID, err)
	}
	s, err := auth.Sessions.Create(tb.Context(), betterauth.SessionParams{UserID: userID, Customize: func(s *betterauth.Session) {
		for _, f := range change {
			f(s)
		}
	}})
	if err != nil {
		tb.Fatalf("log in as %s: %v", u.Email, err)
	}
	c := auth.NewCookie("session_token", auth.Config().Session.ExpiresIn)
	c.Value = cookie.Sign(auth.Keys(), s.Token)
	line, err := c.Encode()
	if err != nil {
		tb.Fatal(err)
	}
	parsed, err := http.ParseSetCookie(line)
	if err != nil {
		tb.Fatal(err)
	}
	if base, err := url.Parse(baseURL(auth.Config())); err == nil && parsed.Domain == "" {
		parsed.Domain = base.Hostname()
	}
	parsed.Expires = s.ExpiresAt
	return &SignedInUser{User: u, Session: s, Cookie: parsed}
}

// Header returns the headers of a request with the session. Pass it to
// betterauth.WithHeader or add it to a request to the application.
func (l *SignedInUser) Header() http.Header {
	return http.Header{"Cookie": {l.Cookie.Name + "=" + l.Cookie.Value}}
}

// SignInAs returns a new browser in which a user is signed in, see [SignIn].
func (srv *Instance) SignInAs(tb testing.TB, userID string) *Client {
	tb.Helper()
	l := SignIn(tb, srv.Auth, userID)
	c := srv.Client()
	c.SetCookie(l.Cookie.Name, l.Cookie.Value)
	return c
}

// Add stores a record of any model, such as one of a plugin, and returns it with
// its id and defaults. An id it brings is kept. An error fails the test.
func Add[T db.Model](tb testing.TB, auth *betterauth.Auth, v *T) *T {
	tb.Helper()
	if err := auth.DB().InsertWithID(tb.Context(), v); err != nil {
		tb.Fatalf("add a %s: %v", (*v).TableKey(), err)
	}
	return v
}
