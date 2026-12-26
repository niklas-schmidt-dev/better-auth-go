package electron_test

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/electron"
)

type body = map[string]any

const verifier = "a-code-verifier-that-is-long-enough-for-a-test"

type site struct {
	*betterauthtest.Instance
	plugin *electron.Plugin
}

func newSite(t *testing.T, configure ...func(*betterauth.Config)) site {
	t.Helper()
	p := electron.New(electron.Config{})
	return site{betterauthtest.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, p)
		c.TrustedOrigins = []string{"myapp:/", "https://app.example.com"}
	}}, configure...)...), p}
}

// asked is the query the app opens the website with.
func asked() string {
	return "?" + url.Values{"client_id": {"electron"}, "state": {"abc"}, "code_challenge": {oauth.CodeChallenge(verifier)}}.Encode()
}

type transferred struct {
	URL      *string `json:"url"`
	Redirect bool    `json:"redirect"`
	Code     string  `json:"electron_authorization_code"`
	Token    string  `json:"token"`
}

type exchanged struct {
	Token string `json:"token"`
	User  struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	} `json:"user"`
}

// code lets a new browser sign in for the app.
func (s site) code(t *testing.T) (*betterauthtest.Client, string) {
	t.Helper()
	browser := s.Client()
	r := browser.Post(t, "/sign-in/email"+asked(), body{"email": betterauthtest.TestUser().Email, "password": betterauthtest.TestUser().Password}).Want(t, 200)
	code := r.Decode[transferred](t).Code
	if code == "" {
		t.Fatalf("no code in %s", r.Body)
	}
	return browser, code
}

func exchange(code string) body {
	return body{"token": code, "state": "abc", "code_verifier": verifier}
}

func (s site) stored(t *testing.T, code string) *betterauth.Verification {
	t.Helper()
	v, err := s.Verifications.Get(t.Context(), "electron:"+code)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSignIn(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	browser := s.Client()
	r := browser.Post(t, "/sign-up/email"+asked(), body{"name": "Ada", "email": "ada@example.com", "password": "password1"}).Want(t, 200)
	got := r.Decode[transferred](t)
	if len(got.Code) != 32 || got.Token == "" {
		t.Fatalf("%s", r.Body)
	}
	c, ok := r.Cookie("better-auth.electron")
	if !ok || c.HTTPOnly || c.MaxAge != 2*time.Minute {
		t.Fatalf("%+v", c)
	}
	raw, err := base64.URLEncoding.DecodeString(c.Value)
	var token struct {
		Identifier string `json:"identifier"`
		State      string `json:"state"`
	}
	if err != nil || json.Unmarshal(raw, &token) != nil || token.Identifier != got.Code || token.State != "abc" {
		t.Errorf("%s, %v", raw, err)
	}
	if browser.Cookie("better-auth.transfer_token") != "" {
		t.Error("the request is still remembered")
	}

	// Without a request of the app nothing changes.
	for _, query := range []string{"", "?client_id=other&state=abc&code_challenge=x", "?client_id=electron&state=abc", "?client_id=electron&state=&code_challenge=x"} {
		r := s.Client().Post(t, "/sign-in/email"+query, body{"email": "ada@example.com", "password": "password1"}).Want(t, 200)
		if _, ok := r.Cookie("better-auth.electron"); ok || r.Decode[transferred](t).Code != "" {
			t.Errorf("%q: %s", query, r.Body)
		}
	}
}

func TestForeignTransferCookie(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	browser := s.SignIn(t)
	// The session cookie has a valid signature, but is no request.
	browser.SetCookie("better-auth.transfer_token", browser.Cookie("better-auth.session_token"))
	r := browser.Post(t, "/sign-in/email", body{"email": betterauthtest.TestUser().Email, "password": betterauthtest.TestUser().Password}).Want(t, 200)
	got := r.Decode[transferred](t)
	if got.Token == "" || got.Code != "" {
		t.Errorf("%s", r.Body)
	}
	if _, ok := r.Cookie("better-auth.electron"); ok {
		t.Error("a code for nobody")
	}
}

func TestSocialSignIn(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	browser := s.Client()
	challenge := oauth.CodeChallenge(verifier)
	r := browser.Open(t, "/electron/init-oauth-proxy?"+url.Values{"provider": {"google"}, "state": {"abc"}, "code_challenge": {challenge}}.Encode())
	if r.Status != http.StatusFound || !strings.HasPrefix(r.Location(), "https://accounts.google.com/") {
		t.Fatalf("%d %s %s", r.Status, r.Location(), r.Body)
	}
	if n := len(r.Header.Values("Set-Cookie")); n != 3 {
		t.Errorf("%d cookies: %q", n, r.Header.Values("Set-Cookie"))
	}
	if value, err := url.QueryUnescape(browser.Cookie("better-auth.transfer_token")); err != nil || !strings.Contains(value, `"code_challenge":"`+challenge+`"`) || strings.Contains(value, "method") {
		t.Errorf("%s, %v", value, err)
	}

	browser.Follow(t, r.Location())
	raw, err := url.QueryUnescape(browser.Cookie("better-auth.electron"))
	if err != nil || raw == "" {
		t.Fatalf("no code in %v", browser.CookieNames())
	}
	b, err := base64.URLEncoding.DecodeString(raw)
	var token struct {
		Identifier string `json:"identifier"`
	}
	if err != nil || json.Unmarshal(b, &token) != nil {
		t.Fatalf("%s, %v", b, err)
	}
	app := s.Client()
	if got := app.Post(t, "/electron/token", exchange(token.Identifier)).Want(t, 200).Decode[exchanged](t); got.User.Email == "" {
		t.Errorf("%+v", got)
	}

	if r := browser.Open(t, "/electron/init-oauth-proxy?provider=unknown&state=abc&code_challenge=x"); r.Status != http.StatusInternalServerError || r.Message() == "" {
		t.Errorf("%d %s", r.Status, r.Body)
	}
	browser.Open(t, "/electron/init-oauth-proxy?state=abc").Want(t, 400)
}

func TestExchange(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	browser, code := s.code(t)
	app := s.Client()
	r := app.Post(t, "/electron/token", exchange(code), betterauthtest.WithHeader("Origin", "myapp:/")).Want(t, 200)
	got := r.Decode[exchanged](t)
	if got.User.Email != betterauthtest.TestUser().Email || got.Token == "" || r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("%s", r.Body)
	}
	if strings.Contains(browser.Cookie("better-auth.session_token"), got.Token) {
		t.Error("the app shares the session of the browser")
	}
	if app.Get(t, "/get-session").Want(t, 200).Decode[struct {
		Session struct {
			Token string `json:"token"`
		} `json:"session"`
	}](t).Session.Token != got.Token {
		t.Error("the app has no session")
	}
	if _, err := s.Verifications.Get(t.Context(), "electron:"+code); err != db.ErrNotFound {
		t.Errorf("the code is still there: %v", err)
	}
	s.Client().Post(t, "/electron/token", exchange(code)).WantError(t, 404, betterauth.ErrInvalidToken)
	s.Client().Post(t, "/electron/token", exchange("unknown")).WantError(t, 404, betterauth.ErrInvalidToken)
	s.Client().Post(t, "/electron/token", exchange("")).Want(t, 400)
}

func TestConcurrentExchange(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	_, code := s.code(t)
	before, err := s.Sessions.ByUser(t.Context(), s.userID(t))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	statuses := make([]int, 8)
	for i := range statuses {
		wg.Go(func() { statuses[i] = s.Client().Post(t, "/electron/token", exchange(code)).Status })
	}
	wg.Wait()
	ok := 0
	for _, status := range statuses {
		switch status {
		case 200:
			ok++
		case 404:
		default:
			t.Errorf("status %d", status)
		}
	}
	after, err := s.Sessions.ByUser(t.Context(), s.userID(t))
	if err != nil || ok != 1 || len(after) != len(before)+1 {
		t.Errorf("%d of %v succeeded, %d sessions became %d, %v", ok, statuses, len(before), len(after), err)
	}
}

func (s site) userID(t *testing.T) string {
	t.Helper()
	u, err := s.Users.ByEmail(t.Context(), betterauthtest.TestUser().Email)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func TestExpiredCode(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newSite(t)
		_, code := s.code(t)
		time.Sleep(5*time.Minute + time.Second)
		s.Client().Post(t, "/electron/token", exchange(code)).WantError(t, 404, betterauth.ErrInvalidToken)
	})
}

func TestStoredCode(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	browser, code := s.code(t)
	token, _, _ := strings.Cut(browser.Cookie("better-auth.session_token"), ".")
	v := s.stored(t, code)
	if token == "" || strings.Contains(v.Value, token) || !strings.Contains(v.Value, `"sourceSessionTokenHash":"`) {
		t.Errorf("%s", v.Value)
	}
	if d := time.Until(v.ExpiresAt); d > 5*time.Minute || d < 4*time.Minute {
		t.Errorf("expires in %v", d)
	}
}

func TestRevokedSession(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	browser, code := s.code(t)
	browser.Post(t, "/sign-out", body{}).Want(t, 200)
	r := s.Client().Post(t, "/electron/token", exchange(code)).WantError(t, 404, betterauth.ErrInvalidToken)
	if len(r.Cookies()) != 0 {
		t.Errorf("%v", r.Cookies())
	}

	browser = s.SignIn(t)
	code = browser.Post(t, "/electron/transfer-user"+asked(), body{}).Want(t, 200).Decode[transferred](t).Code
	browser.Post(t, "/sign-out", body{}).Want(t, 200)
	s.Client().Post(t, "/electron/token", exchange(code)).WantError(t, 404, betterauth.ErrInvalidToken)
}

// put stores a code with another value than the server would.
func (s site) put(t *testing.T, code, value string) {
	t.Helper()
	if err := s.Verifications.Create(t.Context(), &betterauth.Verification{Identifier: "electron:" + code, Value: value, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
}

func TestRefusedCodes(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	_, code := s.code(t)
	var valid map[string]any
	if err := json.Unmarshal([]byte(s.stored(t, code).Value), &valid); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		change body
		send   body
		status int
		want   *betterauth.Error
	}{
		"no source session": {change: body{"sourceSessionTokenHash": nil}, status: 404, want: betterauth.ErrInvalidToken},
		"no state":          {change: body{"state": nil}, status: 400, want: electron.ErrStateMismatch},
		"other state":       {change: body{"state": "def"}, status: 400, want: electron.ErrStateMismatch},
		"no challenge":      {change: body{"codeChallenge": nil}, status: 400, want: electron.ErrMissingCodeChallenge},
		"other verifier":    {send: body{"code_verifier": "other"}, status: 400, want: electron.ErrInvalidCodeVerifier},
		"plain challenge":   {change: body{"codeChallenge": verifier}, status: 400, want: electron.ErrInvalidCodeVerifier},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			value, send := body{}, exchange("code "+name)
			for k, v := range valid {
				value[k] = v
			}
			for k, v := range test.change {
				value[k] = v
				if v == nil {
					delete(value, k)
				}
			}
			for k, v := range test.send {
				send[k] = v
			}
			b, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			s.put(t, "code "+name, string(b))
			r := s.Client().Post(t, "/electron/token", send).WantError(t, test.status, test.want)
			if len(r.Cookies()) != 0 {
				t.Errorf("%v", r.Cookies())
			}
			// An attempt uses the code up.
			s.Client().Post(t, "/electron/token", exchange("code "+name)).WantError(t, 404, betterauth.ErrInvalidToken)
		})
	}
	s.put(t, "broken", "{")
	s.Client().Post(t, "/electron/token", exchange("broken")).WantError(t, 404, betterauth.ErrInvalidToken)
}

func TestDeletedUser(t *testing.T) {
	t.Parallel()
	s := newSite(t, func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() })
	_, code := s.code(t)
	// Sessions in secondary storage outlive a user that another program deletes.
	if _, err := s.DB().Delete[betterauth.User](t.Context(), db.Eq("id", s.userID(t))); err != nil {
		t.Fatal(err)
	}
	s.Client().Post(t, "/electron/token", exchange(code)).WantError(t, 500, betterauth.ErrUserNotFound)
}

func TestCanceledWrites(t *testing.T) {
	t.Parallel()
	var sessions, codes bool
	s := newSite(t, func(c *betterauth.Config) {
		c.DatabaseHooks.Session.BeforeCreate = func(context.Context, *betterauth.Session) error {
			if sessions {
				return betterauth.ErrCancelWrite
			}
			return nil
		}
		c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error {
			if codes {
				return betterauth.ErrCancelWrite
			}
			return nil
		}
	})
	browser, code := s.code(t)
	sessions = true
	s.Client().Post(t, "/electron/token", exchange(code)).WantError(t, 500, betterauth.ErrFailedToCreateSession)
	codes = true
	r := browser.Post(t, "/electron/transfer-user"+asked(), body{}).WantError(t, 500, betterauth.ErrFailedToCreateVerification)
	if _, ok := r.Cookie("better-auth.electron"); ok {
		t.Error("a code that was not stored is in a cookie")
	}
}

func TestTransferUser(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	browser := s.SignIn(t)
	r := browser.Post(t, "/electron/transfer-user"+asked(), body{"callbackURL": "https://app.example.com/callback"}).Want(t, 200)
	got := r.Decode[transferred](t)
	if got.URL == nil || *got.URL != "https://app.example.com/callback" || !got.Redirect || got.Code == "" || r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("%s", r.Body)
	}
	if _, ok := r.Cookie("better-auth.electron"); !ok {
		t.Error("no cookie for the website")
	}
	if got := s.Client().Post(t, "/electron/token", exchange(got.Code)).Want(t, 200).Decode[exchanged](t); got.User.Email != betterauthtest.TestUser().Email {
		t.Errorf("%+v", got)
	}

	r = browser.Post(t, "/electron/transfer-user"+asked(), body{}).Want(t, 200)
	if got := r.Decode[transferred](t); got.URL != nil || got.Redirect || got.Code == "" {
		t.Errorf("%s", r.Body)
	}
	browser.Post(t, "/electron/transfer-user?client_id=wrong&state=xyz&code_challenge=challenge", body{}).WantError(t, 400, electron.ErrInvalidClientID)
	browser.Post(t, "/electron/transfer-user?client_id=electron&state=&code_challenge=challenge", body{}).WantError(t, 400, electron.ErrMissingState)
	browser.Post(t, "/electron/transfer-user?client_id=electron&state=xyz&code_challenge=", body{}).WantError(t, 400, electron.ErrMissingPKCE)
	s.Client().Post(t, "/electron/transfer-user"+asked(), body{}).Want(t, 401)
}

func TestOrigin(t *testing.T) {
	t.Parallel()
	var origins []string
	s := newSite(t, func(c *betterauth.Config) {
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
			origins = append(origins, r.Header.Get("Origin"))
			return nil
		}
	})
	in := body{"email": betterauthtest.TestUser().Email, "password": betterauthtest.TestUser().Password}
	s.Client().Post(t, "/sign-in/email", in, betterauthtest.WithHeader("Origin", "myapp:/")).Want(t, 200)
	origins = nil
	r := s.Client().Get(t, "/get-session", betterauthtest.WithHeader("Origin", ""), betterauthtest.WithHeader("Electron-Origin", "myapp:/")).Want(t, 200)
	if string(r.Body) != "null" || len(origins) != 1 || origins[0] != "" {
		t.Errorf("%s, origins %q", r.Body, origins)
	}
	// Nor does it make a refused origin acceptable.
	browser := s.SignIn(t)
	browser.Post(t, "/update-user", body{"name": "x"}, betterauthtest.WithHeader("Origin", "https://attacker.example"), betterauthtest.WithHeader("Electron-Origin", "myapp:/")).Want(t, 403)
}

func TestConfig(t *testing.T) {
	t.Parallel()
	p := electron.New(electron.Config{ClientID: "desktop", CookiePrefix: "shop", CodeExpiresIn: time.Minute, RedirectCookieExpiresIn: 30 * time.Second})
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, p) })
	browser := srv.SignIn(t)
	query := "?client_id=desktop&state=abc&code_challenge=" + oauth.CodeChallenge(verifier)
	r := browser.Post(t, "/electron/transfer-user"+query, body{}).Want(t, 200)
	if c, ok := r.Cookie("shop.desktop"); !ok || c.MaxAge != 30*time.Second {
		t.Errorf("%+v", r.Cookies())
	}
	v, err := srv.Verifications.Get(t.Context(), "electron:"+r.Decode[transferred](t).Code)
	if err != nil || time.Until(v.ExpiresAt) > time.Minute {
		t.Errorf("%+v, %v", v, err)
	}
	if _, err := betterauth.New(t.Context(), betterauth.Config{Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{electron.New(electron.Config{CodeExpiresIn: -1})}}); err == nil {
		t.Error("a negative duration was accepted")
	}
}
