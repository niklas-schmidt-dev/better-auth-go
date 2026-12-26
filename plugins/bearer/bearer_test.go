package bearer_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
)

func newServer(t *testing.T, c bearer.Config) *betterauthtest.Instance {
	return betterauthtest.New(t, func(cfg *betterauth.Config) { cfg.Plugins = append(cfg.Plugins, bearer.New(c)) })
}

// token signs the test user in and returns the token of the response.
func token(t *testing.T, srv *betterauthtest.Instance) string {
	t.Helper()
	r := srv.Client().SignIn(t, betterauthtest.TestUser().Email, betterauthtest.TestUser().Password)
	if exposed := r.Header.Get("Access-Control-Expose-Headers"); exposed != "set-auth-token" {
		t.Errorf("exposed headers %q", exposed)
	}
	signed := r.Header.Get("set-auth-token")
	if bare, _, ok := strings.Cut(signed, "."); !ok || bare != r.Decode[betterauth.SignInEmailResult](t).Token {
		t.Fatalf("token %q", signed)
	}
	return signed
}

func signedIn(t *testing.T, c *betterauthtest.Client) bool {
	t.Helper()
	return c.Get(t, "/get-session").Want(t, 200).Decode[*betterauth.GetSessionResult](t) != nil
}

func TestHeader(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		config bearer.Config
		header func(signed string) string
		want   bool
	}{
		{"signed", bearer.Config{}, func(s string) string { return "Bearer " + s }, true},
		{"escaped", bearer.Config{}, func(s string) string { return "Bearer " + url.QueryEscape(s) }, true},
		{"unsigned", bearer.Config{}, func(s string) string { return "Bearer " + strings.Split(s, ".")[0] }, true},
		{"lower case", bearer.Config{}, func(s string) string { return "bearer " + s }, true},
		{"upper case", bearer.Config{}, func(s string) string { return "BEARER " + s }, true},
		{"mixed case", bearer.Config{}, func(s string) string { return "BeArEr " + s }, true},
		{"more spaces", bearer.Config{}, func(s string) string { return "Bearer   " + s + " " }, true},
		{"signature required", bearer.Config{RequireSignature: true}, func(s string) string { return "Bearer " + s }, true},
		{"signature required but missing", bearer.Config{RequireSignature: true}, func(s string) string { return "Bearer " + strings.Split(s, ".")[0] }, false},
		{"another signature", bearer.Config{}, func(s string) string {
			return "Bearer " + strings.Split(s, ".")[0] + "." + strings.Repeat("A", 43) + "="
		}, false},
		{"no signature after the dot", bearer.Config{}, func(s string) string { return "Bearer " + strings.Split(s, ".")[0] + "." }, false},
		{"unknown token", bearer.Config{}, func(string) string { return "Bearer unknown" }, false},
		{"no scheme", bearer.Config{}, func(s string) string { return s }, false},
		{"another scheme", bearer.Config{}, func(s string) string { return "Basic " + s }, false},
		{"empty", bearer.Config{}, func(string) string { return "Bearer " }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, tt.config)
			c := srv.Client()
			c.SetHeader("Authorization", tt.header(token(t, srv)))
			if got := signedIn(t, c); got != tt.want {
				t.Errorf("signed in is %t", got)
			}
			status := http.StatusUnauthorized
			if tt.want {
				status = http.StatusOK
			}
			c.Get(t, "/list-sessions").Want(t, status)
		})
	}
}

// Without cookies there is nothing a foreign site could abuse.
func TestWrites(t *testing.T) {
	t.Parallel()
	srv := newServer(t, bearer.Config{})
	c := srv.Client()
	c.SetHeader("Authorization", "Bearer "+token(t, srv))
	c.Post(t, "/update-user", map[string]any{"name": "Ada"}, betterauthtest.WithHeader("Origin", ""), betterauthtest.WithHeader("Sec-Fetch-Site", "")).Want(t, 200)
	r := c.Post(t, "/sign-out", map[string]any{}).Want(t, 200)
	if got := r.Header.Get("set-auth-token"); got != "" {
		t.Errorf("signing out returned the token %q", got)
	}
	if signedIn(t, c) {
		t.Error("the token works after sign-out")
	}
}

func TestCookieBesideHeader(t *testing.T) {
	t.Parallel()
	srv := newServer(t, bearer.Config{})
	c := srv.SignIn(t)
	c.SetHeader("Authorization", "Bearer invalid.token")
	if !signedIn(t, c) {
		t.Error("an unrelated header hides the cookie")
	}
	other := srv.Client()
	other.SetHeader("Authorization", "Bearer "+token(t, srv))
	other.SetCookie("better-auth.session_token", "x.y")
	if !signedIn(t, other) {
		t.Error("a broken cookie hides the header")
	}
}

func TestFromGo(t *testing.T) {
	t.Parallel()
	srv := newServer(t, bearer.Config{})
	signed := token(t, srv)
	h := http.Header{"Authorization": {"Bearer " + signed}}
	if s, err := srv.API.GetSession.Call(t.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(h)); s == nil || err != nil {
		t.Errorf("GetSession = %+v, %v", s, err)
	}
	if h.Get("Cookie") != "" {
		t.Error("the header of the caller was changed")
	}
	handler := srv.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s, ok := betterauth.SessionFrom(r.Context()); ok {
			_, _ = w.Write([]byte(s.User.Email))
		}
	}))
	for authorization, want := range map[string]string{"Bearer " + signed: betterauthtest.TestUser().Email, "Bearer unknown": ""} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/me", nil)
		req.Header.Set("Authorization", authorization)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if (w.Code == 200) != (want != "") || want != "" && w.Body.String() != want {
			t.Errorf("%s: status %d, %q", authorization, w.Code, w.Body)
		}
	}
}
