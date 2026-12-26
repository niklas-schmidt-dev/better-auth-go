package oauthpopup_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/genericoauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthpopup"
)

const (
	app    = "https://app.example.com"
	marker = "better-auth.oauth_popup"
)

func newServer(t *testing.T, more ...func(*betterauth.Config)) *betterauthtest.Instance {
	t.Helper()
	return betterauthtest.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, oauthpopup.New(oauthpopup.Config{}), bearer.New(bearer.Config{}))
		c.TrustedOrigins = []string{app}
		// The callback then sets several cookies.
		c.Session.CookieCache.Enabled = true
	}}, more...)...)
}

func start(more url.Values) string {
	q := url.Values{"provider": {"google"}, "popupOrigin": {app}, "popupNonce": {"n1"}, "callbackURL": {app + "/dashboard"}}
	for name, v := range more {
		q[name] = v
	}
	return "/oauth-popup/start?" + q.Encode()
}

type message struct {
	Type, TargetOrigin, Nonce, Token, RedirectTo string
	Error                                        *struct{ Code, Description string }
}

var data = regexp.MustCompile(`(?s)<script type="application/json" id="better-auth-oauth-popup">(.*?)</script>`)

// read returns the message on the page that ends a popup.
func read(t *testing.T, r *betterauthtest.Reply) message {
	t.Helper()
	r.Want(t, 200)
	if h := r.Header; h.Get("Content-Type") != "text/html; charset=utf-8" || h.Get("Cache-Control") != "no-store" || h.Get("Pragma") != "no-cache" ||
		h.Get("Content-Security-Policy") != "default-src 'none'; script-src 'sha256-tIo2K8VBC9SnhvdZ+9GsGkQoZm+jm/JcxL+d+i8b8KQ='; base-uri 'none'" {
		t.Errorf("header %v", h)
	}
	if !bytes.Contains(r.Body, []byte("postMessage")) {
		t.Error("the page has no script")
	}
	found := data.FindSubmatch(r.Body)
	if found == nil {
		t.Fatalf("no data in %s", r.Body)
	}
	var m message
	if err := json.Unmarshal(found[1], &m, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	if m.Type != "better-auth:oauth-popup" || m.TargetOrigin != app {
		t.Errorf("message %+v", m)
	}
	return m
}

func TestPopup(t *testing.T) {
	t.Parallel()
	srv := newServer(t)
	popup := srv.Client()
	r := popup.Open(t, start(url.Values{"newUserCallbackURL": {"/welcome"}, "scopes": {"calendar,drive"}})).Want(t, 302)
	if !strings.HasPrefix(r.Location(), "https://accounts.google.com/") || !strings.Contains(r.Location(), "calendar+drive") {
		t.Errorf("sent to %s", r.Location())
	}
	if c, ok := r.Cookie(marker); !ok || c.MaxAge.Minutes() != 10 || !c.HTTPOnly {
		t.Errorf("marker cookie %+v", c)
	}
	page := popup.Follow(t, r.Location())
	m := read(t, page)
	if m.Nonce != "n1" || m.RedirectTo != "/welcome" || m.Error != nil {
		t.Errorf("message %+v", m)
	}
	token, _ := page.Cookie("better-auth.session_token")
	if _, ok := page.Cookie("better-auth.session_data"); !ok || token.Value == "" || m.Token != token.Value {
		t.Errorf("token %q, cookies %v", m.Token, page.Cookies())
	}
	if popup.Cookie(marker) != "" {
		t.Error("the marker cookie is still there")
	}

	// The application uses the token without cookies.
	embedded := srv.Client()
	embedded.SetHeader("Authorization", "Bearer "+m.Token)
	if s := embedded.Get(t, "/get-session").Want(t, 200).Decode[*betterauth.SessionUser](t); s == nil || s.User.Email != "google-user@example.com" {
		t.Errorf("session %+v", s)
	}

	// Later sign-ins in the same browser are no popups.
	if to := popup.SignInSocial(t, "google", "/dashboard").Location(); to != "/dashboard" {
		t.Errorf("sent to %s", to)
	}
	if m := read(t, popup.Follow(t, popup.Open(t, start(nil)).Location())); m.RedirectTo != app+"/dashboard" {
		t.Errorf("a known user goes to %s", m.RedirectTo)
	}
}

func TestErrorsReachTheOpener(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		query url.Values
		want  string
	}{
		"unknown provider":          {url.Values{"provider": {"nope"}}, "provider_not_found"},
		"callback URL":              {url.Values{"callbackURL": {"https://evil.example.com"}}, "invalid_callback_url"},
		"error callback URL":        {url.Values{"errorCallbackURL": {"https://evil.example.com"}}, "invalid_error_callback_url"},
		"callback URL of new users": {url.Values{"newUserCallbackURL": {"//evil.example.com"}}, "invalid_new_user_callback_url"},
		"markup":                    {url.Values{"provider": {"</script><script>alert(1)//\u2028"}}, "provider_not_found"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newServer(t).Client().Open(t, start(test.query))
			m := read(t, r)
			if m.Error == nil || m.Error.Code != test.want || m.Error.Description == "" || m.Token != "" || m.Nonce != "n1" {
				t.Errorf("message %+v", m)
			}
			if name == "markup" && (bytes.Contains(r.Body, []byte("alert(1)//\u2028")) || !strings.Contains(m.Error.Description, "</script>")) {
				t.Errorf("not escaped: %s", r.Body)
			}
		})
	}
	t.Run("provider refuses", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t)
		srv.Google.Deny("access_denied")
		popup := srv.Client()
		callback, err := srv.Google.Authorize(popup.Open(t, start(nil)).Location())
		if err != nil {
			t.Fatal(err)
		}
		if m := read(t, popup.Open(t, callback)); m.Error == nil || m.Error.Code != "access_denied" || m.Token != "" {
			t.Errorf("message %+v", m)
		}
	})
	t.Run("provider fails to start", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, func(c *betterauth.Config) {
			c.Plugins = append(c.Plugins, genericoauth.New(genericoauth.Config{Providers: []genericoauth.ProviderConfig{{ID: "empty", ClientID: "id"}}}))
		})
		if m := read(t, srv.Client().Open(t, start(url.Values{"provider": {"empty"}}))); m.Error == nil || m.Error.Code != "popup_sign_in_failed" {
			t.Errorf("message %+v", m)
		}
	})
	t.Run("untrusted opener", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t)
		for _, origin := range []string{"https://evil.example.com", "/relative", "null"} {
			srv.Client().Open(t, start(url.Values{"popupOrigin": {origin}})).WantError(t, 403, betterauth.ErrInvalidOrigin)
		}
		srv.Client().Open(t, "/oauth-popup/start?provider=google").WantError(t, 400, betterauth.ErrValidationError)
	})
}

func TestAdditionalData(t *testing.T) {
	t.Parallel()
	var got *betterauth.OAuthState
	srv := newServer(t, func(c *betterauth.Config) {
		c.Hooks.After = func(_ context.Context, r *betterauth.Request) error {
			if strings.HasPrefix(r.Path, "/callback/") {
				got = r.OAuth().State()
			}
			return nil
		}
	})
	popup := srv.Client()
	data := `{"link":{"email":"a@b.com","userId":"1"},"serverContext":{"x":1},"tenant":"acme"}`
	read(t, popup.Follow(t, popup.Open(t, start(url.Values{"additionalData": {data}, "requestSignUp": {"true"}})).Location()))
	if got == nil || got.Link != nil || got.ServerData != nil || got.ClientData["tenant"] != "acme" || !got.RequestSignUp {
		t.Errorf("state %+v", got)
	}
	popup.Open(t, start(url.Values{"additionalData": {"no JSON"}})).Want(t, 302)
}

// A forged cookie must not turn a sign-in into a page that gives the token away.
func TestForgedMarker(t *testing.T) {
	t.Parallel()
	browser := newServer(t).Client()
	browser.SetCookie(marker, url.QueryEscape(`{"popupOrigin":"https://evil.example.com","popupNonce":""}.c2lnbmF0dXJl`))
	if to := browser.SignInSocial(t, "google", "/dashboard").Location(); to != "/dashboard" {
		t.Errorf("sent to %s", to)
	}
}

func TestBearerWarning(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{oauthpopup.New(oauthpopup.Config{})}
		c.TrustedOrigins = []string{app}
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	for range 2 {
		popup := srv.Client()
		read(t, popup.Follow(t, popup.Open(t, start(nil)).Location()))
	}
	if n := strings.Count(logs.String(), "the bearer plugin is missing"); n != 1 {
		t.Errorf("%d warnings", n)
	}
}

// Providers whose discovery failed at the start are found by a popup, too.
func TestProviderRecovers(t *testing.T) {
	t.Parallel()
	const issuer = "https://idp.test"
	idp := betterauthtest.NewIdentityProvider(issuer)
	healthy := betterauthtest.NewIdentityProvider(issuer)
	var up atomic.Bool
	idp.Handle("/.well-known/openid-configuration", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			http.Error(w, "", http.StatusServiceUnavailable)
			return
		}
		healthy.ServeHTTP(w, r)
	}))
	srv := newServer(t, func(c *betterauth.Config) {
		c.HTTPClient.Transport.(*betterauthtest.Network).Add(idp)
		c.Plugins = append(c.Plugins, genericoauth.New(genericoauth.Config{Providers: []genericoauth.ProviderConfig{{
			ID: "acme", ClientID: "client", ClientSecret: "secret", DiscoveryURL: issuer + "/.well-known/openid-configuration",
		}}}))
	})
	query := url.Values{"provider": {"acme"}}
	if m := read(t, srv.Client().Open(t, start(query))); m.Error.Code != "provider_not_found" {
		t.Errorf("message %+v", m)
	}
	up.Store(true)
	if to := srv.Client().Open(t, start(query)).Location(); !strings.HasPrefix(to, issuer+"/authorize?") {
		t.Errorf("sent to %s", to)
	}
}

func TestFormPost(t *testing.T) {
	t.Parallel()
	srv := newServer(t)
	popup := srv.Client()
	callback, err := srv.Google.Authorize(popup.Open(t, start(nil)).Location())
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(callback)
	if err != nil {
		t.Fatal(err)
	}
	to := popup.Post(t, "/callback/google", u.Query()).Want(t, 302).Location()
	if m := read(t, popup.Open(t, to)); m.Token == "" {
		t.Errorf("message %+v", m)
	}
}
