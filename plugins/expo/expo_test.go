package expo_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/expo"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/magiclink"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthproxy"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

type body = map[string]any

func newServer(t *testing.T, configure ...func(*betterauth.Config)) *betterauthtest.Instance {
	t.Helper()
	return betterauthtest.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, expo.New(expo.Config{}))
		c.TrustedOrigins = []string{"myapp://"}
	}}, configure...)...)
}

var (
	noOrigin  = betterauthtest.WithHeader("Origin", "")
	fromMyApp = betterauthtest.WithHeader("Expo-Origin", "myapp://")
)

func TestOrigin(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		config expo.Config
		origin string
		want   string
	}{
		"taken from the app":  {want: "myapp://"},
		"a browser sends one": {origin: "http://localhost:3000", want: "http://localhost:3000"},
		"disabled":            {config: expo.Config{DisableOriginOverride: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var seen string
			srv := betterauthtest.New(t, func(c *betterauth.Config) {
				c.TrustedOrigins = []string{"myapp://"}
				c.Plugins = []betterauth.Plugin{expo.New(test.config)}
				c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
					seen = r.Header.Get("Origin")
					return nil
				}
			})
			srv.Client().Get(t, "/get-session", betterauthtest.WithHeader("Origin", test.origin), fromMyApp).Want(t, 200)
			if seen != test.want {
				t.Errorf("origin %q, want %q", seen, test.want)
			}
		})
	}
}

func TestLinkSocialOrigin(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		trusted  []string
		status   int
		accounts int
	}{
		"trusted":   {[]string{"myapp://"}, 200, 1},
		"untrusted": {nil, 403, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, func(c *betterauth.Config) { c.TrustedOrigins = test.trusted })
			srv.Google.SetUser(map[string]any{"sub": "google-user", "email": betterauthtest.TestUser().Email, "email_verified": true, "name": "Expo User"})
			token, err := srv.Google.IDToken(nil)
			if err != nil {
				t.Fatal(err)
			}
			app := srv.SignIn(t)
			r := app.Post(t, "/link-social", body{"provider": "google", "idToken": body{"token": token}}, noOrigin, fromMyApp).Want(t, test.status)
			if test.status == 403 && r.Code() != "INVALID_ORIGIN" {
				t.Errorf("%s", r.Body)
			}
			linked := 0
			for _, a := range app.Get(t, "/list-accounts").Want(t, 200).Decode[[]struct {
				ProviderID string `json:"providerId"`
				AccountID  string `json:"accountId"`
			}](t) {
				if a.ProviderID == "google" && a.AccountID == "google-user" {
					linked++
				}
			}
			if linked != test.accounts {
				t.Errorf("%d accounts, want %d", linked, test.accounts)
			}
		})
	}
}

func TestDevelopment(t *testing.T) {
	t.Parallel()
	for _, development := range []bool{false, true} {
		srv := newServer(t, func(c *betterauth.Config) { c.Advanced.Development = development })
		want := 403
		if development {
			want = 200
		}
		srv.SignIn(t).Post(t, "/update-user", body{"name": "x"}, noOrigin, betterauthtest.WithHeader("Expo-Origin", "exp://192.168.0.2:8081")).Want(t, want)
	}
}

func cookieInLink(t *testing.T, location string) string {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("cookie")
}

func TestCookieInDeepLink(t *testing.T) {
	t.Parallel()
	for name, trusted := range map[string]string{"scheme": "myapp://", "wildcard": "myapp://*"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mails betterauthtest.Recorder[magiclink.Mail]
			srv := newServer(t, func(c *betterauth.Config) {
				c.TrustedOrigins = []string{trusted}
				c.Plugins = append(c.Plugins, magiclink.New(magiclink.Config{Send: mails.Record}))
			})
			for callback, want := range map[string]bool{"myapp:///dashboard?tab=1": true, "/dashboard": false} {
				srv.Client().Post(t, "/sign-in/magic-link", body{"email": "test@example.com", "callbackURL": callback}).Want(t, 200)
				r := srv.Client().Open(t, "/magic-link/verify?"+url.Values{"token": {mails.Last(t).Token}, "callbackURL": {callback}}.Encode()).Want(t, 302)
				cookie := cookieInLink(t, r.Location())
				if !want {
					if cookie != "" {
						t.Errorf("a web page got %q", r.Location())
					}
					continue
				}
				if !strings.HasPrefix(r.Location(), "myapp:///dashboard?tab=1&cookie=") || !strings.Contains(cookie, "better-auth.session_token=") || !strings.Contains(cookie, "Max-Age=") {
					t.Errorf("%q", r.Location())
				}
			}
		})
	}
}

func TestCookieInVerifiedLink(t *testing.T) {
	t.Parallel()
	var mails betterauthtest.Recorder[betterauth.VerificationMail]
	srv := newServer(t, func(c *betterauth.Config) {
		c.EmailPassword.RequireEmailVerification = true
		c.EmailVerification.Send = mails.Record
		c.EmailVerification.AutoSignIn = true
	})
	srv.Client().Post(t, "/sign-up/email", body{"name": "Ada", "email": "verify@example.com", "password": "password123"}).Want(t, 200)
	r := srv.Client().Open(t, "/verify-email?"+url.Values{"token": {mails.Last(t).Token}, "callbackURL": {"myapp:///verified"}}.Encode()).Want(t, 302)
	if !strings.HasPrefix(r.Location(), "myapp:///verified?") || !strings.Contains(cookieInLink(t, r.Location()), "better-auth.session_token=") {
		t.Errorf("%q", r.Location())
	}
}

func TestSocialSignInFromApp(t *testing.T) {
	t.Parallel()
	for _, inCookie := range []bool{false, true} {
		srv := newServer(t, func(c *betterauth.Config) { c.Account.StoreStateInCookie = inCookie })
		app, browser := srv.Client(), srv.Client()
		issued := app.Post(t, "/sign-in/social", body{"provider": "google", "callbackURL": "myapp:///home"}, noOrigin, fromMyApp).Want(t, 200).Decode[struct {
			URL string `json:"url"`
		}](t).URL
		query := url.Values{"authorizationURL": {issued}}
		if inCookie {
			query.Set("oauthState", app.Cookie("better-auth.oauth_state"))
		}
		r := browser.Follow(t, "/expo-authorization-proxy?"+query.Encode())
		if !strings.HasPrefix(r.Location(), "myapp:///home?") || !strings.Contains(cookieInLink(t, r.Location()), "better-auth.session_token=") {
			t.Errorf("state in cookie %v: %d %q", inCookie, r.Status, r.Location())
		}
	}
}

// proxied opens the authorization proxy the way the app does.
func proxied(t *testing.T, srv *betterauthtest.Instance, target string, more ...string) *betterauthtest.Reply {
	t.Helper()
	query := url.Values{"authorizationURL": {target}}
	for i := 0; i < len(more); i += 2 {
		query.Set(more[i], more[i+1])
	}
	return srv.Client().Open(t, "/expo-authorization-proxy?"+query.Encode())
}

func wantRefused(t *testing.T, r *betterauthtest.Reply) {
	t.Helper()
	if r.Status != 400 || r.Location() != "" || len(r.Cookies()) != 0 {
		t.Errorf("%d %q %v", r.Status, r.Location(), r.Cookies())
	}
}

func wantProxied(t *testing.T, r *betterauthtest.Reply, target string, cookies int) {
	t.Helper()
	if r.Status != 302 || r.Location() != target || len(r.Cookies()) != cookies {
		t.Errorf("%d %q %v", r.Status, r.Location(), r.Cookies())
	}
}

const google = "https://accounts.google.com/o/oauth2/v2/auth"

func onApp(c *betterauth.Config) { c.BaseURL = "https://app.example" }

func TestProxyTargets(t *testing.T) {
	t.Parallel()
	srv := newServer(t, onApp, func(c *betterauth.Config) { c.TrustedOrigins = []string{"https://web.app.example"} })
	for name, target := range map[string]string{
		"this server":            "https://app.example/api/auth/callback/google?state=x",
		"not https":              "http://accounts.google.com/o/oauth2/v2/auth?state=x",
		"no URL":                 "not-a-url",
		"fragment":               google + "?state=x#fragment",
		"empty fragment":         google + "?state=x#",
		"line break":             google + "?state=x\r\n",
		"no state":               google + "?client_id=x",
		"empty state":            google + "?client_id=x&state=",
		"unknown origin":         "https://unconfigured.example/authorize?state=abc",
		"only a trusted origin":  "https://web.app.example/api/auth/callback/google?state=abc",
		"provider with userinfo": "https://accounts.google.com@evil.example/authorize?state=abc",
	} {
		t.Run(name, func(t *testing.T) {
			wantRefused(t, proxied(t, srv, target))
			wantRefused(t, proxied(t, srv, target, "oauthState", "planted"))
		})
	}
	target := google + "?client_id=x&state=abc"
	wantProxied(t, proxied(t, srv, target), target, 0)
}

func signIn(t *testing.T, srv *betterauthtest.Instance) string {
	t.Helper()
	res, err := srv.API.SignInSocial.Call(t.Context(), betterauth.SignInSocialInput{Provider: "google", CallbackURL: "/", DisableRedirect: true})
	if err != nil {
		t.Fatal(err)
	}
	return res.URL
}

func TestProxyState(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := newServer(t, onApp)
		issued := signIn(t, srv)
		u, err := url.Parse(issued)
		if err != nil {
			t.Fatal(err)
		}
		r := proxied(t, srv, issued)
		wantProxied(t, r, issued, 1)
		if !strings.Contains(r.Header.Get("Set-Cookie"), "better-auth.state="+u.Query().Get("state")+".") {
			t.Errorf("%q", r.Header.Get("Set-Cookie"))
		}
		// The server must not sign what it did not issue.
		unknown := google + "?state=Zx9fA1bC2dE3fG4hI5jK6lM7nO8pQ9rS"
		wantProxied(t, proxied(t, srv, unknown), unknown, 0)
		time.Sleep(11 * time.Minute)
		wantProxied(t, proxied(t, srv, issued), issued, 0)
	})
}

func TestProxyStateInCookie(t *testing.T) {
	t.Parallel()
	srv := newServer(t, func(c *betterauth.Config) { c.Account.StoreStateInCookie = true })
	app := srv.Client()
	issued := app.Post(t, "/sign-in/social", body{"provider": "google", "callbackURL": "/dashboard"}).Want(t, 200).Decode[struct {
		URL string `json:"url"`
	}](t).URL
	state := app.Cookie("better-auth.oauth_state")
	r := proxied(t, srv, issued, "oauthState", state)
	wantProxied(t, r, issued, 1)
	if c, ok := r.Cookie("better-auth.oauth_state"); state == "" || !ok || c.Value != state || c.MaxAge != 10*time.Minute {
		t.Errorf("%q, cookies %+v", state, r.Cookies())
	}
}

func TestProxyWithOAuthProxy(t *testing.T) {
	t.Parallel()
	srv := newServer(t, func(c *betterauth.Config) {
		c.BaseURL = "https://preview.example"
		c.Plugins = append(c.Plugins, oauthproxy.New(oauthproxy.Config{ProductionURL: "https://prod.example", CurrentURL: "https://preview.example"}))
	})
	issued := signIn(t, srv)
	r := proxied(t, srv, issued)
	wantProxied(t, r, issued, 1)
	u, err := url.Parse(issued)
	if err != nil {
		t.Fatal(err)
	}
	// The completion on this server compares the cookie with the state itself.
	packer, _ := srv.Plugin[*oauthproxy.Plugin]()
	state, ok := packer.FlowState(u.Query().Get("state"))
	if !ok || !strings.Contains(r.Header.Get("Set-Cookie"), "better-auth.state="+state+".") {
		t.Errorf("state %q, cookie %q", state, r.Header.Get("Set-Cookie"))
	}
	foreign := google + "?state=" + url.QueryEscape(u.Query().Get("state")+"x")
	wantProxied(t, proxied(t, srv, foreign), foreign, 0)
}

// flaky is a provider that cannot always build an authorization URL.
type flaky struct {
	oauth.Provider
	broken *atomic.Bool
	calls  *atomic.Int32
}

func (p flaky) AuthorizationURL(ctx context.Context, req oauth.AuthorizationRequest) (*url.URL, error) {
	p.calls.Add(1)
	if p.broken.Load() {
		return nil, errors.New("discovery failed")
	}
	return p.Provider.AuthorizationURL(ctx, req)
}

func TestUnavailableProvider(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := flaky{social.Google(social.GoogleConfig{ClientID: "test", ClientSecret: "test"}), &atomic.Bool{}, &atomic.Int32{}}
		p.broken.Store(true)
		srv := newServer(t, onApp, func(c *betterauth.Config) {
			c.Social = []oauth.Provider{p, social.GitHub(social.Config{ClientID: "test", ClientSecret: "test"})}
		})
		github, target := "https://github.com/login/oauth/authorize?state=x", google+"?state=x"
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() { wantProxied(t, proxied(t, srv, github), github, 0) })
		}
		wg.Wait()
		p.calls.Store(0)
		for range 3 {
			wantRefused(t, proxied(t, srv, target))
			wantProxied(t, proxied(t, srv, github), github, 0)
		}
		if n := p.calls.Load(); n != 0 {
			t.Errorf("asked the provider %d times again", n)
		}
		// It gets another chance.
		p.broken.Store(false)
		time.Sleep(time.Minute)
		wantProxied(t, proxied(t, srv, target), target, 0)
		wantProxied(t, proxied(t, srv, target), target, 0)
		if n := p.calls.Load(); n != 1 {
			t.Errorf("asked the provider %d times, want 1", n)
		}
	})
}

func TestIDTokenOnlyProviders(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		providers              []oauth.Provider
		available, unavailable string
	}{
		"apple": {[]oauth.Provider{
			social.Apple(social.AppleConfig{ClientID: "com.example.app", BundleID: "com.example.app"}),
			social.Google(social.GoogleConfig{ClientID: "test", ClientSecret: "test"}),
		}, google + "?state=x", "https://appleid.apple.com/auth/authorize?state=x"},
		"google": {[]oauth.Provider{
			social.Google(social.GoogleConfig{ClientID: "test"}),
			social.GitHub(social.Config{ClientID: "test", ClientSecret: "test"}),
		}, "https://github.com/login/oauth/authorize?state=x", google + "?state=x"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, onApp, func(c *betterauth.Config) { c.Social = test.providers })
			for range 2 {
				wantProxied(t, proxied(t, srv, test.available), test.available, 0)
				wantRefused(t, proxied(t, srv, test.unavailable))
			}
		})
	}
}

// issuer is a plugin with a sign-in route that sends users to target.
type issuer struct{ path, target string }

func (issuer) ID() string { return "issuer" }

func (p issuer) Register(reg *betterauth.Registry) error {
	reg.Endpoint(betterauth.NewEndpoint(betterauth.Spec{Name: "issue", Methods: []string{http.MethodPost}, Path: p.path},
		func(context.Context, *betterauth.Request, *betterauth.None) (map[string]any, error) {
			return map[string]any{"url": p.target, "redirect": true}, nil
		}))
	return nil
}

func TestSingleSignOn(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		path, issued, target string
		ok                   bool
	}{
		"issued":        {"/sign-in/sso", "https://idp.example/authorize?state=sso-state", "https://idp.example/authorize?state=sso-state", true},
		"other state":   {"/sign-in/sso", "https://idp.example/authorize?state=sso-state", "https://idp.example/authorize?state=other-state", false},
		"other origin":  {"/sign-in/sso", "https://idp.example/authorize?state=sso-state", "https://web.app.example/authorize?state=sso-state", false},
		"not trusted":   {"/sign-in/sso", "https://unlisted-idp.example/authorize?state=sso-state", "https://unlisted-idp.example/authorize?state=sso-state", false},
		"another route": {"/sign-in/email-link", "https://web.app.example/welcome?state=email-state", "https://web.app.example/welcome?state=email-state", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, onApp, func(c *betterauth.Config) {
				c.TrustedOrigins = []string{"https://idp.example", "https://web.app.example"}
				c.Plugins = append(c.Plugins, issuer{test.path, test.issued})
			})
			srv.Client().Post(t, test.path, body{}).Want(t, 200)
			r := proxied(t, srv, test.target)
			if !test.ok {
				wantRefused(t, r)
				return
			}
			wantProxied(t, r, test.target, 0)
		})
	}
}
