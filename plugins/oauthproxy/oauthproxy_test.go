package oauthproxy_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthproxy"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

const (
	previewURL    = "http://preview.example.com"
	productionURL = "http://localhost:3000"
	shared        = "a-secret-that-the-servers-share-0123456789"
	completion    = previewURL + "/api/auth/callback/google/oauth-proxy"
)

// servers are a preview deployment and the server that Google knows. They share
// nothing but the secret of the plugin.
type servers struct {
	preview, production *betterauthtest.Instance
}

type edit = func(*betterauth.Config)

func start(t *testing.T, previewEdit, productionEdit edit) *servers {
	t.Helper()
	return startWith(t, oauthproxy.Config{ProductionURL: productionURL, Secret: shared}, oauthproxy.Config{Secret: shared}, previewEdit, productionEdit)
}

func startWith(t *testing.T, preview, production oauthproxy.Config, previewEdit, productionEdit edit) *servers {
	t.Helper()
	return &servers{
		betterauthtest.New(t, func(c *betterauth.Config) {
			c.BaseURL, c.Secret = previewURL, "the-secret-of-the-preview-0123456789-0123456789"
			c.Plugins = []betterauth.Plugin{oauthproxy.New(preview)}
		}, previewEdit),
		betterauthtest.New(t, func(c *betterauth.Config) {
			c.BaseURL, c.Secret = productionURL, "the-secret-of-production-0123456789-0123456789"
			c.EmailPassword.DisableSignUp = true
			c.Plugins = []betterauth.Plugin{oauthproxy.New(production)}
		}, productionEdit),
	}
}

func begin(t *testing.T, browser *betterauthtest.Client, path string, more map[string]any) string {
	t.Helper()
	body := map[string]any{"provider": "google", "callbackURL": "/dashboard"}
	maps.Copy(body, more)
	return browser.Post(t, path, body).Want(t, 200).Decode[struct {
		URL string `json:"url"`
	}](t).URL
}

// approve returns where production sends the browser after the user has agreed.
func (s *servers) approve(t *testing.T, target string) string {
	t.Helper()
	callback, err := s.production.Google.Authorize(target)
	if err != nil {
		t.Fatal(err)
	}
	return s.production.Client().Open(t, callback).Want(t, 302).Location()
}

func param(t *testing.T, raw, name string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get(name)
}

func users(t *testing.T, srv *betterauthtest.Instance, email string) int {
	t.Helper()
	if _, err := srv.Users.ByEmail(t.Context(), email); err != nil {
		return 0
	}
	return 1
}

const googleEmail = "google-user@example.com"

func TestSignIn(t *testing.T) {
	t.Parallel()
	s := start(t, nil, nil)
	browser := s.preview.Client()
	target := begin(t, browser, "/sign-in/social", map[string]any{"newUserCallbackURL": "/welcome"})
	if got := param(t, target, "redirect_uri"); got != productionURL+"/api/auth/callback/google" {
		t.Errorf("redirect_uri %q", got)
	}
	back := s.approve(t, target)
	if !strings.HasPrefix(back, completion+"?") || param(t, back, "callbackURL") != "/dashboard" || param(t, back, "profile") == "" {
		t.Fatalf("production sends the browser to %s", back)
	}
	if n := users(t, s.production, googleEmail); n != 0 {
		t.Error("production has created a user")
	}
	if to := browser.Open(t, back).Location(); to != "/welcome" {
		t.Errorf("a new user is sent to %s", to)
	}
	r := browser.Get(t, "/get-session").Decode[*betterauth.SessionUser](t)
	if r == nil || r.User.Email != googleEmail || r.User.Name != "Google User" || !r.User.EmailVerified || *r.User.Image != "https://lh3.googleusercontent.com/photo.jpg" {
		t.Errorf("session %+v", r)
	}
	accounts, err := s.preview.Accounts.ByUser(t.Context(), r.User.ID)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("accounts %+v, %v", accounts, err)
	}
	if a := accounts[0]; a.AccountID != "google-1234567890" || a.ProviderID != "google" || a.AccessToken == nil || a.RefreshToken == nil || a.IDToken == nil || a.AccessTokenExpiresAt == nil || a.Scope == nil {
		t.Errorf("account %+v", a)
	}

	// The profile is for one sign-in.
	if to := browser.Open(t, back).Location(); param(t, to, "error") != string(betterauth.OAuthStateMismatch) {
		t.Errorf("a second use leads to %s", to)
	}
	again := s.preview.Client()
	if to := again.Open(t, s.approve(t, begin(t, again, "/sign-in/social", nil))).Location(); to != "/dashboard" {
		t.Errorf("a known user is sent to %s", to)
	}
}

func TestUUIDs(t *testing.T) {
	t.Parallel()
	uuids := func(c *betterauth.Config) { c.Advanced.IDs = db.UUIDs }
	s := start(t, uuids, uuids)
	browser := s.preview.Client()
	if to := browser.Open(t, s.approve(t, begin(t, browser, "/sign-in/social", nil))).Location(); to != "/dashboard" {
		t.Errorf("sent to %s", to)
	}
	if u, err := s.preview.Users.ByEmail(t.Context(), googleEmail); err != nil || len(u.ID) != 36 {
		t.Errorf("user %+v, %v", u, err)
	}
}

func TestLegacyPath(t *testing.T) {
	t.Parallel()
	s := start(t, nil, nil)
	browser := s.preview.Client()
	back := s.approve(t, begin(t, browser, "/sign-in/social", nil))
	back = strings.Replace(back, "/callback/google/oauth-proxy", "/oauth-proxy-callback", 1)
	if to := browser.Open(t, back).Location(); to != "/dashboard" {
		t.Errorf("sent to %s", to)
	}
}

func TestLink(t *testing.T) {
	t.Parallel()
	differentEmails := func(c *betterauth.Config) { c.Account.Linking.AllowDifferentEmails = true }
	s := start(t, differentEmails, nil)
	browser := s.preview.SignIn(t)
	user := browser.Get(t, "/get-session").Decode[betterauth.SessionUser](t).User
	link := func(scope string) string {
		s.production.Google.EditTokens = func(res map[string]any) { res["scope"] = scope }
		return browser.Open(t, s.approve(t, begin(t, browser, "/link-social", map[string]any{"callbackURL": "/settings"}))).Location()
	}
	google := func() betterauth.Account {
		t.Helper()
		accounts, err := s.preview.Accounts.ByUser(t.Context(), user.ID)
		if err != nil || len(accounts) != 2 {
			t.Fatalf("accounts %+v, %v", accounts, err)
		}
		if accounts[0].ProviderID == "google" {
			return accounts[0]
		}
		return accounts[1]
	}
	if to := link("openid profile"); to != "/settings" || *google().Scope != "openid,profile" {
		t.Errorf("sent to %s, scope %s", to, *google().Scope)
	}
	first := *google().AccessToken
	if to := link("drive"); to != "/settings" || *google().Scope != "openid,profile,drive" || *google().AccessToken == first {
		t.Errorf("sent to %s, account %+v", to, google())
	}
	if n, _ := s.preview.DB().Count[betterauth.Session](t.Context()); n != 2 { // sign-up and sign-in
		t.Errorf("%d sessions", n)
	}

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		s := start(t, nil, nil)
		browser := s.preview.SignIn(t)
		to := browser.Open(t, s.approve(t, begin(t, browser, "/link-social", map[string]any{"errorCallbackURL": "/failed"}))).Location()
		if to != "/failed?error=email_does_not_match" {
			t.Errorf("sent to %s", to)
		}
	})
	t.Run("ID token", func(t *testing.T) {
		t.Parallel()
		s := start(t, differentEmails, nil)
		token, err := s.preview.Google.IDToken(nil)
		if err != nil {
			t.Fatal(err)
		}
		res := s.preview.SignIn(t).Post(t, "/link-social", map[string]any{"provider": "google", "idToken": map[string]any{"token": token}}).
			Want(t, 200).Decode[betterauth.LinkSocialResult](t)
		if !res.Status || res.Redirect || res.URL != "" {
			t.Errorf("result %+v", res)
		}
	})
}

// A sign-in on the production server itself does not take the detour.
func TestSameOrigin(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		config oauthproxy.Config
		header string
		edit   edit
	}{
		"default":        {config: oauthproxy.Config{}},
		"production URL": {config: oauthproxy.Config{ProductionURL: productionURL}},
		"skip header":    {config: oauthproxy.Config{ProductionURL: "https://other.example.com"}, header: "1"},
		"stateless":      {config: oauthproxy.Config{}, edit: func(c *betterauth.Config) { c.Database = nil }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{oauthproxy.New(test.config)} }, test.edit)
			browser := srv.Client()
			if test.header != "" {
				browser.SetHeader("X-Skip-Oauth-Proxy", test.header)
			}
			target := begin(t, browser, "/sign-in/social", nil)
			if state := param(t, target, "state"); len(state) != 32 {
				t.Errorf("state %q", state)
			}
			callback, err := srv.Google.Authorize(target)
			if err != nil {
				t.Fatal(err)
			}
			if test.edit == nil {
				// The state still belongs to the browser.
				if to := srv.Client().Open(t, callback).Location(); param(t, to, "error") != string(betterauth.OAuthStateMismatch) {
					t.Errorf("another browser is sent to %s", to)
				}
			}
			if to := browser.Open(t, callback).Location(); to != "/dashboard" {
				t.Errorf("sent to %s", to)
			}
		})
	}
	// A call from Go has no request that names an origin.
	t.Run("call from Go", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{oauthproxy.New(oauthproxy.Config{})} })
		var h http.Header
		res, err := srv.API.SignInSocial.Call(t.Context(), betterauth.SignInSocialInput{Provider: "google", CallbackURL: "/dashboard"}, betterauth.WithResponseHeader(&h))
		if err != nil {
			t.Fatal(err)
		}
		callback, err := srv.Google.Authorize(res.URL)
		if err != nil {
			t.Fatal(err)
		}
		back := srv.Client().Open(t, callback).Want(t, 302).Location()
		if !strings.HasPrefix(back, productionURL+"/api/auth/callback/google/oauth-proxy?") {
			t.Fatalf("sent to %s", back)
		}
		// The application has to pass the cookies on to the browser.
		if to := srv.Client().Open(t, back).Location(); param(t, to, "error") != string(betterauth.OAuthStateMismatch) {
			t.Errorf("a browser without the cookie is sent to %s", to)
		}
	})
	t.Run("call from Go with cookies", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{oauthproxy.New(oauthproxy.Config{})} })
		var h http.Header
		res, err := srv.API.SignInSocial.Call(t.Context(), betterauth.SignInSocialInput{Provider: "google", CallbackURL: "/dashboard"}, betterauth.WithResponseHeader(&h))
		if err != nil {
			t.Fatal(err)
		}
		callback, err := srv.Google.Authorize(res.URL)
		if err != nil {
			t.Fatal(err)
		}
		browser := srv.Client()
		for _, c := range (&http.Response{Header: h}).Cookies() {
			value, err := url.QueryUnescape(c.Value)
			if err != nil {
				t.Fatal(err)
			}
			browser.SetCookie(c.Name, value)
		}
		if to := browser.Open(t, browser.Open(t, callback).Want(t, 302).Location()).Location(); to != "/dashboard" {
			t.Errorf("sent to %s", to)
		}
	})
	// Some other server cannot be reached with a target of this one.
	t.Run("target inside of the callback URL", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{oauthproxy.New(oauthproxy.Config{})} })
		for target, want := range map[string]string{"/next": "/next", "https://other.example/": ""} {
			browser, wrapped := srv.Client(), completionOf(target)
			callback, err := srv.Google.Authorize(begin(t, browser, "/sign-in/social", map[string]any{"callbackURL": wrapped}))
			if err != nil {
				t.Fatal(err)
			}
			to := browser.Open(t, callback).Want(t, 302).Location()
			if want != "" && to != want || want == "" && to != wrapped {
				t.Errorf("%s: sent to %s", target, to)
			}
			if want == "" {
				browser.Open(t, to).WantError(t, 403, betterauth.ErrInvalidCallbackURL)
			}
		}
	})
}

func completionOf(target string) string {
	return productionURL + "/api/auth/callback/google/oauth-proxy?callbackURL=" + url.QueryEscape(target)
}

// The origin that receives the profile must not come from a header anybody can
// send.
func TestCurrentURL(t *testing.T) {
	t.Setenv("AWS_LAMBDA_FUNCTION_NAME", "my-function")
	const own = "https://myapp.com"
	for name, test := range map[string]struct {
		host     string
		config   oauthproxy.Config
		platform string // VERCEL_URL
		netlify  string
		want     string
	}{
		"untrusted host":            {host: "untrusted.example", want: own},
		"trusted host":              {host: "preview.myapp.com", want: "https://preview.myapp.com"},
		"configured":                {host: "preview.myapp.com", config: oauthproxy.Config{CurrentURL: "https://chosen.example/path/"}, want: "https://chosen.example"},
		"platform":                  {host: "untrusted.example", platform: "app-1.vercel.app", want: "https://app-1.vercel.app"},
		"platform with a full URL":  {host: "untrusted.example", netlify: "https://app-1.netlify.app", want: "https://app-1.netlify.app"},
		"platform without a URL":    {host: "untrusted.example", netlify: "app-1", want: own},
		"trusted host and platform": {host: "preview.myapp.com", platform: "app-1.vercel.app", want: "https://preview.myapp.com"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("VERCEL_URL", test.platform)
			t.Setenv("NETLIFY_URL", test.netlify)
			test.config.ProductionURL = "https://login.myapp.com"
			srv := betterauthtest.New(t, func(c *betterauth.Config) {
				c.BaseURL, c.TrustedOrigins = own, []string{"https://preview.myapp.com"}
				c.Advanced.TrustProxyHeaders = true
				c.Plugins = []betterauth.Plugin{oauthproxy.New(test.config)}
			})
			browser := srv.Client()
			browser.SetHeader("X-Forwarded-Host", test.host)
			browser.SetHeader("X-Forwarded-Proto", "https")
			target := begin(t, browser, "/sign-in/social", nil)
			if got := param(t, target, "redirect_uri"); got != "https://login.myapp.com/api/auth/callback/google" {
				t.Errorf("redirect_uri %q", got)
			}
			st := openState(t, srv.Keys(), param(t, target, "state"))
			if want := test.want + "/api/auth/callback/google/oauth-proxy?callbackURL=%2Fdashboard"; st.CallbackURL != want {
				t.Errorf("the profile goes to %s, want %s", st.CallbackURL, want)
			}
		})
	}
}

// openState reads the state parameter of a proxied sign-in.
func openState(t *testing.T, keys *secret.Keyring, state string) *betterauth.OAuthState {
	t.Helper()
	var pack struct {
		State  string `json:"state"`
		Sealed string `json:"stateCookie"`
		Proxy  bool   `json:"isOAuthProxy"`
	}
	plain, err := keys.Derive(secret.PurposeOAuthProxyPackage).Decrypt(state)
	if err == nil {
		err = json.Unmarshal([]byte(plain), &pack)
	}
	if err != nil || !pack.Proxy || pack.State == "" {
		t.Fatalf("package %+v, %v", pack, err)
	}
	st := &betterauth.OAuthState{}
	plain, err = keys.Derive(secret.PurposeOAuthProxyState).Decrypt(pack.Sealed)
	if err == nil {
		err = st.UnmarshalJSON([]byte(plain))
	}
	if err != nil || st.State != pack.State {
		t.Fatalf("state %+v, %v", st, err)
	}
	return st
}

func TestFormats(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]edit{
		"state in the database": nil,
		"state in a cookie":     func(c *betterauth.Config) { c.Account.StoreStateInCookie = true },
		"stateless":             func(c *betterauth.Config) { c.Database = nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, configure, configure)
			keys, err := secret.New(shared)
			if err != nil {
				t.Fatal(err)
			}
			browser := s.preview.Client()
			target := begin(t, browser, "/sign-in/social", map[string]any{"additionalData": map[string]any{"constructor": "x", "plan": "pro"}})
			st := openState(t, keys, param(t, target, "state"))
			if st.CallbackURL != completion+"?callbackURL=%2Fdashboard" || st.CodeVerifier == "" || st.ClientData["plan"] != "pro" {
				t.Errorf("state %+v", st)
			}
			if configure == nil {
				if _, err := s.preview.Verifications.Get(t.Context(), "auth-state:"+st.State); err != nil {
					t.Errorf("the preview does not know its state: %v", err)
				}
			}
			back := s.approve(t, target)
			plain, err := keys.Derive(secret.PurposeOAuthProxyProfile).Decrypt(param(t, back, "profile"))
			if err != nil {
				t.Fatal(err)
			}
			var payload struct {
				UserInfo  map[string]any `json:"userInfo"`
				Account   map[string]any `json:"account"`
				Profile   map[string]any `json:"profile"`
				State     string         `json:"state"`
				Timestamp int64          `json:"timestamp"`
			}
			if err := json.Unmarshal([]byte(plain), &payload); err != nil {
				t.Fatal(err)
			}
			if payload.UserInfo["email"] != googleEmail || payload.Account["providerId"] != "google" || payload.Account["accountId"] != "google-1234567890" ||
				payload.Profile["sub"] != "google-1234567890" || payload.State != st.State || time.Since(time.UnixMilli(payload.Timestamp)) > time.Minute {
				t.Errorf("payload %s", plain)
			}
			if _, err := time.Parse("2006-01-02T15:04:05.000Z", payload.Account["accessTokenExpiresAt"].(string)); err != nil {
				t.Error(err)
			}

			if configure != nil {
				// The state is in a cookie of the browser that began the flow.
				if to := s.preview.Client().Open(t, back).Location(); param(t, to, "error") != string(betterauth.OAuthStateMismatch) {
					t.Errorf("another browser is sent to %s", to)
				}
			}
			if to := browser.Open(t, back).Location(); to != "/dashboard" {
				t.Errorf("sent to %s", to)
			}
		})
	}
	t.Run("in another browser", func(t *testing.T) {
		t.Parallel()
		s := start(t, nil, nil)
		browser := s.preview.Client()
		back := s.approve(t, begin(t, browser, "/sign-in/social", map[string]any{"errorCallbackURL": "/failed"}))
		if to := s.preview.Client().Open(t, back).Location(); to != "/failed?error=state_mismatch" || users(t, s.preview, googleEmail) != 0 {
			t.Errorf("sent to %s", to)
		}
	})
	// The preview has several hosts, and the configuration chooses the one to
	// finish on, to which the browser does not send the cookie.
	t.Run("without the state cookie on another host", func(t *testing.T) {
		t.Parallel()
		const alias = "http://alias.example.com"
		s := startWith(t, oauthproxy.Config{ProductionURL: productionURL, Secret: shared, CurrentURL: previewURL}, oauthproxy.Config{Secret: shared},
			func(c *betterauth.Config) { c.TrustedOrigins = []string{alias} }, nil)
		for host, want := range map[string]string{"alias.example.com": "/dashboard", "unknown.example.com": previewURL + "/api/auth/error?error=state_mismatch"} {
			browser := s.preview.Client()
			target := browser.Post(t, "/sign-in/social", map[string]any{"provider": "google", "callbackURL": "/dashboard"},
				func(r *http.Request) { r.Host = host; r.Header.Set("Origin", alias) }).Want(t, 200).Decode[betterauth.SignInSocialResult](t).URL
			if to := s.preview.Client().Open(t, s.approve(t, target)).Location(); to != want {
				t.Errorf("%s: sent to %s", host, to)
			}
		}
	})
}

func TestSecrets(t *testing.T) {
	t.Parallel()
	t.Run("different", func(t *testing.T) {
		t.Parallel()
		s := startWith(t, oauthproxy.Config{ProductionURL: productionURL}, oauthproxy.Config{}, nil, nil)
		to := s.approve(t, begin(t, s.preview.Client(), "/sign-in/social", nil))
		if param(t, to, "error") != string(betterauth.OAuthStateMismatch) || !strings.HasPrefix(to, productionURL) {
			t.Errorf("sent to %s", to)
		}
	})
	t.Run("rotated", func(t *testing.T) {
		t.Parallel()
		old := secret.Version{Number: 1, Value: "the-first-version-0123456789-0123456789"}
		next := secret.Version{Number: 2, Value: "the-second-version-0123456789-0123456789"}
		preview := oauthproxy.Config{ProductionURL: productionURL, Secrets: []secret.Version{old}}
		s := startWith(t, preview, oauthproxy.Config{Secrets: []secret.Version{old, next}}, nil, nil)
		browser := s.preview.Client()
		if to := browser.Open(t, s.approve(t, begin(t, browser, "/sign-in/social", nil))).Location(); to != "/dashboard" {
			t.Errorf("sent to %s", to)
		}
	})
}

// Hooks see the completion like any other callback.
func TestHooks(t *testing.T) {
	t.Parallel()
	calls := 0
	s := start(t, func(c *betterauth.Config) {
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
			if r.Path == "/sign-in/social" {
				r.OAuth().AddData("observer", true)
			}
			return nil
		}
		c.Hooks.After = func(_ context.Context, r *betterauth.Request) error {
			if !strings.HasPrefix(r.Path, "/callback") {
				return nil
			}
			calls++
			if r.NewSession() == nil || r.Path != "/callback/{id}/oauth-proxy" || r.Params["id"] != "google" || r.OAuth().State().ServerData["observer"] != true {
				t.Errorf("path %s, provider %s, state %+v", r.Path, r.Params["id"], r.OAuth().State())
			}
			return nil
		}
	}, nil)
	browser := s.preview.Client()
	browser.Open(t, s.approve(t, begin(t, browser, "/sign-in/social", nil))).Want(t, 302)
	if calls != 1 {
		t.Errorf("%d calls", calls)
	}
}

// profile encrypts a payload like a production server.
func profile(t *testing.T, srv *betterauthtest.Instance, payload any) string {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return srv.Keys().Derive(secret.PurposeOAuthProxyProfile).Encrypt(string(raw))
}

func payload(changes map[string]any) map[string]any {
	p := map[string]any{
		"userInfo":    map[string]any{"id": "123", "email": "ada@example.com", "name": "Ada", "emailVerified": true},
		"account":     map[string]any{"providerId": "google", "accountId": "123", "accessToken": "test"},
		"state":       "never-issued",
		"callbackURL": "/dashboard",
		"timestamp":   time.Now().UnixMilli(),
	}
	maps.Copy(p, changes)
	maps.DeleteFunc(p, func(_ string, v any) bool { return v == nil })
	return p
}

func TestRefusedProfiles(t *testing.T) {
	t.Parallel()
	seconds := func(n int) int64 { return time.Now().Add(time.Duration(n) * time.Second).UnixMilli() }
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{oauthproxy.New(oauthproxy.Config{})} })
	short := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{oauthproxy.New(oauthproxy.Config{MaxAge: 5 * time.Second})}
	})
	unlimited := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{oauthproxy.New(oauthproxy.Config{MaxAge: -1})}
	})
	for name, test := range map[string]struct {
		srv     *betterauthtest.Instance
		profile string
		want    string
	}{
		"none":                      {srv, "", "missing_profile"},
		"garbage":                   {srv, "garbage", "invalid_profile"},
		"for another purpose":       {srv, srv.Keys().Derive(secret.PurposeOAuthStateCookie).Encrypt(`{"callbackURL":"/dashboard"}`), "invalid_profile"},
		"with the plain secret":     {srv, srv.Keys().Encrypt(`{"callbackURL":"/dashboard"}`), "invalid_profile"},
		"null":                      {srv, profile(t, srv, nil), "invalid_payload"},
		"empty callback URL":        {srv, profile(t, srv, payload(map[string]any{"callbackURL": ""})), "invalid_payload"},
		"empty state":               {srv, profile(t, srv, payload(map[string]any{"state": ""})), "invalid_payload"},
		"no time":                   {srv, profile(t, srv, payload(map[string]any{"timestamp": nil})), "invalid_payload"},
		"no user":                   {srv, profile(t, srv, payload(map[string]any{"userInfo": nil})), "invalid_payload"},
		"no name":                   {srv, profile(t, srv, payload(map[string]any{"userInfo": map[string]any{"id": "1", "email": "a@b.com"}})), "invalid_payload"},
		"no account":                {srv, profile(t, srv, payload(map[string]any{"account": map[string]any{"providerId": "google"}})), "invalid_payload"},
		"time as text":              {srv, profile(t, srv, payload(map[string]any{"timestamp": "now"})), "invalid_payload"},
		"too old":                   {srv, profile(t, srv, payload(map[string]any{"timestamp": seconds(-120)})), "payload_expired"},
		"from the future":           {srv, profile(t, srv, payload(map[string]any{"timestamp": seconds(60)})), "payload_expired"},
		"clock that is ahead":       {srv, profile(t, srv, payload(map[string]any{"timestamp": seconds(5)})), "state_mismatch"},
		"any age":                   {unlimited, profile(t, unlimited, payload(map[string]any{"timestamp": seconds(-86400)})), "state_mismatch"},
		"too old for a shorter age": {short, profile(t, short, payload(map[string]any{"timestamp": seconds(-10)})), "payload_expired"},
		"state that was not issued": {srv, profile(t, srv, payload(nil)), "state_mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, path := range []string{"/callback/google/oauth-proxy", "/oauth-proxy-callback"} {
				to := test.srv.Client().Open(t, path+"?callbackURL=%2Fdashboard&profile="+url.QueryEscape(test.profile)).Want(t, 302).Location()
				if got := param(t, to, "error"); got != test.want {
					t.Errorf("%s: error %q, want %q", path, got, test.want)
				}
			}
			if users(t, test.srv, "ada@example.com") != 0 {
				t.Error("a user was created")
			}
		})
	}
	t.Run("other provider", func(t *testing.T) {
		t.Parallel()
		sealed := url.QueryEscape(profile(t, srv, payload(map[string]any{"errorURL": "/failed"})))
		if to := srv.Client().Open(t, "/callback/github/oauth-proxy?callbackURL=%2Fdashboard&profile="+sealed).Location(); to != "/failed?error=provider_mismatch" {
			t.Errorf("sent to %s", to)
		}
	})
	t.Run("foreign URL in the profile", func(t *testing.T) {
		t.Parallel()
		sealed := url.QueryEscape(profile(t, srv, payload(map[string]any{"callbackURL": "https://evil.example/"})))
		srv.Client().Open(t, "/callback/google/oauth-proxy?callbackURL=%2Fdashboard&profile="+sealed).WantError(t, 403, betterauth.ErrInvalidCallbackURL)
		sealed = url.QueryEscape(profile(t, srv, payload(map[string]any{"errorURL": "https://evil.example/"})))
		if to := srv.Client().Open(t, "/callback/google/oauth-proxy?callbackURL=%2Fdashboard&profile="+sealed).Location(); to != productionURL+"/api/auth/error?error=state_mismatch" {
			t.Errorf("sent to %s", to)
		}
	})
	t.Run("foreign callback URL", func(t *testing.T) {
		t.Parallel()
		srv.Client().Open(t, "/oauth-proxy-callback?callbackURL=https%3A%2F%2Fevil.example").WantError(t, 403, betterauth.ErrInvalidCallbackURL)
	})
}

func TestExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := start(t, nil, nil)
		browser := s.preview.Client()
		back := s.approve(t, begin(t, browser, "/sign-in/social", map[string]any{"errorCallbackURL": "/failed"}))
		time.Sleep(61 * time.Second)
		if to := browser.Open(t, back).Location(); to != "/failed?error=payload_expired" {
			t.Errorf("sent to %s", to)
		}
	})
}

// The reason of a refusal reaches the application.
func TestRefusedUsers(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		preview, production edit
		want                string
	}{
		"sign-up disabled": {nil, func(c *betterauth.Config) {
			c.Social = []oauth.Provider{social.Google(social.GoogleConfig{ClientID: "test", ClientSecret: "test", DisableSignUp: true})}
		}, "/failed?error=signup_disabled"},
		"validation": {func(c *betterauth.Config) {
			c.User.Validate = func(_ context.Context, src betterauth.Provisioning) error {
				if src.Method != "oauth" || src.ProviderID != "google" || src.Profile["sub"] != "google-1234567890" {
					return nil
				}
				return &betterauth.Rejection{Reason: "banned", Description: "Go away"}
			}
		}, nil, "/failed?error=banned&error_description=Go+away"},
		"session hook": {func(c *betterauth.Config) {
			c.EmailPassword.DisableSignUp = true
			c.DatabaseHooks.Session.BeforeCreate = func(context.Context, *betterauth.Session) error { return betterauth.ErrCancelWrite }
		}, nil, "/failed?error=unable_to_create_session"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, test.preview, test.production)
			browser := s.preview.Client()
			back := s.approve(t, begin(t, browser, "/sign-in/social", map[string]any{"errorCallbackURL": "/failed"}))
			if to := browser.Open(t, back).Location(); to != test.want {
				t.Errorf("sent to %s, want %s", to, test.want)
			}
		})
	}
}

// idp is a provider with the parts of the protocol that the callback checks.
type idp struct {
	policy   oauth.Policy
	exchange error
	profile  oauth.Profile
	nonce    string // of the last authorization request
	hint     oauth.ProfileHint
}

func (*idp) ID() string             { return "idp" }
func (*idp) Name() string           { return "IDP" }
func (p *idp) Policy() oauth.Policy { return p.policy }

func (p *idp) AuthorizationURL(_ context.Context, r oauth.AuthorizationRequest) (*url.URL, error) {
	p.nonce = r.Nonce
	return url.Parse("https://idp.example.com/authorize?state=" + r.State)
}

func (p *idp) Exchange(context.Context, oauth.CodeExchange) (*oauth.Tokens, error) {
	return &oauth.Tokens{AccessToken: "token"}, p.exchange
}

func (p *idp) Profile(_ context.Context, _ *oauth.Tokens, hint oauth.ProfileHint) (*oauth.Profile, error) {
	p.hint = hint
	c := p.profile
	return &c, nil
}

func TestCallback(t *testing.T) {
	t.Parallel()
	known := oauth.Profile{Subject: "1", Email: "ada@example.com", Name: "Ada"}
	for name, test := range map[string]struct {
		preview, production idp
		query               string
		want                string // error, or empty
	}{
		"complete":              {production: idp{profile: known}, query: "code=c"},
		"right issuer":          {production: idp{profile: known, policy: oauth.Policy{Issuer: "https://idp.example.com"}}, query: "code=c&iss=https%3A%2F%2Fidp.example.com"},
		"another issuer":        {production: idp{profile: known, policy: oauth.Policy{Issuer: "https://idp.example.com"}}, query: "code=c&iss=https%3A%2F%2Fevil.example", want: "issuer_mismatch"},
		"missing nonce":         {production: idp{profile: known, policy: oauth.Policy{RequireNonce: true}}, query: "code=c", want: "nonce_binding_missing"},
		"nonce":                 {preview: idp{policy: oauth.Policy{RequireNonce: true}}, production: idp{profile: known, policy: oauth.Policy{RequireNonce: true}}, query: "code=c"},
		"failed exchange":       {production: idp{profile: known, exchange: errors.New("failed")}, query: "code=c", want: "invalid_code"},
		"profile without id":    {production: idp{profile: oauth.Profile{Email: "ada@example.com"}}, query: "code=c", want: "unable_to_get_user_info"},
		"profile without email": {production: idp{profile: oauth.Profile{Subject: "1"}}, query: "code=c", want: "email_not_found"},
		"denied":                {production: idp{profile: known}, query: "error=access_denied", want: "access_denied"},
		"no code":               {production: idp{profile: known}, query: "", want: "no_code"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			preview, production := test.preview, test.production
			s := start(t, func(c *betterauth.Config) { c.Social = []oauth.Provider{&preview} }, func(c *betterauth.Config) { c.Social = []oauth.Provider{&production} })
			target := begin(t, s.preview.Client(), "/sign-in/social", map[string]any{"provider": "idp"})
			to := s.production.Client().Open(t, "/callback/idp?state="+param(t, target, "state")+"&"+test.query).Want(t, 302).Location()
			if got := param(t, to, "error"); got != test.want {
				t.Errorf("error %q, want %q", got, test.want)
			}
			if test.want == "" && !strings.HasPrefix(to, previewURL+"/api/auth/callback/idp/oauth-proxy?") {
				t.Errorf("sent to %s", to)
			}
			if name == "nonce" && (preview.nonce == "" || production.hint.Nonce != preview.nonce) {
				t.Errorf("sent the nonce %q and expects %q", preview.nonce, production.hint.Nonce)
			}
		})
	}
	t.Run("unknown provider", func(t *testing.T) {
		t.Parallel()
		s := start(t, func(c *betterauth.Config) { c.Social = []oauth.Provider{&idp{}} }, nil)
		target := begin(t, s.preview.Client(), "/sign-in/social", map[string]any{"provider": "idp"})
		to := s.production.Client().Open(t, "/callback/idp?code=c&state="+param(t, target, "state")).Location()
		if param(t, to, "error") != string(betterauth.OAuthProviderNotFound) {
			t.Errorf("sent to %s", to)
		}
	})
}

func TestFormPost(t *testing.T) {
	t.Parallel()
	t.Run("code", func(t *testing.T) {
		t.Parallel()
		s := start(t, nil, nil)
		callback, err := s.production.Google.Authorize(begin(t, s.preview.Client(), "/sign-in/social", nil))
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{"code": {param(t, callback, "code")}, "state": {param(t, callback, "state")}}
		to := s.production.Client().Post(t, "/callback/google", form, betterauthtest.WithHeader("Origin", "https://accounts.google.com")).Want(t, 302).Location()
		if !strings.HasPrefix(to, completion) || param(t, to, "profile") == "" {
			t.Errorf("sent to %s", to)
		}
	})
	// Apple sends the name of a new user along with the form, and only once.
	t.Run("name from Apple", func(t *testing.T) {
		t.Parallel()
		production := idp{profile: oauth.Profile{Subject: "1", Email: "jane@example.com"}}
		s := start(t, func(c *betterauth.Config) { c.Social = []oauth.Provider{&idp{}} }, func(c *betterauth.Config) { c.Social = []oauth.Provider{&production} })
		target := begin(t, s.preview.Client(), "/sign-in/social", map[string]any{"provider": "idp"})
		form := url.Values{"code": {"c"}, "state": {param(t, target, "state")}, "user": {`{"name":{"firstName":"Jane","lastName":"Doe"},"email":"jane@example.com"}`}}
		to := s.production.Client().Post(t, "/callback/idp", form).Want(t, 302).Location()
		if h := production.hint; param(t, to, "profile") == "" || h.FirstName != "Jane" || h.LastName != "Doe" || h.Email != "jane@example.com" {
			t.Errorf("sent to %s, hint %+v", to, h)
		}
	})
}

func TestConfiguration(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]oauthproxy.Config{
		"production URL": {ProductionURL: "example.com"}, "current URL": {CurrentURL: "/preview"},
	} {
		if _, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: productionURL, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{oauthproxy.New(c)}}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
