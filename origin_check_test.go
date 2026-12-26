package betterauth_test

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// originEndpoints adds POST /act, a POST /enter that signs in and a GET /go that
// checks its redirect target.
var originEndpoints = pipeWith(func(reg *betterauth.Registry) {
	type target struct {
		To string `query:"to" check:"optional"`
	}
	done := func(context.Context, *betterauth.Request, *betterauth.None) (string, error) { return "done", nil }
	reg.Endpoint(
		betterauth.NewEndpoint(betterauth.Spec{Name: "act", Methods: []string{"POST"}, Path: "/act"}, done),
		betterauth.NewEndpoint(betterauth.Spec{Name: "enter", Methods: []string{"POST"}, Path: "/enter", Use: []betterauth.Middleware{betterauth.CheckFormOrigin}}, done),
		betterauth.NewEndpoint(betterauth.Spec{Name: "exemptEnter", Methods: []string{"POST"}, Path: "/public/enter", Use: []betterauth.Middleware{betterauth.CheckFormOrigin}}, done),
		betterauth.NewEndpoint(betterauth.Spec{Name: "publicData", Methods: []string{"POST"}, Path: "/public/database"}, done),
		betterauth.NewEndpoint(betterauth.Spec{Name: "go", Methods: []string{"GET"}, Path: "/go", Use: []betterauth.Middleware{
			betterauth.CheckRedirects(func(r *betterauth.Request) []string { return []string{"", r.Input().(*target).To} }),
		}}, func(_ context.Context, _ *betterauth.Request, in *target) (string, error) { return in.To, nil }),
	)
})

func originServer(t *testing.T, configure ...func(*betterauth.Config)) *betterauthtest.Instance {
	return pipeNoUser.New(t, append([]func(*betterauth.Config){originEndpoints, func(c *betterauth.Config) {
		c.TrustedOrigins = []string{"", "https://trusted.com", "*.my-site.com", "https://*.preview.example.com", "myapp://"}
	}}, configure...)...)
}

// originHeaders sends exactly these headers of a browser. Names and values
// alternate.
func originHeaders(pairs ...string) betterauthtest.RequestOption {
	return func(r *http.Request) {
		for _, name := range []string{"Origin", "Referer", "Cookie", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest"} {
			r.Header.Del(name)
		}
		for i := 0; i < len(pairs); i += 2 {
			r.Header.Set(pairs[i], pairs[i+1])
		}
	}
}

func TestOriginCheck(t *testing.T) {
	t.Parallel()
	srv := originServer(t)
	const ok = ""
	invalid, missing, blocked := betterauth.ErrInvalidOrigin.Code, betterauth.ErrMissingOrNullOrigin.Code, betterauth.ErrCrossSiteNavigationLoginBlocked.Code
	navigate := []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"}
	for _, tc := range []struct {
		name       string
		headers    []string
		act, enter string // expected error codes
	}{
		{"no browser", nil, ok, ok},
		{"own origin", []string{"Cookie", "a=b", "Origin", "http://localhost:3000"}, ok, ok},
		{"trusted origin", []string{"Cookie", "a=b", "Origin", "https://trusted.com"}, ok, ok},
		{"host wildcard", []string{"Cookie", "a=b", "Origin", "http://x.my-site.com"}, ok, ok},
		{"origin wildcard", []string{"Cookie", "a=b", "Origin", "https://pr-1.preview.example.com"}, ok, ok},
		{"app", []string{"Cookie", "a=b", "Origin", "myapp://home"}, ok, ok},
		{"foreign origin", []string{"Cookie", "a=b", "Origin", "https://evil.com"}, invalid, invalid},
		{"no scheme", []string{"Cookie", "a=b", "Origin", "trusted.com"}, invalid, invalid},
		{"suffix", []string{"Cookie", "a=b", "Origin", "https://trusted.com.evil.com"}, invalid, invalid},
		{"subdomain", []string{"Cookie", "a=b", "Origin", "https://sub.trusted.com"}, invalid, invalid},
		{"other port", []string{"Cookie", "a=b", "Origin", "https://trusted.com:8443"}, invalid, invalid},
		{"path as origin", []string{"Cookie", "a=b", "Origin", "/"}, invalid, invalid},
		{"no origin", []string{"Cookie", "a=b"}, missing, missing},
		{"empty cookie header", []string{"Cookie", ""}, missing, missing},
		{"null origin", []string{"Cookie", "a=b", "Origin", "null"}, missing, missing},
		{"null origin of the own site", []string{"Cookie", "a=b", "Origin", "null", "Sec-Fetch-Site", "same-origin"}, ok, ok},
		{"null origin of another site", []string{"Cookie", "a=b", "Origin", "null", "Sec-Fetch-Site", "cross-site"}, missing, missing},
		{"trusted referer", []string{"Cookie", "a=b", "Referer", "https://trusted.com/page?x=1"}, ok, ok},
		{"foreign referer", []string{"Cookie", "a=b", "Referer", "https://evil.com/https://trusted.com"}, invalid, invalid},

		// Without cookies only signing in needs protection.
		{"foreign origin without cookies", []string{"Origin", "https://evil.com"}, ok, invalid},
		{"foreign referer without cookies", []string{"Referer", "https://evil.com/"}, ok, invalid},
		{"trusted origin without cookies", []string{"Origin", "https://trusted.com"}, ok, ok},
		{"navigation from a foreign site", append([]string{"Origin", "https://evil.com"}, navigate...), ok, blocked},
		{"navigation from a foreign site claiming a trusted origin", append([]string{"Origin", "https://trusted.com"}, navigate...), ok, blocked},
		{"the same with cookies", append([]string{"Cookie", "a=b", "Origin", "https://trusted.com"}, navigate...), ok, ok},
		{"navigation within the site", []string{"Origin", "http://localhost:3000", "Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "navigate"}, ok, ok},
		{"navigation from a subdomain", []string{"Origin", "https://trusted.com", "Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "navigate"}, ok, ok},
		{"fetch", []string{"Origin", "http://localhost:3000", "Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty"}, ok, ok},
		{"fetch without origin", []string{"Sec-Fetch-Mode", "cors"}, ok, missing},
	} {
		for path, want := range map[string]string{"/act": tc.act, "/enter": tc.enter} {
			r := srv.Client().Post(t, path, nil, originHeaders(tc.headers...))
			if r.Code() != want || (r.Status == 200) != (want == "") || want != "" && r.Status != 403 {
				t.Errorf("%s, %s: %d %s, want %q", tc.name, path, r.Status, r.Body, want)
			}
		}
	}
	// Reading is always allowed; the browser protects the response.
	srv.Client().Get(t, "/ok", originHeaders("Cookie", "a=b", "Origin", "https://evil.com")).Want(t, 200)
}

func TestNullOriginBehindProxy(t *testing.T) {
	t.Parallel()
	srv := originServer(t, func(c *betterauth.Config) { c.BaseURL = "https://auth.example.com" })
	headers := originHeaders("Cookie", "a=b", "Origin", "null", "Sec-Fetch-Site", "same-origin")
	// The proxy ends TLS, so the server is asked over HTTP.
	srv.Client().Post(t, "/act", nil, headers, func(r *http.Request) { r.TLS = nil }).Want(t, 200)
	srv.Client().Post(t, "/act", nil, headers, betterauthtest.WithHeader("Host", "evil.com")).WantError(t, 403, betterauth.ErrInvalidOrigin)
}

func TestRedirectTargets(t *testing.T) {
	t.Parallel()
	var log pipeLog
	srv := originServer(t, func(c *betterauth.Config) { c.Logger = log.logger() })
	for target, trusted := range map[string]bool{
		"/": true, "/a?b=c#d": true, "https://trusted.com/x": true, "http://localhost:3000/x": true, "https://a.my-site.com/": true, "myapp://x": true,
		"https://evil.com": false, "//evil.com": false, `/\evil.com`: false, "/%2fevil.com": false, "javascript:alert(1)": false,
		"https://trusted.com@evil.com": false, "path": false, "https://trusted.com.evil.com": false, "/\tx": false,
	} {
		for field, want := range map[string]*betterauth.Error{
			"callbackURL": betterauth.ErrInvalidCallbackURL, "redirectTo": betterauth.ErrInvalidRedirectURL,
			"errorCallbackURL": betterauth.ErrInvalidErrorCallbackURL, "newUserCallbackURL": betterauth.ErrInvalidNewUserCallbackURL,
		} {
			r := srv.Client().Post(t, "/act", map[string]any{field: target})
			if trusted {
				r.Want(t, 200)
			} else {
				r.WantError(t, 403, want)
			}
		}
		r := srv.Client().Do(t, "GET", "/go", nil, func(r *http.Request) {
			q := r.URL.Query()
			q.Set("to", target)
			r.URL.RawQuery = q.Encode()
		})
		if trusted {
			r.Want(t, 200)
		} else {
			r.WantError(t, 403, betterauth.ErrInvalidCallbackURL)
		}
	}
	srv.Client().Post(t, "/act?callbackURL=https%3A%2F%2Fevil.com", nil).WantError(t, 403, betterauth.ErrInvalidCallbackURL)
	srv.Client().Post(t, "/act?callbackURL=https%3A%2F%2Fevil.com", map[string]any{"callbackURL": "/"}).Want(t, 200)
	srv.Client().Post(t, "/act?callbackURL=%2Fa", map[string]any{"callbackURL": ""}).Want(t, 200)

	for _, body := range []any{map[string]any{"callbackURL": map[string]any{"a": 1}}, map[string]any{"callbackURL": []string{"/"}}, map[string]any{"callbackURL": 7}, map[string]any{"callbackURL": true}} {
		if r := srv.Client().Post(t, "/act", body).Want(t, 400); r.Message() != "Invalid callbackURL: expected a string" || r.Code() != "" {
			t.Errorf("%v: %s", body, r.Body)
		}
	}
	srv.Client().Post(t, "/act?callbackURL=/a&callbackURL=/b", nil).Want(t, 400)
	for _, body := range []any{map[string]any{"callbackURL": nil, "redirectTo": 0, "errorCallbackURL": false, "newUserCallbackURL": ""}, []string{"x"}, "x"} {
		srv.Client().Post(t, "/act", body).Want(t, 200)
	}

	srv.Client().Post(t, "/act", map[string]any{"callbackURL": "https://evil.com/reset?token=hunter2"}).Want(t, 403)
	srv.Client().Post(t, "/act", map[string]any{"callbackURL": "other-app://reset?token=hunter2"}).Want(t, 403)
	if got := log.String(); strings.Contains(got, "hunter2") || !strings.Contains(got, "value=https://evil.com") {
		t.Error("log:", got)
	}
}

func TestOriginCheckOptions(t *testing.T) {
	t.Parallel()
	foreign := originHeaders("Cookie", "a=b", "Origin", "https://evil.com")
	navigation := originHeaders("Origin", "https://evil.com", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate")
	redirect := map[string]any{"callbackURL": "https://evil.com"}
	t.Run("DisableCSRFCheck", func(t *testing.T) {
		t.Parallel()
		srv := originServer(t, func(c *betterauth.Config) { c.Advanced.DisableCSRFCheck = true })
		srv.Client().Post(t, "/act", nil, foreign).Want(t, 200)
		srv.Client().Post(t, "/enter", nil, navigation).Want(t, 200)
		srv.Client().Post(t, "/act", redirect, foreign).WantError(t, 403, betterauth.ErrInvalidCallbackURL)
	})
	t.Run("DisableOriginCheck", func(t *testing.T) {
		t.Parallel()
		var log pipeLog
		srv := originServer(t, func(c *betterauth.Config) { c.Advanced.DisableOriginCheck, c.Logger = true, log.logger() })
		srv.Client().Post(t, "/act", redirect, foreign).Want(t, 200)
		srv.Client().Post(t, "/enter", redirect, navigation).Want(t, 200)
		srv.Client().Get(t, "/go?to=https://evil.com").Want(t, 200)
		if got := log.String(); strings.Count(got, "DisableOriginCheck") != 1 {
			t.Error(got)
		}
	})
	t.Run("OriginCheckExempt", func(t *testing.T) {
		t.Parallel()
		srv := originServer(t, func(c *betterauth.Config) { c.Advanced.OriginCheckExempt = []string{"/act", "/public/data/**"} },
			func(c *betterauth.Config) {
				c.Plugins = append(c.Plugins, &pipePlugin{"exempt", func(reg *betterauth.Registry) {
					a := &reg.Config().Advanced
					a.OriginCheckExempt = append(a.OriginCheckExempt, "/public/enter")
				}})
			})
		srv.Client().Post(t, "/act", redirect, foreign).Want(t, 200)
		srv.Client().Post(t, "/public/enter", redirect, foreign).Want(t, 200)
		srv.Client().Post(t, "/public/enter", nil, navigation).WantError(t, 403, betterauth.ErrCrossSiteNavigationLoginBlocked)
		// It only shares a prefix with an exempt path.
		srv.Client().Post(t, "/public/database", nil, foreign).WantError(t, 403, betterauth.ErrInvalidOrigin)
		srv.Client().Post(t, "/public/database", redirect).WantError(t, 403, betterauth.ErrInvalidCallbackURL)
	})
}

func TestTrustedOriginSources(t *testing.T) {
	t.Setenv("BETTER_AUTH_TRUSTED_ORIGINS", "https://env.example.com, https://env2.example.com")
	calls := 0
	srv := originServer(t, func(c *betterauth.Config) {
		c.TrustedOriginsFunc = func(ctx context.Context) ([]string, error) {
			r, _ := betterauth.RequestFrom(ctx)
			if r.HTTP == nil {
				calls++
				return nil, nil
			}
			return []string{"https://dynamic.example.com", r.Header.Get("X-Custom-Origin"), ""}, nil
		}
		c.Plugins = append(c.Plugins, &pipePlugin{"static", func(reg *betterauth.Registry) {
			reg.Config().TrustedOrigins = append(reg.Config().TrustedOrigins, "https://plugin.example.com")
		}}, &pipePlugin{"dynamic", func(reg *betterauth.Registry) {
			reg.TrustedOrigins(func(ctx context.Context) ([]string, error) {
				return []string{"https://plugin-dynamic.example.com"}, nil
			})
		}})
	})
	for origin, want := range map[string]int{
		"https://trusted.com": 200, "https://env.example.com": 200, "https://env2.example.com": 200, "https://dynamic.example.com": 200,
		"https://plugin.example.com": 200, "https://plugin-dynamic.example.com": 200, "https://custom.example.com": 200, "https://evil.example.com": 403,
	} {
		srv.Client().Post(t, "/act", nil, originHeaders("Cookie", "a=b", "Origin", origin, "X-Custom-Origin", "https://custom.example.com")).Want(t, want)
	}
	if _, err := srv.API.OK.Call(t.Context(), betterauth.None{}); err != nil || calls != 1 {
		t.Error("the function must also work without a request", err, calls)
	}
}

func TestOriginWithoutBaseURL(t *testing.T) {
	t.Parallel()
	srv := originServer(t, func(c *betterauth.Config) { c.BaseURL = "" })
	c := betterauthtest.NewClient(srv.Auth, "http://localhost:3000/api/auth", nil)
	for origin, want := range map[string]int{"http://localhost:3000": 200, "https://trusted.com": 200, "https://evil.com": 403} {
		c.Post(t, "/act", map[string]any{"callbackURL": origin + "/x"}, originHeaders("Cookie", "a=b", "Origin", origin)).Want(t, want)
	}
	// The host of one request is not trusted by the next one.
	other := betterauthtest.NewClient(srv.Auth, "http://other.example/api/auth", nil)
	other.Post(t, "/act", nil).Want(t, 200)
	c.Post(t, "/act", nil, originHeaders("Cookie", "a=b", "Origin", "http://other.example")).Want(t, 403)
}

// TestTrustsTarget covers where the server itself may send requests.
func TestTrustsTarget(t *testing.T) {
	t.Parallel()
	const own = "http://auth.internal:3000"
	for base, wantOwn := range map[string]bool{"": false, own: true} {
		srv := originServer(t, func(c *betterauth.Config) {
			c.BaseURL = base
			c.TrustedOriginsFunc = func(context.Context) ([]string, error) { return []string{"https://idp.internal"}, nil }
			c.Hooks.After = func(_ context.Context, r *betterauth.Request) error {
				got := map[string]bool{}
				for _, u := range []string{own + "/x", "https://trusted.com/x", "https://idp.internal/x", "https://evil.com/x"} {
					got[u] = r.TrustsTarget(u)
				}
				if !r.TrustsURL(own + "/x") {
					t.Error("the own origin is not trusted")
				}
				r.SetResult(got)
				return nil
			}
		})
		got := betterauthtest.NewClient(srv.Auth, own+"/api/auth", nil).Post(t, "/act", nil).Want(t, 200).Decode[map[string]bool](t)
		want := map[string]bool{own + "/x": wantOwn, "https://trusted.com/x": true, "https://idp.internal/x": true, "https://evil.com/x": false}
		if !maps.Equal(got, want) {
			t.Errorf("base URL %q: got %v, want %v", base, got, want)
		}
	}
}

func TestTrustsProvider(t *testing.T) {
	t.Parallel()
	var hosts betterauthtest.Recorder[string]
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Account.Linking.TrustedProviders = []string{"google", ""}
		c.Account.Linking.TrustedProvidersFunc = func(ctx context.Context) ([]string, error) {
			r, _ := betterauth.RequestFrom(ctx)
			if r.HTTP == nil {
				return nil, nil
			}
			return []string{r.Header.Get("X-Provider")}, hosts.Record(ctx, r.HTTP.Host)
		}
		c.Hooks.After = func(ctx context.Context, r *betterauth.Request) error {
			got := map[string]bool{}
			for _, id := range []string{"google", "github", "okta"} {
				ok, err := r.OAuth().TrustsProvider(ctx, id)
				if err != nil {
					return err
				}
				got[id] = ok
			}
			r.SetResult(got)
			return nil
		}
	})
	if r := srv.Client().Get(t, "/ok", betterauthtest.WithHeader("X-Provider", "okta")); string(r.Body) != `{"github":false,"google":true,"okta":true}` {
		t.Errorf("%s", r.Body)
	}
	if got := hosts.All(); len(got) != 2 || got[0] != "localhost:3000" {
		t.Error(got)
	}
	if res, err := srv.CallByName(t.Context(), "ok", betterauth.RawCall{}); err != nil || string(res.Body) != `{"github":false,"google":true,"okta":false}` {
		t.Error(res, err)
	}
}

func TestCORS(t *testing.T) {
	t.Parallel()
	srv := originServer(t)
	reached := 0
	h := srv.CORS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reached++; r.URL.Path == "/api/other" {
			w.Header().Add("Vary", "Accept")
			_, _ = w.Write([]byte("app"))
			return
		}
		srv.ServeHTTP(w, r)
	}))
	c := betterauthtest.NewClient(h, srv.BaseURL, nil)
	preflight := func(origin string) *betterauthtest.Reply {
		return c.Do(t, "OPTIONS", "/act", nil, originHeaders("Origin", origin, "Access-Control-Request-Method", "POST", "Access-Control-Request-Headers", "content-type,x-captcha-response"))
	}
	r := preflight("https://trusted.com").Want(t, 204)
	for name, want := range map[string]string{
		"Access-Control-Allow-Origin": "https://trusted.com", "Access-Control-Allow-Credentials": "true", "Access-Control-Allow-Methods": "POST",
		"Access-Control-Allow-Headers": "content-type,x-captcha-response", "Access-Control-Max-Age": "600", "Access-Control-Expose-Headers": "",
	} {
		if got := r.Header.Get(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if got := strings.Join(r.Header["Vary"], ", "); got != "Origin, Access-Control-Request-Method, Access-Control-Request-Headers" {
		t.Errorf("Vary: %q", got)
	}
	for _, origin := range []string{"https://evil.com", "null", "/", "https://trusted.com.evil.com"} {
		if r := preflight(origin).Want(t, 403); r.Header.Get("Access-Control-Allow-Origin") != "" || r.Header.Get("Vary") == "" {
			t.Error(r.Header)
		}
	}
	if reached != 0 {
		t.Error("a preflight request reached the handler")
	}

	r = c.Post(t, "/act", nil, originHeaders("Cookie", "a=b", "Origin", "https://trusted.com")).Want(t, 200)
	if r.Header.Get("Access-Control-Allow-Origin") != "https://trusted.com" || r.Header.Get("Access-Control-Expose-Headers") != "X-Retry-After" {
		t.Error(r.Header)
	}
	r = c.Get(t, "http://localhost:3000/api/other", originHeaders("Origin", "https://evil.com")).Want(t, 200)
	if r.Header.Get("Access-Control-Allow-Origin") != "" || len(r.Header["Vary"]) != 2 {
		t.Error(r.Header)
	}
	// An OPTIONS request without the preflight headers is an ordinary one.
	c.Do(t, "OPTIONS", "/act", nil, originHeaders("Origin", "https://trusted.com")).Want(t, 404)
	if r := c.Get(t, "/ok", originHeaders()).Want(t, 200); r.Header.Get("Access-Control-Allow-Origin") != "" || r.Header.Get("Vary") != "Origin" {
		t.Error(r.Header)
	}
}

// The endpoints that sign in without a session have the check.
func TestSignUpForms(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	evil := originHeaders("Origin", "https://evil.com", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document")
	user := map[string]any{"name": "a", "email": "a@example.com", "password": "password123"}
	for _, path := range []string{"/sign-up/email", "/sign-in/email"} {
		srv.Client().Post(t, path, user, evil).WantError(t, 403, betterauth.ErrCrossSiteNavigationLoginBlocked)
		srv.Client().Post(t, path, url.Values{"name": {"a"}, "email": {"a@example.com"}, "password": {"password123"}}, evil).WantError(t, 403, betterauth.ErrCrossSiteNavigationLoginBlocked)
		srv.Client().Post(t, path, user, originHeaders("Origin", "https://evil.com")).WantError(t, 403, betterauth.ErrInvalidOrigin)
	}
	c := srv.Client()
	c.SetCookie("better-auth.session_token", "expired")
	c.Post(t, "/sign-up/email", user, betterauthtest.WithHeader("Sec-Fetch-Site", "cross-site"), betterauthtest.WithHeader("Sec-Fetch-Mode", "navigate")).Want(t, 200)
}

// TestOriginPathWarning compares the warning about a path in a trusted origin with
// what the entry matches.
func TestOriginPathWarning(t *testing.T) {
	t.Parallel()
	const never, ignored = "so it never matches", "so it trusts the whole origin"
	for entry, want := range map[string]string{
		"https://a.com": "", "https://*.a.com": "", "https://**": "", "myapp://host/cb": "",
		"https://a.com/": never, "https://a.com/app": never, "https://a.com/*": never, "https://*.a.com/": never, "https://*.a.com/app/**": never, "https://a.com/**/app": never, "https://**/": never,
		"https://a.com/**": ignored, "https://a.com/**/**": ignored, "https://*.a.com/**": ignored, "https://**/a.com": ignored, "https://**/*": ignored,
	} {
		var log pipeLog
		pipeNoUser.New(t, func(c *betterauth.Config) { c.TrustedOrigins, c.Logger = []string{entry}, log.logger() })
		got := log.String()
		if strings.Contains(got, "has a path") != (want != "") || !strings.Contains(got, want) {
			t.Errorf("%s: %s", entry, got)
		}
		origins := netx.ParseOrigins(entry)
		if trusts := origins.Trusts("https://a.com/x") || origins.Trusts("https://b.a.com/x") || origins.Trusts("myapp://host/cb"); trusts != (want != never) {
			t.Errorf("%s matches: %t", entry, trusts)
		}
	}
}
