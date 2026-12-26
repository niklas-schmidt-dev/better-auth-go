package captcha_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/captcha"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
)

type object = map[string]any

var user = betterauthtest.TestUser()

func newServer(t *testing.T, c captcha.Config, configure ...func(*betterauth.Config)) *betterauthtest.Instance {
	t.Helper()
	return betterauthtest.New(t, append([]func(*betterauth.Config){func(cfg *betterauth.Config) {
		cfg.Plugins = append(cfg.Plugins, captcha.New(c))
	}}, configure...)...)
}

// answer lets the service at host reply to every token.
func answer(srv *betterauthtest.Instance, host string, status int, body string) {
	srv.Network.Handle(host, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
}

func signIn(t *testing.T, srv *betterauthtest.Instance, token string) *betterauthtest.Reply {
	t.Helper()
	return srv.Client().Post(t, "/sign-in/email", object{"email": user.Email, "password": user.Password},
		betterauthtest.WithHeader("X-Captcha-Response", token), betterauthtest.WithHeader("X-Forwarded-For", "203.0.113.7"))
}

func trustForwardedFor(c *betterauth.Config) {
	c.Advanced.ClientIP.Headers = []string{"x-forwarded-for"}
}

var providers = []struct {
	name, host string
	provider   captcha.Provider
	form       url.Values // nil for JSON
}{
	{"turnstile", "challenges.cloudflare.com", captcha.Turnstile{Secret: "key"}, nil},
	{"recaptcha", "www.google.com", captcha.ReCaptcha{Secret: "key"}, url.Values{"secret": {"key"}, "response": {"token"}, "remoteip": {"203.0.113.7"}}},
	{"hcaptcha", "api.hcaptcha.com", captcha.HCaptcha{Secret: "key", SiteKey: "site"}, url.Values{"secret": {"key"}, "response": {"token"}, "sitekey": {"site"}, "remoteip": {"203.0.113.7"}}},
	{"captchafox", "api.captchafox.com", captcha.CaptchaFox{Secret: "key", SiteKey: "site"}, url.Values{"secret": {"key"}, "response": {"token"}, "sitekey": {"site"}, "remoteIp": {"203.0.113.7"}}},
}

func TestProviders(t *testing.T) {
	t.Parallel()
	for _, p := range providers {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, captcha.Config{Provider: p.provider}, trustForwardedFor)
			answer(srv, p.host, 200, `{"success":true,"hostname":"example.com","challenge_ts":"2022-02-28T15:14:30.096Z","error-codes":[],"extra":{"a":1}}`)
			if res := signIn(t, srv, "token").Want(t, 200).Decode[betterauth.SignInEmailResult](t); res.User == nil {
				t.Error("no user")
			}
			sent := srv.Network.Requests(p.host)
			if len(sent) != 1 || sent[0].Method != http.MethodPost {
				t.Fatalf("requests %+v", sent)
			}
			if p.form != nil {
				if got := sent[0].Form(); got.Encode() != p.form.Encode() || sent[0].Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
					t.Errorf("sent %v, want %v", got, p.form)
				}
			} else if got := string(sent[0].Body); got != `{"remoteip":"203.0.113.7","response":"token","secret":"key"}` || sent[0].Header.Get("Content-Type") != "application/json" {
				t.Errorf("sent %s", got)
			}

			r := signIn(t, srv, "").WantError(t, 400, captcha.ErrMissingResponse)
			if r.Header.Get("Content-Type") != "application/json" || string(r.Body) != `{"message":"Missing CAPTCHA response","code":"MISSING_RESPONSE"}` {
				t.Errorf("reply %s with %s", r.Body, r.Header.Get("Content-Type"))
			}
			answer(srv, p.host, 200, `{"success":false,"error-codes":["invalid-input-response"]}`)
			if r := signIn(t, srv, "token").WantError(t, 403, captcha.ErrVerificationFailed); r.Message() != "Captcha verification failed" {
				t.Errorf("reply %s", r.Body)
			}
			for name, broken := range map[string]struct {
				status int
				body   string
			}{"status": {503, `{"success":true}`}, "no JSON": {200, "<html>"}, "empty": {200, ""}} {
				answer(srv, p.host, broken.status, broken.body)
				if r := signIn(t, srv, "token").WantError(t, 500, captcha.ErrUnknown); r.Message() != "Something went wrong" {
					t.Errorf("%s: reply %s", name, r.Body)
				}
			}
		})
	}
}

// A service that does not answer must not hold up the request, nor let it
// through.
func TestTimeout(t *testing.T) {
	t.Parallel()
	hang := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	cases := map[string]captcha.Provider{
		"detection": captcha.BotID{Detect: func(ctx context.Context, _ *http.Request) (captcha.BotVerdict, error) {
			return captcha.BotVerdict{}, hang(ctx)
		}},
		"decision": captcha.BotID{
			Detect: func(context.Context, *http.Request) (captcha.BotVerdict, error) { return captcha.BotVerdict{}, nil },
			Allow: func(ctx context.Context, _ *http.Request, _ captcha.BotVerdict) (bool, error) {
				_ = hang(ctx)
				return true, nil // too late
			},
		},
	}
	hosts := map[string]string{}
	for _, p := range providers {
		cases[p.name], hosts[p.name] = p.provider, p.host
	}
	for name, provider := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				// The client of the server has a longer timeout or none.
				srv := newServer(t, captcha.Config{Provider: provider})
				if host := hosts[name]; host != "" {
					srv.Network.Handle(host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						_ = hang(r.Context())
						_, _ = w.Write([]byte(`{"success":true}`))
					}))
				}
				start := time.Now()
				signIn(t, srv, "token").WantError(t, 500, captcha.ErrUnknown)
				if took := time.Since(start); took != 10*time.Second {
					t.Errorf("took %v", took)
				}
			})
		})
	}
}

func TestBinding(t *testing.T) {
	t.Parallel()
	const google, cloudflare = "www.google.com", "challenges.cloudflare.com"
	sites := []string{"myapp.com"}
	for _, tt := range []struct {
		name     string
		provider captcha.Provider
		host     string
		reply    string
		reason   string // "" is accepted
	}{
		{"turnstile", captcha.Turnstile{Secret: "x", Action: "login", Hostnames: sites}, cloudflare, `{"success":true,"action":"login","hostname":"myapp.com"}`, ""},
		{"turnstile, other action", captcha.Turnstile{Secret: "x", Action: "login"}, cloudflare, `{"success":true,"action":"signup","hostname":"myapp.com"}`, "action_mismatch"},
		{"turnstile, no action", captcha.Turnstile{Secret: "x", Action: "login"}, cloudflare, `{"success":true}`, "action_mismatch"},
		{"turnstile, other site", captcha.Turnstile{Secret: "x", Hostnames: sites}, cloudflare, `{"success":true,"hostname":"untrusted.example"}`, "hostname_mismatch"},
		{"turnstile, no site", captcha.Turnstile{Secret: "x", Hostnames: sites}, cloudflare, `{"success":true}`, "hostname_mismatch"},
		{"recaptcha 2", captcha.ReCaptcha{Secret: "x"}, google, `{"success":true}`, ""},
		{"recaptcha 3", captcha.ReCaptcha{Secret: "x", Action: "login", Hostnames: sites}, google, `{"success":true,"score":0.5,"action":"login","hostname":"myapp.com"}`, ""},
		{"recaptcha, low score", captcha.ReCaptcha{Secret: "x"}, google, `{"success":true,"score":0.4}`, "score_too_low"},
		{"recaptcha, worst score", captcha.ReCaptcha{Secret: "x"}, google, `{"success":true,"score":0}`, "score_too_low"},
		{"recaptcha, own limit", captcha.ReCaptcha{Secret: "x", MinScore: 0.9}, google, `{"success":true,"score":0.8}`, "score_too_low"},
		{"recaptcha, no limit", captcha.ReCaptcha{Secret: "x", MinScore: -1}, google, `{"success":true,"score":0}`, ""},
		{"recaptcha, other action", captcha.ReCaptcha{Secret: "x", Action: "login"}, google, `{"success":true,"score":0.9,"action":"signup"}`, "action_mismatch"},
		{"recaptcha, other site", captcha.ReCaptcha{Secret: "x", Hostnames: sites}, google, `{"success":true,"hostname":"untrusted.example"}`, "hostname_mismatch"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var log bytes.Buffer
			srv := newServer(t, captcha.Config{Provider: tt.provider}, func(c *betterauth.Config) {
				c.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))
			})
			answer(srv, tt.host, 200, tt.reply)
			r := signIn(t, srv, "token")
			if tt.reason == "" {
				r.Want(t, 200)
				return
			}
			r.WantError(t, 403, captcha.ErrVerificationFailed)
			if !strings.Contains(log.String(), "reason="+tt.reason) {
				t.Errorf("log %s, want the reason %s", &log, tt.reason)
			}
		})
	}
}

func TestLog(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	srv := newServer(t, captcha.Config{Provider: captcha.Turnstile{Secret: "the-secret-key"}}, func(c *betterauth.Config) {
		c.Logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))
	})
	answer(srv, "challenges.cloudflare.com", 200, `{"success":false,"error-codes":["invalid-input-response"],"hostname":"example.com","action":"login","cdata":"private-custom-data","metadata":{"ephemeral_id":"private-device-id"}}`)
	signIn(t, srv, "the-token").Want(t, 403)
	var entry object
	if err := json.Unmarshal(log.Bytes(), &entry); err != nil {
		t.Fatalf("log %s: %v", &log, err)
	}
	if entry["level"] != "WARN" || entry["provider"] != "cloudflare-turnstile" || entry["reason"] != "siteverify_rejected" || entry["hostname"] != "example.com" || entry["action"] != "login" || entry["errorCodes"].([]any)[0] != "invalid-input-response" {
		t.Errorf("entry %v", entry)
	}
	answer(srv, "challenges.cloudflare.com", 500, "")
	signIn(t, srv, "the-token").Want(t, 500)
	for _, private := range []string{"private-custom-data", "private-device-id", "the-secret-key", "the-token"} {
		if strings.Contains(log.String(), private) {
			t.Errorf("the log contains %q", private)
		}
	}
}

func TestPaths(t *testing.T) {
	t.Parallel()
	mounted := func(c *betterauth.Config) { c.BaseURL = "http://localhost:3000/custom/auth" }
	slashes := func(c *betterauth.Config) { mounted(c); c.Advanced.IgnoreTrailingSlash = true }
	fallback := func(c *betterauth.Config) {
		c.BaseURL = ""
		c.DynamicBaseURL = &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"app.example.com"}, Fallback: "http://localhost:3000/custom/auth"}
	}
	const root = "http://localhost:3000"
	for _, tt := range []struct {
		name      string
		paths     []string
		configure func(*betterauth.Config)
		url       string
		protected bool
		status    int // of an unprotected request
	}{
		{name: "sign in", url: "/api/auth/sign-in/email", protected: true},
		{name: "sign up", url: "/api/auth/sign-up/email", protected: true},
		{name: "password reset", url: "/api/auth/request-password-reset", protected: true},
		{name: "another endpoint", url: "/api/auth/sign-out", status: 200},
		{name: "replaced defaults", paths: []string{"/sign-up/email"}, url: "/api/auth/sign-in/email", status: 200},
		{name: "trailing slash", url: "/api/auth/sign-in/email/", protected: true},
		{name: "part of a path", paths: []string{"/sign-in"}, url: "/api/auth/sign-in/email", status: 200},
		{name: "below a protected path", url: "/api/auth/sign-in/email/extra", status: 404},
		{name: "two slashes", url: "/api/auth/sign-in//email", status: 404},
		{name: "mounted elsewhere", configure: mounted, url: "/custom/auth/sign-in/email", protected: true},
		{name: "mounted elsewhere, two slashes", configure: mounted, url: "/custom/auth/sign-in//email", status: 404},
		{name: "mounted elsewhere, wildcard", paths: []string{"/sign-in/*"}, configure: mounted, url: "/custom/auth/sign-in/email", protected: true},
		{name: "mounted elsewhere, trailing slash", configure: slashes, url: "/custom/auth/sign-in/email/", protected: true},
		{name: "dot segment", configure: mounted, url: "/custom/auth/./sign-in/email", protected: true},
		{name: "parent segment", configure: mounted, url: "/custom/auth/x/../sign-in/email", protected: true},
		{name: "fallback of a dynamic URL", configure: fallback, url: "/custom/auth/sign-in/email", protected: true},
		{name: "similar mount", paths: []string{"/x/**"}, url: "/api/authx/sign-in/email", status: 404},
		{name: "one segment", paths: []string{"/sign-in/*"}, url: "/api/auth/sign-in/email-otp", protected: true},
		{name: "one segment does not match two", paths: []string{"/sign-in/*"}, url: "/api/auth/sign-in/social/google", status: 404},
		{name: "any segments", paths: []string{"/sign-in/**"}, url: "/api/auth/sign-in/social/google", protected: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.Options{DisableTestUser: tt.configure != nil}.New(t, func(c *betterauth.Config) {
				c.Plugins = append(c.Plugins, captcha.New(captcha.Config{Provider: captcha.Turnstile{Secret: "x"}, Paths: tt.paths}))
			}, tt.configure)
			address, host := root, "localhost:3000"
			if srv.Config().DynamicBaseURL != nil {
				address = "http://app.example.com" // where the client believes the server to be
			}
			r := srv.Client().Post(t, address+tt.url, object{"email": user.Email, "password": user.Password}, betterauthtest.WithHeader("Host", host))
			if tt.protected {
				r.WantError(t, 400, captcha.ErrMissingResponse)
			} else {
				r.Want(t, tt.status)
			}
			if n := len(srv.Network.Requests("")); n != 0 {
				t.Errorf("%d requests were sent", n)
			}
		})
	}
}

func TestEmailOTP(t *testing.T) {
	t.Parallel()
	for _, protected := range []bool{false, true} {
		var codes betterauthtest.Recorder[emailotp.Mail]
		c := captcha.Config{Provider: captcha.Turnstile{Secret: "x"}}
		if protected {
			c.Paths = []string{"/sign-in/email-otp"}
		}
		srv := newServer(t, c, func(c *betterauth.Config) {
			c.Plugins = append(c.Plugins, emailotp.New(emailotp.Config{Send: codes.Record}))
		})
		browser := srv.Client()
		browser.Post(t, "/email-otp/send-verification-otp", object{"email": user.Email, "type": "sign-in"}).Want(t, 200)
		r := browser.Post(t, "/sign-in/email-otp", object{"email": user.Email, "otp": codes.Last(t).Code})
		if protected {
			r.WantError(t, 400, captcha.ErrMissingResponse)
		} else if r.Want(t, 200); browser.Cookie("better-auth.session_token") == "" {
			t.Error("not signed in")
		}
	}
}

func TestRateLimitComesFirst(t *testing.T) {
	t.Parallel()
	srv := newServer(t, captcha.Config{Provider: captcha.Turnstile{Secret: "x"}}, func(c *betterauth.Config) {
		c.RateLimit = betterauth.RateLimitConfig{Enabled: betterauth.On, Rules: map[string]betterauth.RateLimitRule{"/sign-in/email": {Window: 10 * time.Second, Max: 1}}}
	}, trustForwardedFor)
	answer(srv, "challenges.cloudflare.com", 200, `{"success":false}`)
	signIn(t, srv, "token").Want(t, 403)
	signIn(t, srv, "token").Want(t, 429)
	if n := len(srv.Network.Requests("challenges.cloudflare.com")); n != 1 {
		t.Errorf("%d tokens were checked", n)
	}
}

func TestBotID(t *testing.T) {
	t.Parallel()
	helper := captcha.BotVerdict{IsBot: true, IsVerifiedBot: true, Name: "trusted-agent"}
	detect := func(v captcha.BotVerdict, err error) func(context.Context, *http.Request) (captcha.BotVerdict, error) {
		return func(context.Context, *http.Request) (captcha.BotVerdict, error) { return v, err }
	}
	for _, tt := range []struct {
		name     string
		provider captcha.BotID
		status   int
	}{
		{"human", captcha.BotID{Detect: detect(captcha.BotVerdict{}, nil)}, 200},
		{"bot", captcha.BotID{Detect: detect(captcha.BotVerdict{IsBot: true}, nil)}, 403},
		{"verified bot", captcha.BotID{Detect: detect(helper, nil)}, 403},
		{"allowed bot", captcha.BotID{Detect: detect(helper, nil), Allow: func(_ context.Context, _ *http.Request, v captcha.BotVerdict) (bool, error) {
			return v.IsVerifiedBot && v.Name == "trusted-agent", nil
		}}, 200},
		{"refused human", captcha.BotID{Detect: detect(captcha.BotVerdict{}, nil), Allow: func(context.Context, *http.Request, captcha.BotVerdict) (bool, error) { return false, nil }}, 403},
		{"failed detection", captcha.BotID{Detect: detect(captcha.BotVerdict{}, errors.New("private failure"))}, 500},
		{"failed decision", captcha.BotID{Detect: detect(captcha.BotVerdict{}, nil), Allow: func(context.Context, *http.Request, captcha.BotVerdict) (bool, error) {
			return true, errors.New("private failure")
		}}, 500},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			inner := tt.provider.Detect
			tt.provider.Detect = func(ctx context.Context, r *http.Request) (captcha.BotVerdict, error) {
				calls++
				if r.Method != http.MethodPost {
					t.Errorf("method %s", r.Method)
				}
				return inner(ctx, r)
			}
			srv := newServer(t, captcha.Config{Provider: tt.provider})
			c := srv.Client()
			c.Get(t, "/ok").Want(t, 200)
			if calls != 0 {
				t.Error("an unprotected path was checked")
			}
			for _, path := range []string{"/sign-up/email", "/sign-in/email", "/request-password-reset"} {
				r := c.Post(t, path, object{"email": user.Email, "password": user.Password})
				if path == "/sign-in/email" || tt.status != 200 {
					r.Want(t, tt.status)
				}
				if tt.status == 500 && (r.Code() != "UNKNOWN_ERROR" || r.Message() != "Something went wrong") || strings.Contains(string(r.Body), "private") {
					t.Errorf("reply %s", r.Body)
				}
			}
			if calls != 3 {
				t.Errorf("%d checks", calls)
			}
		})
	}
}

// Provider is open for other services.
type puzzle struct{}

func (puzzle) Check(_ context.Context, a *captcha.Attempt) error {
	switch a.Token {
	case "":
		return captcha.ErrMissingResponse
	case "42":
		return nil
	}
	return captcha.Rejected("wrong_answer")
}

func TestOwnProvider(t *testing.T) {
	t.Parallel()
	srv := newServer(t, captcha.Config{Provider: puzzle{}})
	signIn(t, srv, "").Want(t, 400)
	signIn(t, srv, "41").Want(t, 403)
	signIn(t, srv, "42").Want(t, 200)
}

func TestInvalidConfig(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]captcha.Config{
		"no provider": {}, "no detection": {Provider: captcha.BotID{}}, "turnstile without a secret": {Provider: captcha.Turnstile{}},
		"recaptcha without a secret": {Provider: captcha.ReCaptcha{}}, "hcaptcha without a secret": {Provider: captcha.HCaptcha{}},
		"captchafox without a secret": {Provider: captcha.CaptchaFox{}},
	} {
		if _, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{captcha.New(c)}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
