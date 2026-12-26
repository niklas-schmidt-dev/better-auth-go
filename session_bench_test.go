package betterauth_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
)

func quiet(c *betterauth.Config) { c.Logger = slog.New(slog.DiscardHandler) }

// BenchmarkSession measures what a request to the application costs.
func BenchmarkSession(b *testing.B) {
	run := func(b *testing.B, srv *betterauthtest.Instance) {
		b.Helper()
		req := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/", nil)
		req.Header.Set("Cookie", srv.SignIn(b).Header().Get("Cookie"))
		b.ReportAllocs()
		for b.Loop() {
			if s, err := srv.Session(req); s == nil || err != nil {
				b.Fatal(s, err)
			}
		}
	}
	for _, m := range cacheModes[:3] {
		b.Run("cache="+m.name, func(b *testing.B) {
			run(b, betterauthtest.New(b, quiet, func(c *betterauth.Config) {
				c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, Strategy: m.strategy}
			}))
		})
	}
	for _, name := range []string{"sqlite", "memory"} {
		b.Run("store="+name, func(b *testing.B) {
			run(b, betterauthtest.Options{Database: betterauthtest.Database(name)}.New(b, quiet))
		})
	}
	b.Run("store=secondary", func(b *testing.B) {
		run(b, betterauthtest.New(b, quiet, func(c *betterauth.Config) { c.SecondaryStorage = newSessionKV() }))
	})
}

// BenchmarkGetSession measures the endpoint, with the whole pipeline.
func BenchmarkGetSession(b *testing.B) {
	for name, configure := range map[string]func(*betterauth.Config){
		"cache":  func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true },
		"sqlite": func(*betterauth.Config) {},
	} {
		b.Run(name, func(b *testing.B) {
			srv := betterauthtest.New(b, quiet, configure)
			req := httptest.NewRequestWithContext(b.Context(), http.MethodGet, betterauthtest.BaseURL+"/api/auth/get-session", nil)
			req.Header.Set("Cookie", srv.SignIn(b).Header().Get("Cookie"))
			b.ReportAllocs()
			for b.Loop() {
				w := httptest.NewRecorder()
				srv.ServeHTTP(w, req)
				if w.Code != http.StatusOK || w.Body.Len() < 100 {
					b.Fatal(w.Code, w.Body)
				}
			}
		})
	}
}
