package alloctest_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/alloctest"
)

// TestSessionAllocations guards what every request to an application costs. The
// limits leave room for about a tenth more. Raise one if a feature is worth it.
func TestSessionAllocations(t *testing.T) {
	quiet := func(c *betterauth.Config) { c.Logger = slog.New(slog.DiscardHandler) }
	cache := func(strategy betterauth.CacheStrategy) func(t *testing.T) *betterauthtest.Instance {
		return func(t *testing.T) *betterauthtest.Instance {
			return betterauthtest.New(t, quiet, func(c *betterauth.Config) {
				c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, Strategy: strategy}
			})
		}
	}
	for _, tt := range []struct {
		name  string
		limit float64
		srv   func(t *testing.T) *betterauthtest.Instance
	}{
		{"cookie cache", 14, cache(betterauth.CacheCompact)},
		{"cookie cache, JWT", 19, cache(betterauth.CacheJWT)},
		{"cookie cache, JWE", 29, cache(betterauth.CacheJWE)},
		{"memory", 28, func(t *testing.T) *betterauthtest.Instance {
			return betterauthtest.Options{Database: "memory"}.New(t, quiet)
		}},
		{"sqlite", 106, func(t *testing.T) *betterauthtest.Instance {
			return betterauthtest.Options{Database: "sqlite"}.New(t, quiet)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := tt.srv(t)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Header.Set("Cookie", srv.SignIn(t).Header().Get("Cookie"))
			read := func() {
				if s, err := srv.Session(req); s == nil || err != nil {
					t.Fatal(s, err)
				}
			}
			read() // statements are prepared on the second use
			read()
			alloctest.Max(t, tt.limit, read)
		})
	}
}
