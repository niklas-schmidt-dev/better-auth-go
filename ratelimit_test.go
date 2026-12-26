package betterauth_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// limitRow is the rateLimit table.
type limitRow struct {
	ID          string `db:"id"`
	Key         string `db:"key,unique"`
	Count       int64  `db:"count"`
	LastRequest int64  `db:"lastRequest,bigint"`
}

func (limitRow) TableKey() string { return "rateLimit" }

// limitPlugin adds the paths the tests ask for.
var limitPlugin = pipeWith(func(reg *betterauth.Registry) {
	for _, path := range []string{"/sign-in/x", "/sign-up/x", "/sign-out-x", "/change-password-x", "/request-password-reset-x", "/list-a", "/list-b", "/plugin/a", "/plugin/b"} {
		reg.Endpoint(routeTo(path, "GET", path))
	}
	reg.RateLimit(betterauth.Paths("/plugin/*"), betterauth.RateLimitRule{Window: time.Minute, Max: 2})
	reg.RateLimit(betterauth.Paths("/plugin/a"), betterauth.RateLimitRule{Window: time.Minute, Max: 1})
})

func limitOn(c *betterauth.Config) { c.RateLimit.Enabled, c.RateLimit.Max = betterauth.On, 5 }

func limitFrom(ip string) betterauthtest.RequestOption {
	return func(r *http.Request) { r.RemoteAddr = netip.AddrPortFrom(netip.MustParseAddr(ip), 1234).String() }
}

// limitAllowed counts how many of the requests are answered before the first 429.
func limitAllowed(t *testing.T, srv *betterauthtest.Instance, path string, opts ...betterauthtest.RequestOption) int {
	t.Helper()
	for i := range 40 {
		if r := srv.Client().Get(t, path, opts...); r.Status == 429 {
			return i
		}
	}
	return 40
}

func TestRateLimitRules(t *testing.T) {
	t.Parallel()
	srv := pipeNoUser.New(t, limitPlugin, limitOn, func(c *betterauth.Config) {
		c.RateLimit.Rules = map[string]betterauth.RateLimitRule{
			"/ok": {Max: -1}, "/list-*": {Window: time.Minute, Max: 1}, "/list-b": {Max: 2}, "/plugin/b": {Max: 4}, "/below/**": {Max: 2},
			"/sign-up/*": {Func: func(ctx context.Context, current betterauth.RateLimitRule) (betterauth.RateLimitRule, error) {
				r, ok := betterauth.RequestFrom(ctx)
				if !ok || r.HTTP == nil || current.Max != 3 || current.Window != 10*time.Second {
					return current, errors.New("wrong arguments")
				}
				if r.Header.Get("X-Vip") != "" {
					return betterauth.RateLimitRule{Max: -1}, nil
				}
				return betterauth.RateLimitRule{Max: current.Max + 1}, nil
			}},
		}
	})
	for path, want := range map[string]int{
		"/error": 5, "/sign-out-x": 5, "/request-password-reset-x": 5, // default
		"/sign-in/x": 3, "/change-password-x": 3, "/change-email": 3, "/request-password-reset": 3, "/send-verification-email": 3,
		"/forget-password/x": 3, "/email-otp/send-verification-otp": 3, "/email-otp/request-password-reset": 3, // built in
		"/plugin/a": 2,                                                         // the first matching rule of the plugin
		"/plugin/b": 4, "/list-a": 1, "/list-b": 2, "/ok": 40, "/sign-up/x": 4, // configured
		"/below": 2, "/below/x/y": 2, "/below-not": 5,
	} {
		if got := limitAllowed(t, srv, path); got != want {
			t.Errorf("%s: %d requests allowed, want %d", path, got, want)
		}
	}
	if got := limitAllowed(t, srv, "/sign-up/x", betterauthtest.WithHeader("X-Vip", "1")); got != 40 {
		t.Errorf("%d requests allowed", got)
	}
	// Query and trailing slash do not make another path.
	for _, path := range []string{"/error?x=1", "/error/", "/./error"} {
		srv.Client().Get(t, path).Want(t, 429)
	}
	// Another client has its own counter.
	if got := limitAllowed(t, srv, "/error", limitFrom("198.51.100.7")); got != 5 {
		t.Errorf("%d requests allowed", got)
	}
	r := srv.Client().Get(t, "/error").Want(t, 429)
	if string(r.Body) != `{"message":"Too many requests. Please try again later."}` || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Retry-After") != "10" {
		t.Errorf("%s %v", r.Body, r.Header)
	}
	// Calls from Go are not limited.
	for range 10 {
		if _, err := srv.API.OK.Call(t.Context(), betterauth.None{}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRateLimitEnabled(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		enabled     betterauth.Switch
		development bool
		want        int
	}{
		{"production", betterauth.Auto, false, 5}, {"development", betterauth.Auto, true, 40},
		{"off", betterauth.Off, false, 40}, {"on", betterauth.On, true, 5},
	} {
		srv := pipeNoUser.New(t, func(c *betterauth.Config) {
			c.RateLimit = betterauth.RateLimitConfig{Enabled: tc.enabled, Max: 5}
			c.Advanced.Development = tc.development
		})
		if got := limitAllowed(t, srv, "/ok"); got != tc.want {
			t.Errorf("%s: %d requests allowed, want %d", tc.name, got, tc.want)
		}
	}
	srv := pipeNoUser.New(t, func(c *betterauth.Config) { c.RateLimit = betterauth.RateLimitConfig{} })
	if c := srv.Config().RateLimit; c.Window != 10*time.Second || c.Max != 100 {
		t.Errorf("defaults %+v", c)
	}
}

// limitStorages are the built-in storages. All of them allow Max requests per
// window; only the KV storage has windows that do not move.
func limitStorages(t *testing.T) map[string]func(*testing.T, func(*betterauth.Config)) *betterauthtest.Instance {
	database := func(name string) func(*testing.T, func(*betterauth.Config)) *betterauthtest.Instance {
		return func(t *testing.T, configure func(*betterauth.Config)) *betterauthtest.Instance {
			return betterauthtest.Options{Database: betterauthtest.Database(name), DisableTestUser: true}.New(t, configure, func(c *betterauth.Config) { c.RateLimit.Storage = betterauth.RateLimitDatabase })
		}
	}
	out := map[string]func(*testing.T, func(*betterauth.Config)) *betterauthtest.Instance{
		"memory":        func(t *testing.T, f func(*betterauth.Config)) *betterauthtest.Instance { return pipeNoUser.New(t, f) },
		"sqlite":        database("sqlite"),
		"memory driver": database("memory"),
		"kv": func(t *testing.T, f func(*betterauth.Config)) *betterauthtest.Instance {
			return pipeNoUser.New(t, f, func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() })
		},
	}
	if os.Getenv("BETTERAUTH_TEST_POSTGRES") != "" {
		out["postgres"] = database("postgres")
	}
	return out
}

func TestRateLimitConcurrency(t *testing.T) {
	t.Parallel()
	for name, open := range limitStorages(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := open(t, func(c *betterauth.Config) {
				c.RateLimit.Enabled, c.RateLimit.Window, c.RateLimit.Max = betterauth.On, time.Hour, 7
			})
			var allowed, limited atomic.Int64
			var wg sync.WaitGroup
			for range 40 {
				wg.Go(func() {
					switch r := srv.Client().Get(t, "/ok"); r.Status {
					case 200:
						allowed.Add(1)
					case 429:
						limited.Add(1)
					default:
						t.Errorf("%d %s", r.Status, r.Body)
					}
				})
			}
			wg.Wait()
			if allowed.Load() != 7 || limited.Load() != 33 {
				t.Errorf("%d allowed, %d limited", allowed.Load(), limited.Load())
			}
		})
	}
}

func TestRateLimitWindow(t *testing.T) {
	t.Parallel()
	for name, open := range limitStorages(t) {
		if name == "postgres" {
			continue // its driver talks to the network, which stops the fake clock
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv := open(t, func(c *betterauth.Config) {
					c.RateLimit.Enabled, c.RateLimit.Max = betterauth.On, 2
				})
				get := func(want int, retryAfter string) {
					t.Helper()
					r := srv.Client().Get(t, "/ok").Want(t, want)
					if got := r.Header.Get("X-Retry-After"); got != retryAfter {
						t.Errorf("retry after %q, want %q", got, retryAfter)
					}
				}
				get(200, "")
				get(200, "")
				get(429, "10")
				time.Sleep(3 * time.Second)
				if name == "kv" {
					get(429, "10")
				} else {
					get(429, "7")
				}
				time.Sleep(500 * time.Millisecond)
				if name != "kv" {
					get(429, "7") // 6.5 rounded up
				}
				// The window ends exactly ten seconds after the last request
				// that was allowed.
				time.Sleep(6500*time.Millisecond - time.Millisecond)
				if name != "kv" {
					get(429, "1")
				}
				time.Sleep(time.Millisecond)
				get(200, "")
				time.Sleep(9 * time.Second)
				get(200, "")
				time.Sleep(2 * time.Second)
				if name == "kv" {
					get(200, "") // a new window
				} else {
					get(429, "8") // every allowed request moves the window
				}
			})
		})
	}
}

func TestRateLimitKeys(t *testing.T) {
	t.Parallel()
	key := func(t *testing.T, header, remote string, configure func(*betterauth.Config)) string {
		t.Helper()
		var l limitRecorder
		srv := pipeNoUser.New(t, limitOn, func(c *betterauth.Config) { c.RateLimit.Limiter = &l }, configure)
		srv.Client().Get(t, "/ok/?x=1", betterauthtest.WithHeader("X-Forwarded-For", header), func(r *http.Request) { r.RemoteAddr = remote })
		if keys := l.All(); len(keys) == 1 {
			return keys[0]
		}
		return ""
	}
	proxies := func(c *betterauth.Config) {
		c.Advanced.ClientIP.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	}
	for _, tc := range []struct {
		name, header, remote string
		configure            func(*betterauth.Config)
		want                 string
	}{
		{"header of a proxy nearby", "198.51.100.10", "10.0.0.5:99", nil, "198.51.100.10|/ok"},
		{"header of anybody else", "198.51.100.10", "192.0.2.1:99", nil, "192.0.2.1|/ok"},
		{"configured header", "198.51.100.10", "192.0.2.1:99", func(c *betterauth.Config) { c.Advanced.ClientIP.Headers = []string{"X-Forwarded-For"} }, "198.51.100.10|/ok"},
		{"connection", "", "192.0.2.1:99", nil, "192.0.2.1|/ok"},
		{"IPv6 network", "2001:DB8:1:2:3::4", "", nil, "2001:0db8:0001:0002:0000:0000:0000:0000|/ok"},
		{"mapped IPv4", "::ffff:198.51.100.10", "", nil, "198.51.100.10|/ok"},
		{"unknown", "", "", nil, "no-trusted-ip|/ok"},
		{"chain that nobody vouches for", "203.0.113.9, 10.0.0.5", "", nil, "no-trusted-ip|/ok"},
		{"chain with trusted proxies", "203.0.113.9, 198.51.100.10, 10.0.0.5", "", proxies, "198.51.100.10|/ok"},
		{"trusted proxies, header of anybody else", "198.51.100.10", "192.0.2.1:99", proxies, "192.0.2.1|/ok"},
		{"other header", "203.0.113.9", "192.0.2.1:99", func(c *betterauth.Config) { c.Advanced.ClientIP.Headers = []string{"X-Real-Ip"} }, "192.0.2.1|/ok"},
		{"development", "", "", func(c *betterauth.Config) { c.Advanced.Development = true }, "127.0.0.1|/ok"},
		{"not tracked", "198.51.100.10", "192.0.2.1:99", func(c *betterauth.Config) { c.Advanced.ClientIP.Disabled = true }, ""},
		{"not tracked in development", "", "", func(c *betterauth.Config) { c.Advanced.ClientIP.Disabled, c.Advanced.Development = true, true }, ""},
	} {
		if got := key(t, tc.header, tc.remote, tc.configure); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// limitRecorder is a Limiter that allows everything.
type limitRecorder struct {
	betterauthtest.Recorder[string]
	err  error
	deny bool
}

func (l *limitRecorder) Allow(ctx context.Context, key string, _ int, _ time.Duration) (bool, time.Duration, error) {
	_ = l.Record(ctx, key)
	return !l.deny, 0, l.err
}

func TestCustomLimiter(t *testing.T) {
	t.Parallel()
	l := &limitRecorder{deny: true}
	srv := pipeNoUser.New(t, limitOn, func(c *betterauth.Config) { c.RateLimit.Limiter, c.RateLimit.Window = l, 1500*time.Millisecond })
	if r := srv.Client().Get(t, "/ok").Want(t, 429); r.Header.Get("X-Retry-After") != "2" {
		t.Error(r.Header)
	}
	broken := &limitRecorder{err: errors.New("redis is down")}
	srv = pipeNoUser.New(t, limitOn, func(c *betterauth.Config) { c.RateLimit.Limiter = broken })
	srv.Client().Get(t, "/ok").Want(t, 500)
	srv = pipeNoUser.New(t, limitOn, func(c *betterauth.Config) {
		c.RateLimit.Rules = map[string]betterauth.RateLimitRule{"/ok": {Func: func(context.Context, betterauth.RateLimitRule) (betterauth.RateLimitRule, error) {
			return betterauth.RateLimitRule{}, errors.New("no rule")
		}}}
	})
	srv.Client().Get(t, "/ok").Want(t, 500)
}

func TestUnknownClientWarning(t *testing.T) {
	t.Parallel()
	const warning = "the address of a client is not known"
	var log pipeLog
	srv := pipeNoUser.New(t, limitOn, func(c *betterauth.Config) {
		c.Logger = log.logger()
		c.RateLimit.Rules = map[string]betterauth.RateLimitRule{"/ok": {Max: -1}}
	})
	nowhere := func(r *http.Request) { r.RemoteAddr = "" }
	srv.Client().Get(t, "/ok", nowhere).Want(t, 200)
	srv.Client().Get(t, "/error")
	if strings.Contains(log.String(), warning) {
		t.Error("warned without need")
	}
	if got := limitAllowed(t, srv, "/error", nowhere); got != 5 {
		t.Errorf("%d requests allowed", got)
	}
	if n := strings.Count(log.String(), warning); n != 1 {
		t.Errorf("%d warnings", n)
	}
}

func TestRateLimitPruning(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*betterauth.Config){
		"configured window": func(c *betterauth.Config) {
			c.RateLimit.Rules = map[string]betterauth.RateLimitRule{"/list-a": {Window: 2 * time.Minute, Max: 10}}
		},
		"window of a function": func(c *betterauth.Config) {
			c.RateLimit.Rules = map[string]betterauth.RateLimitRule{"/ok": {Func: func(context.Context, betterauth.RateLimitRule) (betterauth.RateLimitRule, error) {
				return betterauth.RateLimitRule{Window: 2 * time.Minute, Max: 10}, nil
			}}}
		},
		"in the background": func(c *betterauth.Config) {
			c.RateLimit.Window, c.Advanced.RunInBackground = 2*time.Minute, true
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.Options{DisableTestUser: true}.New(t, limitOn, func(c *betterauth.Config) { c.RateLimit.Storage = betterauth.RateLimitDatabase }, configure)
			now := time.Now()
			for key, age := range map[string]time.Duration{"192.0.2.1|/ok": 130 * time.Second, "1.1.1.1|/active": 90 * time.Second, "1.1.1.1|/stale": 130 * time.Second} {
				if err := srv.DB().Insert(t.Context(), &limitRow{Key: key, Count: 5, LastRequest: now.Add(-age).UnixMilli()}); err != nil {
					t.Fatal(err)
				}
			}
			srv.Client().Get(t, "/ok").Want(t, 200)
			if err := srv.Close(t.Context()); err != nil { // waits for background work
				t.Fatal(err)
			}
			rows, err := srv.DB().Find[limitRow](t.Context())
			if err != nil {
				t.Fatal(err)
			}
			left := map[string]int64{}
			for _, r := range rows {
				left[r.Key] = r.Count
			}
			if want := map[string]int64{"192.0.2.1|/ok": 1, "1.1.1.1|/active": 5}; !maps.Equal(left, want) {
				t.Errorf("rows %v, want %v", left, want)
			}
		})
	}
}

// Pruning reads the whole table, so not every new window may do it.
func TestRateLimitPruningInterval(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.Options{DisableTestUser: true}.New(t, limitOn, func(c *betterauth.Config) { c.RateLimit.Storage = betterauth.RateLimitDatabase })
	for i := range 3 {
		old := time.Now().Add(-time.Hour).UnixMilli()
		if err := srv.DB().Insert(t.Context(), &limitRow{Key: fmt.Sprint("old", i), Count: 5, LastRequest: old}); err != nil {
			t.Fatal(err)
		}
		// Rows for invented paths begin a window as well.
		srv.Client().Get(t, fmt.Sprint("/invented/", i)).Want(t, 404)
	}
	rows, err := srv.DB().Find[limitRow](t.Context(), db.Lt("lastRequest", time.Now().Add(-time.Minute).UnixMilli()))
	if err != nil || len(rows) != 2 {
		t.Errorf("%d old rows are left, want 2: %v", len(rows), err)
	}
}

// The column for the key is short on some databases.
func TestRateLimitLongPath(t *testing.T) {
	t.Parallel()
	for name, storage := range map[string]betterauth.RateLimitStorage{"database": betterauth.RateLimitDatabase, "secondary": betterauth.RateLimitSecondary} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.Options{DisableTestUser: true}.New(t, limitOn, func(c *betterauth.Config) {
				c.RateLimit.Storage, c.SecondaryStorage = storage, db.NewMemoryKV()
			})
			for _, n := range []int{200, 240, 250, 260, 100_000} {
				path := "/" + strings.Repeat("x", n)
				if got := limitAllowed(t, srv, path); got != 5 {
					t.Errorf("%d requests allowed for a path of %d bytes", got, n)
				}
				if got := limitAllowed(t, srv, path+"y"); got != 5 {
					t.Errorf("%d requests allowed for another path of %d bytes", got, n+1)
				}
			}
		})
	}
}

func TestRateLimitInKV(t *testing.T) {
	t.Parallel()
	kv := db.NewMemoryKV()
	srv := pipeNoUser.New(t, limitPlugin, limitOn, func(c *betterauth.Config) { c.SecondaryStorage = kv })
	for range 4 {
		srv.Client().Get(t, "/sign-in/x", limitFrom("198.51.100.10"))
	}
	if v, ok, err := kv.Get(t.Context(), "198.51.100.10|/sign-in/x"); v != "4" || !ok || err != nil {
		t.Error(v, ok, err)
	}
	// A shared counter limits all instances together.
	other := pipeNoUser.New(t, limitPlugin, limitOn, func(c *betterauth.Config) { c.SecondaryStorage = kv })
	other.Client().Get(t, "/sign-in/x", limitFrom("198.51.100.10")).Want(t, 429)
}

func TestMemoryLimiter(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := betterauth.NewMemoryLimiter()
		allow := func(key string, window time.Duration) bool {
			ok, _, _ := m.Allow(t.Context(), key, 1, window)
			return ok
		}
		// A counter outlives the short windows around it.
		if !allow("long", time.Hour) || allow("long", time.Hour) {
			t.Error("wrong count")
		}
		for i := range 59 {
			time.Sleep(time.Minute)
			allow(fmt.Sprint(i), time.Second)
			if i%7 == 0 && allow("long", time.Hour) {
				t.Fatalf("forgotten after %d minutes", i)
			}
		}
		time.Sleep(time.Minute)
		if !allow("long", time.Hour) {
			t.Error("the window does not end")
		}
		// A flood of keys does not grow the memory without bound.
		for i := range 400_000 {
			allow(fmt.Sprint("flood", i), time.Hour)
		}
		if n := betterauth.MemoryLimiterLen(m); n > 210_000 {
			t.Errorf("%d counters", n)
		}
		// Old ones go away.
		for range 3 {
			time.Sleep(2 * time.Hour)
			for i := range 2000 {
				allow(fmt.Sprint(i), time.Second)
			}
		}
		if n := betterauth.MemoryLimiterLen(m); n > 4000 {
			t.Errorf("%d counters", n)
		}
	})
}

func TestRateLimitSetup(t *testing.T) {
	t.Parallel()
	for want, configure := range map[string]func(*betterauth.Config){
		"there is no SecondaryStorage": func(c *betterauth.Config) { c.RateLimit.Storage = betterauth.RateLimitSecondary },
		"must start with a slash": func(c *betterauth.Config) {
			c.RateLimit.Rules = map[string]betterauth.RateLimitRule{"sign-in/*": {Max: 1}}
		},
		"must not be negative": func(c *betterauth.Config) {
			c.RateLimit.Rules = map[string]betterauth.RateLimitRule{"/ok": {Window: -1}}
		},
		"RateLimit.Window must": func(c *betterauth.Config) { c.RateLimit.Window = -1 },
	} {
		if err := setupError(t, configure); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	srv := betterauthtest.Options{DisableTestUser: true}.New(t, func(c *betterauth.Config) { c.RateLimit.Storage = betterauth.RateLimitDatabase })
	if !slices.ContainsFunc(srv.Schema(), func(t *db.Table) bool { return t.Key == "rateLimit" }) {
		t.Error("no table")
	}
}

func setupError(t *testing.T, configure ...func(*betterauth.Config)) error {
	t.Helper()
	c := betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Logger: new(pipeLog).logger()}
	for _, f := range configure {
		f(&c)
	}
	_, err := betterauth.New(t.Context(), c)
	return err
}

func BenchmarkMemoryLimiter(b *testing.B) {
	m := betterauth.NewMemoryLimiter()
	var n atomic.Int64
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		key := fmt.Sprintf("198.51.100.%d|/get-session", n.Add(1))
		for pb.Next() {
			_, _, _ = m.Allow(context.Background(), key, 100, 10*time.Second)
		}
	})
}
