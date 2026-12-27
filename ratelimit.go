package betterauth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Limiter counts requests. Allow counts one request for key and reports whether
// it is among the first limit requests in a window and, if not, when to try again.
// It is called concurrently and has to count atomically. A key has at most 255
// bytes.
type Limiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (ok bool, retryAfter time.Duration, err error)
}

// strictPaths get lower limits by default, because they are worth guessing or
// send mail.
var strictPaths = []pathLimit{
	{PathPrefix("/sign-in", "/sign-up", "/change-password", "/change-email"), RateLimitRule{Window: 10 * time.Second, Max: 3}},
	{PathPrefix("/forget-password"), RateLimitRule{Window: time.Minute, Max: 3}},
	{
		Paths("/request-password-reset", "/send-verification-email", "/email-otp/send-verification-otp", "/email-otp/request-password-reset"),
		RateLimitRule{Window: time.Minute, Max: 3},
	},
}

// customLimit is an entry of RateLimitConfig.Rules.
type customLimit struct {
	path string
	glob *netx.Glob // nil without a wildcard
	rule RateLimitRule
}

// rateLimiter applies the configured limits. It is nil when they are off.
type rateLimiter struct {
	a       *Auth
	limiter Limiter
	custom  []customLimit

	warnOnce sync.Once
}

func (a *Auth) setupLimiter() error {
	c := &a.config.RateLimit
	on := c.Enabled.Or(!a.config.Advanced.Development)
	l := &rateLimiter{a: a, limiter: c.Limiter}
	for path, rule := range c.Rules {
		if err := checkPaths(path); err != nil {
			return fmt.Errorf("RateLimit.Rules: %w", err)
		}
		if rule.Window < 0 {
			return fmt.Errorf("RateLimit.Rules[%q].Window must not be negative; a negative Max exempts the path", path)
		}
		custom := customLimit{path: path, rule: rule}
		if hasWildcard(path) {
			custom.glob = netx.ParseGlob(path)
		}
		l.custom = append(l.custom, custom)
	}
	slices.SortFunc(l.custom, func(x, y customLimit) int {
		if (x.glob == nil) != (y.glob == nil) {
			return cmp.Compare(btoi(x.glob != nil), btoi(y.glob != nil))
		}
		return cmp.Or(cmp.Compare(len(y.path), len(x.path)), cmp.Compare(x.path, y.path))
	})
	if !on {
		return nil
	}
	if l.limiter == nil {
		storage := c.Storage
		if storage == RateLimitDefault {
			storage = RateLimitMemory
			if a.kv != nil {
				storage = RateLimitSecondary
			}
		}
		switch storage {
		case RateLimitDatabase:
			l.limiter = newDatabaseLimiter(a, l.longestWindow())
		case RateLimitSecondary:
			if a.kv == nil {
				return errors.New("RateLimit.Storage is RateLimitSecondary, but there is no SecondaryStorage")
			}
			l.limiter = kvLimiter{a.kv}
		default:
			l.limiter = NewMemoryLimiter()
		}
	}
	a.limits = append(a.limits, strictPaths...)
	a.limiter = l
	return nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (l *rateLimiter) longestWindow() time.Duration {
	longest := l.a.config.RateLimit.Window
	for _, p := range slices.Concat(l.a.limits, strictPaths) {
		longest = max(longest, p.rule.Window)
	}
	for _, c := range l.custom {
		longest = max(longest, c.rule.Window)
	}
	return longest
}

// rule returns the limit of a path. Rules of plugins come before those for
// strictPaths, and those of the configuration before both.
func (l *rateLimiter) rule(ctx context.Context, r *Request) (RateLimitRule, error) {
	rule := RateLimitRule{Window: l.a.config.RateLimit.Window, Max: l.a.config.RateLimit.Max}
	if i := slices.IndexFunc(l.a.limits, func(p pathLimit) bool { return p.match(r) }); i >= 0 {
		var err error
		if rule, err = rule.refine(ctx, l.a.limits[i].rule); err != nil {
			return rule, err
		}
	}
	i := slices.IndexFunc(l.custom, func(c customLimit) bool {
		return c.path == r.Path || c.glob != nil && c.glob.Match(r.Path)
	})
	if i < 0 {
		return rule, nil
	}
	return rule.refine(ctx, l.custom[i].rule)
}

// refine returns rule with the changes of a more specific one.
func (rule RateLimitRule) refine(ctx context.Context, by RateLimitRule) (RateLimitRule, error) {
	if by.Func != nil {
		var err error
		if by, err = by.Func(ctx, rule); err != nil {
			return rule, err
		}
	}
	return RateLimitRule{Window: cmp.Or(by.Window, rule.Window), Max: cmp.Or(by.Max, rule.Max)}, nil
}

// unknownClient stands for all clients whose address is not known. It is no
// address, so it never matches one.
const unknownClient = "no-trusted-ip"

// rateLimit returns the response for a client that sent too many requests, or
// nil.
func (a *Auth) rateLimit(ctx context.Context, r *Request) (*Response, error) {
	l := a.limiter
	if l == nil {
		return nil, nil
	}
	ip := r.ClientIP()
	if ip == "" && a.config.Advanced.ClientIP.Disabled {
		return nil, nil
	}
	rule, err := l.rule(ctx, r)
	if err != nil || rule.Max < 0 {
		return nil, err
	}
	if ip == "" {
		l.warnOnce.Do(func() {
			a.log.Warn("the address of a client is not known, so all such clients share one rate limit per path; set Advanced.ClientIP.Headers or TrustedProxies to match your proxy")
		})
		ip = unknownClient
	}
	key := netx.RateLimitKey(ip, r.Path)
	if len(key) > maxLimiterKey {
		key = secret.HashHex(key)
	}
	ok, retryAfter, err := l.limiter.Allow(ctx, key, rule.Max, rule.Window)
	if ok || err != nil {
		return nil, err
	}
	if retryAfter <= 0 {
		retryAfter = rule.Window
	}
	res, err := JSON(http.StatusTooManyRequests, map[string]string{"message": "Too many requests. Please try again later."})
	if err != nil {
		return nil, err
	}
	res.Header.Set("X-Retry-After", strconv.FormatInt(int64((retryAfter+time.Second-1)/time.Second), 10))
	return res, nil
}

const (
	limiterShards = 64
	// limiterEntries bounds how many counters a shard keeps per generation, so
	// that a flood of invented addresses cannot exhaust the memory.
	limiterEntries = 100_000 / limiterShards
	// maxLimiterKey is the length up to which keys are kept as they are. Most of
	// a key is the path of a request, which may be a megabyte long, and the
	// column has this length on some databases.
	maxLimiterKey = 255
)

// MemoryLimiter counts requests in the memory of the process. Several instances
// of a server count separately. Counters are dropped some time after their
// window has passed, without a goroutine: every shard has two generations of
// counters and forgets the older one when the younger one is as old as the
// longest window.
type MemoryLimiter struct {
	seed   maphash.Seed
	shards [limiterShards]limiterShard
}

type limiterShard struct {
	mu        sync.Mutex
	young     map[string]counter
	old       map[string]counter
	rotatedAt time.Time
	longest   time.Duration
	_         [64]byte // keeps the locks of two shards apart
}

type counter struct {
	last  time.Time
	count int
}

// NewMemoryLimiter returns an empty Limiter.
func NewMemoryLimiter() *MemoryLimiter { return &MemoryLimiter{seed: maphash.MakeSeed()} }

// Allow implements [Limiter].
func (m *MemoryLimiter) Allow(_ context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	if len(key) > maxLimiterKey {
		key = secret.HashHex(key)
	}
	s := &m.shards[maphash.String(m.seed, key)%limiterShards]
	s.mu.Lock()
	defer s.mu.Unlock()
	t := time.Now()
	c := s.get(key, t, window)
	if wait := window - t.Sub(c.last); c.count >= limit && wait > 0 {
		return false, wait, nil
	} else if wait <= 0 {
		c.count = 0
	}
	s.young[key] = counter{last: t, count: c.count + 1}
	return true, 0, nil
}

// get returns a counter, which it moves to the young generation.
func (s *limiterShard) get(key string, t time.Time, window time.Duration) counter {
	s.longest = max(s.longest, window)
	if s.young == nil || len(s.young) >= limiterEntries || t.Sub(s.rotatedAt) >= s.longest {
		s.old, s.young, s.rotatedAt = s.young, map[string]counter{}, t
	}
	c, ok := s.young[key]
	if !ok {
		if c, ok = s.old[key]; ok {
			s.young[key] = c
		}
	}
	return c
}

// kvLimiter counts in secondary storage, in fixed windows that begin with the
// first request.
type kvLimiter struct{ kv db.KV }

func (l kvLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	count, err := l.kv.Increment(ctx, key, window)
	return count <= int64(limit), window, err
}

// databaseLimiter counts in the rateLimit table. Every write is guarded by the
// state it is based on, so that a burst of requests cannot exceed the limit.
type databaseLimiter struct {
	a *Auth
	// longest is the longest window seen, which decides when a row is garbage.
	longest atomic.Int64
	pruneAt atomic.Int64 // in Unix milliseconds
}

func newDatabaseLimiter(a *Auth, longest time.Duration) *databaseLimiter {
	l := &databaseLimiter{a: a}
	l.longest.Store(int64(longest))
	return l
}

func (l *databaseLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	for old := l.longest.Load(); int64(window) > old && !l.longest.CompareAndSwap(old, int64(window)); old = l.longest.Load() {
	}
	width := window.Milliseconds()
	// Losing a race means that another request was counted, so this loop ends
	// long before the bound unless the database misbehaves.
	for range 100 {
		t := time.Now().UnixMilli()
		_, err := l.a.conn.Update[rateLimitRow](ctx, db.Patch{"count": db.Add(1), "lastRequest": t},
			db.Eq("key", key), db.Gt("lastRequest", t-width), db.Lt("count", limit))
		if err == nil {
			return true, 0, nil
		}
		if !errors.Is(err, db.ErrNotFound) {
			return false, 0, err
		}
		row, err := l.a.conn.First[rateLimitRow](ctx, db.Eq("key", key))
		if errors.Is(err, db.ErrNotFound) {
			err = l.a.conn.Insert(ctx, &rateLimitRow{Key: key, Count: 1, LastRequest: t})
			if err == nil {
				l.prune(ctx, t)
				return true, 0, nil
			}
			if errors.Is(err, db.ErrUnique) {
				continue
			}
		}
		if err != nil {
			return false, 0, err
		}
		if wait := row.LastRequest + width - t; wait > 0 {
			if row.Count >= int64(limit) {
				return false, time.Duration(wait) * time.Millisecond, nil
			}
			continue
		}
		_, err = l.a.conn.Update[rateLimitRow](ctx, db.Patch{"count": 1, "lastRequest": t},
			db.Eq("key", key), db.Lte("lastRequest", row.LastRequest))
		if err == nil {
			l.prune(ctx, t)
			return true, 0, nil
		}
		if !errors.Is(err, db.ErrNotFound) {
			return false, 0, err
		}
	}
	return false, 0, fmt.Errorf("rate limit: too much contention for %q", key)
}

// prune removes rows that no window can include any more, once in a while, since
// it reads the whole table.
func (l *databaseLimiter) prune(ctx context.Context, t int64) {
	if next := l.pruneAt.Load(); t < next || !l.pruneAt.CompareAndSwap(next, t+cleanupInterval.Milliseconds()) {
		return
	}
	l.a.Background(ctx, "prune rate limits", func(ctx context.Context) error {
		cutoff := t - time.Duration(l.longest.Load()).Milliseconds()
		_, err := l.a.conn.Delete[rateLimitRow](ctx, db.Lt("lastRequest", cutoff))
		return err
	})
}
