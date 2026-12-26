// Package redis keeps sessions, verification values and rate limit counters in
// Redis, Valkey or another server that speaks the protocol:
//
//	client := goredis.NewClient(&goredis.Options{Addr: "localhost:6379"})
//	auth, err := betterauth.New(ctx, betterauth.Config{SecondaryStorage: redis.New(client, redis.Options{}), ...})
//
// Every operation touches one key, so clusters and rings work without hash
// tags. Keys and values are those of the npm package @better-auth/redis-storage
// and both can use the same server.
package redis

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// DefaultPrefix starts every key unless [Options] say otherwise.
const DefaultPrefix = "better-auth:"

// Options configures a [Store]. The zero value is ready to use.
type Options struct {
	// Prefix starts every key. The default is [DefaultPrefix]. Applications that
	// share a server need different prefixes.
	Prefix string
	// DisablePrefix uses the keys as they are. [Store.Clear] then empties the
	// database.
	DisablePrefix bool
}

// Store is a [db.KV] on a Redis client. It is safe for concurrent use.
type Store struct {
	client goredis.UniversalClient
	prefix string
	// noGetDel is set once the server turned out to be older than 6.2.
	noGetDel atomic.Bool
}

var _ db.KV = (*Store)(nil)

// New returns a store that uses the client. The caller closes the client.
func New(client goredis.UniversalClient, o Options) *Store {
	s := &Store{client: client}
	if !o.DisablePrefix {
		s.prefix = cmp.Or(o.Prefix, DefaultPrefix)
	}
	return s
}

// The time does not advance inside a script, so a counter cannot expire between
// the two commands and stay behind without an expiry.
var (
	increment = goredis.NewScript(`
local n = redis.call("INCR", KEYS[1])
if n == 1 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
return n`)
	getAndDelete = goredis.NewScript(`
local v = redis.call("GET", KEYS[1])
if v then
  redis.call("DEL", KEYS[1])
end
return v`)
)

// Get implements [db.KV].
func (s *Store) Get(ctx context.Context, key string) (string, bool, error) {
	return result("get", s.client.Get(ctx, s.prefix+key).Result)
}

// Set implements [db.KV].
func (s *Store) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = 0 // negative values have a meaning of their own in the client
	} else {
		ttl = max(ttl, time.Millisecond)
	}
	return clean("set", s.client.Set(ctx, s.prefix+key, value, ttl).Err())
}

// Delete implements [db.KV].
func (s *Store) Delete(ctx context.Context, key string) error {
	return clean("delete", s.client.Del(ctx, s.prefix+key).Err())
}

// GetAndDelete implements [db.KV].
func (s *Store) GetAndDelete(ctx context.Context, key string) (string, bool, error) {
	const op = "get and delete"
	if !s.noGetDel.Load() {
		cmd := s.client.GetDel(ctx, s.prefix+key)
		if !unknownCommand(cmd.Err()) {
			return result(op, cmd.Result)
		}
		s.noGetDel.Store(true)
	}
	return result(op, getAndDelete.Run(ctx, s.client, []string{s.prefix + key}).Text)
}

// Increment implements [db.KV].
func (s *Store) Increment(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	if ttl <= 0 {
		return 0, errors.New("redis: increment needs a positive ttl")
	}
	n, err := increment.Run(ctx, s.client, []string{s.prefix + key}, max(ttl, time.Millisecond).Milliseconds()).Int64()
	return n, clean("increment", err)
}

// Keys iterates the keys of the store without their prefix, in no particular
// order and each one once. Keys that are added or removed meanwhile may or may
// not show up. It does not block the server. An error ends the iteration.
func (s *Store) Keys(ctx context.Context) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		seen := map[string]struct{}{} // SCAN may repeat a key
		for page, err := range s.scan(ctx) {
			if err != nil {
				yield("", clean("scan", err))
				return
			}
			for _, key := range page {
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				if !yield(strings.TrimPrefix(key, s.prefix), nil) {
					return
				}
			}
		}
	}
}

// Clear deletes every key that starts with the prefix, which signs everybody
// out. It works page by page: after an error some keys are gone, and keys
// written meanwhile may survive. Calling it again is safe.
func (s *Store) Clear(ctx context.Context) error {
	for page, err := range s.scan(ctx) {
		if err != nil {
			return clean("scan", err)
		}
		// The keys of a page live on different slots of a cluster, which a
		// single DEL must not mix.
		if _, err := s.client.Pipelined(ctx, func(p goredis.Pipeliner) error {
			for _, key := range page {
				p.Del(ctx, key)
			}
			return nil
		}); err != nil {
			return clean("clear", err)
		}
	}
	return nil
}

const scanPage = 100

// The prefix is a glob pattern to SCAN.
var globEscaper = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, `]`, `\]`)

// scan yields the non-empty pages of prefixed keys from every node that holds
// some.
func (s *Store) scan(ctx context.Context) iter.Seq2[[]string, error] {
	return func(yield func([]string, error) bool) {
		nodes, err := s.nodes(ctx)
		if err != nil {
			yield(nil, err)
			return
		}
		pattern := globEscaper.Replace(s.prefix) + "*"
		for _, node := range nodes {
			for cursor := uint64(0); ; {
				page, next, err := node.Scan(ctx, cursor, pattern, scanPage).Result()
				if err != nil {
					yield(nil, err)
					return
				}
				if len(page) > 0 && !yield(page, nil) {
					return
				}
				if cursor = next; cursor == 0 {
					break
				}
			}
		}
	}
}

func (s *Store) nodes(ctx context.Context) ([]goredis.Cmdable, error) {
	var (
		mu    sync.Mutex
		nodes []goredis.Cmdable
	)
	add := func(_ context.Context, c *goredis.Client) error {
		mu.Lock()
		defer mu.Unlock()
		nodes = append(nodes, c)
		return nil
	}
	var err error
	switch c := s.client.(type) {
	case *goredis.ClusterClient:
		err = c.ForEachMaster(ctx, add)
	case *goredis.Ring:
		err = c.ForEachShard(ctx, add)
	default:
		nodes = []goredis.Cmdable{c}
	}
	return nodes, err
}

func result(op string, fetch func() (string, error)) (string, bool, error) {
	v, err := fetch()
	switch {
	case err == nil:
		return v, true, nil
	case errors.Is(err, goredis.Nil):
		return "", false, nil
	}
	return "", false, clean(op, err)
}

func unknownCommand(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "unknown command")
}

// clean names the operation. A server quotes the arguments of a command it does
// not know, and keys are secrets, so that part of the text is dropped.
func clean(op string, err error) error {
	if err == nil {
		return nil
	}
	if text, _, ok := strings.Cut(err.Error(), ", with args"); ok {
		err = errors.New(text)
	}
	return fmt.Errorf("redis: %s: %w", op, err)
}
