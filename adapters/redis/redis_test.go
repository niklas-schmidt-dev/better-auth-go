package redis_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	goredis "github.com/redis/go-redis/v9"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/redis"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/db/dbtest"
)

func newClient(t *testing.T) goredis.UniversalClient {
	t.Helper()
	url := os.Getenv("BETTERAUTH_TEST_REDIS")
	if url == "" {
		t.Skip("BETTERAUTH_TEST_REDIS is not set")
	}
	opts, err := goredis.ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	client := goredis.NewClient(opts)
	t.Cleanup(func() { client.Close() })
	return client
}

// newStore returns a store with a prefix of its own that is emptied afterwards.
func newStore(t *testing.T, client goredis.UniversalClient) (*redis.Store, string) {
	t.Helper()
	prefix := uuid.NewV4().String() + "[abc]*?\\:" // full of glob syntax
	s := redis.New(client, redis.Options{Prefix: prefix})
	t.Cleanup(func() {
		if err := s.Clear(context.WithoutCancel(t.Context())); err != nil {
			t.Error(err)
		}
	})
	return s, prefix
}

func TestKV(t *testing.T) {
	t.Parallel()
	client := newClient(t)
	s, _ := newStore(t, client)
	t.Run("suite", func(t *testing.T) { dbtest.TestKV(t, func(*testing.T) db.KV { return s }) })
}

// TestCluster needs a client URL as goredis.ParseClusterURL takes it.
func TestCluster(t *testing.T) {
	t.Parallel()
	url := os.Getenv("BETTERAUTH_TEST_REDIS_CLUSTER")
	if url == "" {
		t.Skip("BETTERAUTH_TEST_REDIS_CLUSTER is not set")
	}
	opts, err := goredis.ParseClusterURL(url)
	if err != nil {
		t.Fatal(err)
	}
	client := goredis.NewClusterClient(opts)
	t.Cleanup(func() { client.Close() })
	s, _ := newStore(t, client)
	t.Run("suite", func(t *testing.T) { dbtest.TestKV(t, func(*testing.T) db.KV { return s }) })
	t.Run("keys", func(t *testing.T) { testKeys(t, client) })
}

func TestRing(t *testing.T) {
	t.Parallel()
	addr := newClient(t).(*goredis.Client).Options().Addr
	client := goredis.NewRing(&goredis.RingOptions{Addrs: map[string]string{"only": addr}})
	t.Cleanup(func() { client.Close() })
	testKeys(t, client)
}

func TestPrefix(t *testing.T) {
	t.Parallel()
	client, ctx := newClient(t), t.Context()
	key := uuid.NewV4().String()
	for want, o := range map[string]redis.Options{
		"better-auth:" + key: {},
		"shop:" + key:        {Prefix: "shop:"},
		key:                  {DisablePrefix: true, Prefix: "ignored:"},
	} {
		t.Cleanup(func() { client.Del(context.WithoutCancel(ctx), want) })
		if err := redis.New(client, o).Set(ctx, key, want, time.Minute); err != nil {
			t.Fatal(err)
		}
		if v, err := client.Get(ctx, want).Result(); v != want || err != nil {
			t.Errorf("%+v: stored %q, %v", o, v, err)
		}
	}
}

// TestStoredFormat pins what @better-auth/redis-storage reads and writes: the
// plain value as a string under prefix and key, with the TTL as expiry.
func TestStoredFormat(t *testing.T) {
	t.Parallel()
	client, ctx := newClient(t), t.Context()
	s := redis.New(client, redis.Options{})
	id := uuid.NewV4().String()
	raw := func(key string) string { return "better-auth:" + key }
	t.Cleanup(func() { client.Del(context.WithoutCancel(ctx), raw(id), raw(id+":n"), raw(id+":js")) })

	if err := s.Set(ctx, id, `{"a":1}`, time.Hour); err != nil {
		t.Fatal(err)
	}
	if v, err := client.Get(ctx, raw(id)).Result(); v != `{"a":1}` || err != nil {
		t.Errorf("stored %q, %v", v, err)
	}
	for _, want := range []int64{1, 2} {
		if n, err := s.Increment(ctx, id+":n", time.Hour); n != want || err != nil {
			t.Errorf("Increment = %d, %v, want %d", n, err, want)
		}
	}
	for _, key := range []string{id, id + ":n"} {
		if ttl := client.TTL(ctx, raw(key)).Val(); ttl < 59*time.Minute || ttl > time.Hour {
			t.Errorf("ttl = %v", ttl)
		}
	}
	client.SetEx(ctx, raw(id+":js"), "from js", time.Minute)
	if v, ok, err := s.GetAndDelete(ctx, id+":js"); v != "from js" || !ok || err != nil {
		t.Errorf("GetAndDelete = %q, %t, %v", v, ok, err)
	}
}

func TestSubMillisecondTTL(t *testing.T) {
	t.Parallel()
	s, _ := newStore(t, newClient(t))
	if err := s.Set(t.Context(), "k", "v", time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Increment(t.Context(), "n", time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	for key := range s.Keys(t.Context()) {
		t.Errorf("%q did not expire", key)
	}
}

func TestKeys(t *testing.T) {
	t.Parallel()
	testKeys(t, newClient(t))
}

func testKeys(t *testing.T, client goredis.UniversalClient) {
	s, prefix := newStore(t, client)
	collect := func(s *redis.Store) []string {
		t.Helper()
		var keys []string
		for key, err := range s.Keys(t.Context()) {
			if err != nil {
				t.Fatal(err)
			}
			keys = append(keys, key)
		}
		slices.Sort(keys)
		return keys
	}
	if err := s.Clear(t.Context()); err != nil {
		t.Fatalf("clear of an empty store: %v", err)
	}
	want := map[string]bool{prefix + "again": true} // only the first prefix is cut
	for i := range 250 {
		want[fmt.Sprintf("session:%d", i)] = true
	}
	for key := range want {
		if err := s.Set(t.Context(), key, "v", time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	// Read as a pattern, the prefix of s matches this one.
	neighbor := redis.New(client, redis.Options{Prefix: strings.NewReplacer("[", "", "]", "").Replace(prefix)})
	pattern := redis.New(client, redis.Options{Prefix: strings.Replace(prefix, "[abc]*?\\:", "axx:", 1)})
	for _, other := range []*redis.Store{neighbor, pattern} {
		if err := other.Set(t.Context(), "keep", "v", time.Minute); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { other.Delete(context.WithoutCancel(t.Context()), "keep") })
	}

	if got := collect(s); !slices.Equal(got, slices.Sorted(maps.Keys(want))) {
		t.Errorf("got %d keys, want %d", len(got), len(want))
	}
	for range s.Keys(t.Context()) {
		break // stopping early is fine
	}
	if err := s.Clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := collect(s); len(got) != 0 {
		t.Errorf("%d keys left", len(got))
	}
	for _, other := range []*redis.Store{neighbor, pattern} {
		if _, ok, err := other.Get(t.Context(), "keep"); !ok || err != nil {
			t.Errorf("the key of another store is gone, %v", err)
		}
	}
}

// intercept answers commands in place of the server.
type intercept func(cmd goredis.Cmder) error

func (intercept) DialHook(next goredis.DialHook) goredis.DialHook { return next }

func (f intercept) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		if err := f(cmd); err != nil {
			cmd.SetErr(err)
			return err
		}
		return next(ctx, cmd)
	}
}

func (intercept) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return next
}

func TestWithoutGetDel(t *testing.T) {
	t.Parallel()
	client := newClient(t)
	tries := 0
	client.AddHook(intercept(func(cmd goredis.Cmder) error {
		if cmd.Name() != "getdel" {
			return nil
		}
		tries++
		return errors.New("ERR unknown command 'GETDEL', with args beginning with: 'secret-key' ")
	}))
	s, _ := newStore(t, client)
	for _, key := range []string{"a", "b"} {
		if err := s.Set(t.Context(), key, "", 0); err != nil { // an empty value counts
			t.Fatal(err)
		}
		for _, want := range []bool{true, false} {
			if v, ok, err := s.GetAndDelete(t.Context(), key); v != "" || ok != want || err != nil {
				t.Errorf("GetAndDelete = %q, %t, %v, want found %t", v, ok, err, want)
			}
		}
	}
	if tries != 1 {
		t.Errorf("GETDEL was tried %d times", tries)
	}
	t.Run("suite", func(t *testing.T) { dbtest.TestKV(t, func(*testing.T) db.KV { return s }) })
}

func TestErrors(t *testing.T) {
	t.Parallel()
	const key = "secret-session-token"
	refused := errors.New("NOAUTH Authentication required.")
	for name, tt := range map[string]struct {
		reply error
		want  string // after the name of the operation
		is    error
	}{
		"server":          {refused, refused.Error(), refused},
		"quoted argument": {errors.New("ERR unknown command 'X', with args beginning with: 'better-auth:" + key + "' "), "ERR unknown command 'X'", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client := goredis.NewClient(&goredis.Options{Addr: "127.0.0.1:0"})
			t.Cleanup(func() { client.Close() })
			evals := 0
			client.AddHook(intercept(func(cmd goredis.Cmder) error {
				if strings.HasPrefix(cmd.Name(), "eval") {
					evals++
				}
				return tt.reply
			}))
			s := redis.New(client, redis.Options{})
			ctx := t.Context()
			_, ok1, get := s.Get(ctx, key)
			_, ok2, take := s.GetAndDelete(ctx, key)
			if tt.is != nil && evals != 0 {
				t.Error("fell back to a script although GETDEL is known")
			}
			_, incr := s.Increment(ctx, key, time.Minute)
			var scan error
			for _, err := range s.Keys(ctx) {
				scan = cmp.Or(scan, err)
			}
			for op, err := range map[string]error{
				"get": get, "get and delete": take, "increment": incr, "scan": scan,
				"set": s.Set(ctx, key, "v", 0), "delete": s.Delete(ctx, key),
			} {
				if err == nil || err.Error() != "redis: "+op+": "+tt.want || tt.is != nil && !errors.Is(err, tt.is) {
					t.Errorf("%s: %v", op, err)
				}
			}
			if ok1 || ok2 {
				t.Error("a failed read found a value")
			}
		})
	}
}

// TestClearFails pins that Clear is not atomic.
func TestClearFails(t *testing.T) {
	t.Parallel()
	client := newClient(t)
	s, prefix := newStore(t, client)
	for i := range 1000 {
		if err := s.Set(t.Context(), fmt.Sprint(i), "v", time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	boom, scans := errors.New("READONLY You can't write against a read only replica."), 0
	broken := goredis.NewClient(client.(*goredis.Client).Options())
	t.Cleanup(func() { broken.Close() })
	broken.AddHook(intercept(func(cmd goredis.Cmder) error {
		if cmd.Name() == "keys" {
			t.Error("KEYS blocks the server")
		}
		if cmd.Name() == "scan" {
			if scans++; scans > 1 {
				return boom
			}
		}
		return nil
	}))
	if err := redis.New(broken, redis.Options{Prefix: prefix}).Clear(t.Context()); !errors.Is(err, boom) {
		t.Errorf("got %v", err)
	}
	if err := s.Clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range s.Keys(t.Context()) {
		t.Fatal("keys are left after a second Clear")
	}
}
