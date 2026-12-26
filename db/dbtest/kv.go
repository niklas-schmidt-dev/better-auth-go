package dbtest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// TestKV exercises the [db.KV] contract. open returns a store, which may be
// shared: the tests use their own random keys.
func TestKV(t *testing.T, open func(t *testing.T) db.KV) {
	run := func(name string, test func(t *testing.T, kv db.KV, key string)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t, open(t), "dbtest:"+newID())
		})
	}
	want := func(t *testing.T, kv db.KV, key, value string, ok bool) {
		t.Helper()
		v, found, err := kv.Get(t.Context(), key)
		if err != nil || found != ok || v != value {
			t.Errorf("Get = %q, %t, %v, want %q, %t", v, found, err, value, ok)
		}
	}
	set := func(t *testing.T, kv db.KV, key, value string, ttl time.Duration) {
		t.Helper()
		if err := kv.Set(t.Context(), key, value, ttl); err != nil {
			t.Fatal(err)
		}
	}
	gone := func(t *testing.T, kv db.KV, key string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if _, ok, err := kv.Get(t.Context(), key); err != nil {
				t.Fatal(err)
			} else if !ok {
				return
			}
		}
		t.Error("entry did not expire")
	}

	run("SetGetDelete", func(t *testing.T, kv db.KV, key string) {
		want(t, kv, key, "", false)
		for _, v := range []string{`{"a":"ä \" 日本"}`, "", "second"} {
			set(t, kv, key, v, 0)
			want(t, kv, key, v, true)
		}
		for range 2 {
			if err := kv.Delete(t.Context(), key); err != nil {
				t.Fatal(err)
			}
			want(t, kv, key, "", false)
		}
	})
	run("Expiry", func(t *testing.T, kv db.KV, key string) {
		set(t, kv, key, "short", time.Second)
		set(t, kv, key+":long", "long", time.Hour)
		set(t, kv, key+":replaced", "old", time.Second)
		set(t, kv, key+":replaced", "new", 0)
		want(t, kv, key, "short", true)
		gone(t, kv, key)
		want(t, kv, key+":long", "long", true)
		want(t, kv, key+":replaced", "new", true)
		if _, ok, err := kv.GetAndDelete(t.Context(), key); ok || err != nil {
			t.Errorf("GetAndDelete of an expired entry = %t, %v", ok, err)
		}
	})
	run("NonPositiveTTLNeverExpires", func(t *testing.T, kv db.KV, key string) {
		set(t, kv, key, "v", -time.Second)
		want(t, kv, key, "v", true)
	})
	run("GetAndDeleteSingleWinner", func(t *testing.T, kv db.KV, key string) {
		set(t, kv, key, "token", time.Minute)
		won := 0
		for _, ok := range race(t, 16, func(int) (bool, error) {
			v, ok, err := kv.GetAndDelete(t.Context(), key)
			if ok && v != "token" {
				return ok, errors.New("wrong value " + v)
			}
			return ok, err
		}) {
			if ok {
				won++
			}
		}
		equal(t, "winners", won, 1)
		want(t, kv, key, "", false)
	})
	run("Increment", func(t *testing.T, kv db.KV, key string) {
		seen := map[int64]bool{}
		for _, n := range race(t, 16, func(int) (int64, error) { return kv.Increment(t.Context(), key, time.Minute) }) {
			seen[n] = true
		}
		if len(seen) != 16 || !seen[1] || !seen[16] {
			t.Errorf("results %v are not 1 to 16", seen)
		}
		want(t, kv, key, "16", true)
	})
	run("IncrementKeepsExpiry", func(t *testing.T, kv db.KV, key string) {
		start := time.Now()
		if n, err := kv.Increment(t.Context(), key, time.Second); n != 1 || err != nil {
			t.Fatalf("first = %d, %v", n, err)
		}
		if n, err := kv.Increment(t.Context(), key, time.Hour); err != nil || n != 2 && time.Since(start) < 900*time.Millisecond {
			t.Fatalf("second = %d, %v", n, err)
		}
		gone(t, kv, key)
		if n, err := kv.Increment(t.Context(), key, time.Minute); n != 1 || err != nil {
			t.Errorf("after expiry = %d, %v", n, err)
		}
	})
	run("IncrementNeedsTTL", func(t *testing.T, kv db.KV, key string) {
		if _, err := kv.Increment(t.Context(), key, 0); err == nil {
			t.Error("a counter without expiry was created")
		}
		want(t, kv, key, "", false)
	})
	run("Canceled", func(t *testing.T, kv db.KV, key string) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, _, err1 := kv.Get(ctx, key)
		_, _, err2 := kv.GetAndDelete(ctx, key)
		_, err3 := kv.Increment(ctx, key, time.Minute)
		for i, err := range []error{kv.Set(ctx, key, "v", 0), kv.Delete(ctx, key), err1, err2, err3} {
			if !errors.Is(err, context.Canceled) {
				t.Errorf("call %d: %v, want context.Canceled", i, err)
			}
		}
		want(t, kv, key, "", false)
	})
}
