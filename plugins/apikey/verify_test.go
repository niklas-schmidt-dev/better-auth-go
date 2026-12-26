package apikey_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
)

// stores are configurations for every place where keys can be. All rules of
// verification hold for all of them.
func stores() map[string]func() apikey.Config {
	return map[string]func() apikey.Config{
		"database": func() apikey.Config { return apikey.Config{EnableMetadata: true} },
		"secondary": func() apikey.Config {
			return apikey.Config{EnableMetadata: true, Location: apikey.InSecondaryStorage, SecondaryStorage: db.NewMemoryKV()}
		},
		"both": func() apikey.Config {
			return apikey.Config{EnableMetadata: true, Location: apikey.InBoth, SecondaryStorage: db.NewMemoryKV()}
		},
	}
}

func eachStore(t *testing.T, f func(t *testing.T, s *site)) {
	t.Helper()
	for name, c := range stores() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { f(t, newSite(t, c())) })
		})
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, s *site) {
		k := s.create(t, apikey.CreateInput{Name: "2024-01-01T00:00:00Z", Metadata: body{"constructor": "acme", "since": "2025-06-01T00:00:00Z"}, Permissions: access.Statements{"files": {"read", "write"}, "users": {"read"}}})
		got := s.mustVerify(t, k.Secret)
		if got.ID != k.ID || *got.Name != "2024-01-01T00:00:00Z" || !maps.Equal(got.Metadata.(body), body{"constructor": "acme", "since": "2025-06-01T00:00:00Z"}) || got.RequestCount != 1 || got.LastRequest == nil {
			t.Errorf("%+v", got)
		}
		for _, key := range []string{"", "invalid", k.Secret + "x", hashOf(k.Secret)} {
			_, err := s.verify(t, key)
			wantError(t, err, 401, apikey.ErrInvalidKey)
		}
		demand := func(key string, p access.Statements) error {
			_, err := s.keys.Verify(t.Context(), apikey.VerifyInput{Key: key, Permissions: p})
			return err
		}
		if err := demand(k.Secret, access.Statements{"files": {"read"}}); err != nil {
			t.Error(err)
		}
		wantError(t, demand(k.Secret, access.Statements{"files": {"delete"}}), 401, apikey.ErrKeyNotFound)
		wantError(t, demand(k.Secret, access.Statements{"other": {"read"}}), 401, apikey.ErrKeyNotFound)
		wantError(t, demand(k.Secret, access.Statements{}), 401, apikey.ErrKeyNotFound)
		wantError(t, demand(s.create(t, apikey.CreateInput{}).Secret, access.Statements{"files": {"read"}}), 401, apikey.ErrKeyNotFound)
	})
}

func TestVerifyEndpoint(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{RateLimit: betterauth.RateLimitRule{Max: 1, Window: time.Minute}})
	k := s.create(t, apikey.CreateInput{})
	verify := func(key string) apikey.VerifyResult {
		t.Helper()
		res, err := s.keys.API.Verify.Call(t.Context(), apikey.VerifyInput{Key: key})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := verify(k.Secret); !res.Valid || res.Error != nil || res.Key.ID != k.ID {
		t.Errorf("%+v", res)
	}
	if res := verify(k.Secret); res.Valid || res.Key != nil || res.Error.Code != "RATE_LIMITED" || res.Error.Message != "Rate limit exceeded." || res.Error.Details.TryAgainIn <= 0 {
		t.Errorf("%+v", res)
	}
	if res := verify("invalid"); res.Valid || res.Error.Code != "INVALID_API_KEY" || res.Error.Details != nil {
		t.Errorf("%+v", res)
	}
	s.user.Post(t, "/api-key/verify", body{"key": k.Secret}).Want(t, 404)
}

func TestExpiry(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, s *site) {
		k := s.create(t, apikey.CreateInput{ExpiresIn: 86_400})
		time.Sleep(24*time.Hour - time.Second)
		s.mustVerify(t, k.Secret)
		time.Sleep(time.Second + time.Millisecond)
		_, err := s.verify(t, k.Secret)
		if !errors.Is(err, apikey.ErrKeyExpired) && !errors.Is(err, apikey.ErrInvalidKey) { // the entry may expire first
			t.Error(err)
		}
		_, err = s.verify(t, k.Secret)
		wantError(t, err, 401, apikey.ErrInvalidKey) // removed
	})
}

// A store that forgets nothing still holds the key after it expired.
func TestExpiryWithoutTTL(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		kv := &recordingKV{MemoryKV: db.NewMemoryKV(), forever: true}
		s := newSite(t, apikey.Config{Location: apikey.InSecondaryStorage, SecondaryStorage: kv})
		k := s.create(t, apikey.CreateInput{ExpiresIn: 86_401})
		if ttl := kv.ttls["api-key:by-id:"+k.ID]; ttl != 86_401*time.Second {
			t.Errorf("ttl %v", ttl)
		}
		time.Sleep(86_402 * time.Second)
		_, err := s.verify(t, k.Secret)
		wantError(t, err, 401, apikey.ErrKeyExpired)
		if kv.Len() != 0 {
			t.Errorf("%d entries are left", kv.Len())
		}
	})
}

func TestRemaining(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, s *site) {
		k := s.create(t, apikey.CreateInput{Remaining: new(int64(2))})
		for want := range slices.Values([]int64{1, 0}) {
			if got := s.mustVerify(t, k.Secret); *got.Remaining != want {
				t.Errorf("remaining %d, want %d", *got.Remaining, want)
			}
		}
		if got := s.stored(t, k.ID); *got.Remaining != 0 {
			t.Errorf("stored %d", *got.Remaining)
		}
		_, err := s.verify(t, k.Secret)
		wantError(t, err, 429, apikey.ErrUsageExceeded)
		// It could not be used again, so it is gone.
		s.user.Get(t, "/api-key/get?id="+k.ID).WantError(t, 404, apikey.ErrKeyNotFound)
	})
}

func TestRefill(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, s *site) {
		const interval = time.Hour
		k := s.create(t, apikey.CreateInput{Remaining: new(int64(1)), RefillAmount: new(int64(3)), RefillInterval: new(interval.Milliseconds())})
		use := func(want int64) {
			t.Helper()
			if got := s.mustVerify(t, k.Secret); *got.Remaining != want {
				t.Errorf("remaining %d, want %d", *got.Remaining, want)
			}
		}
		refused := func() {
			t.Helper()
			_, err := s.verify(t, k.Secret)
			wantError(t, err, 429, apikey.ErrUsageExceeded)
		}
		use(0)
		refused()
		time.Sleep(interval / 2)
		refused()
		time.Sleep(interval/2 + time.Second)
		for range 2 { // cycles
			use(2)
			use(1)
			use(0)
			refused()
			time.Sleep(interval + time.Second)
		}
	})
}

func TestRateLimit(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, s *site) {
		k := s.create(t, apikey.CreateInput{RateLimitMax: new(int64(2)), RateLimitTimeWindow: new(int64(60_000)), Remaining: new(int64(5))})
		if got := s.mustVerify(t, k.Secret); got.RequestCount != 1 {
			t.Errorf("count %d", got.RequestCount)
		}
		time.Sleep(10 * time.Second)
		if got := s.mustVerify(t, k.Secret); got.RequestCount != 2 {
			t.Errorf("count %d", got.RequestCount)
		}
		time.Sleep(20 * time.Second)
		_, err := s.verify(t, k.Secret)
		wantError(t, err, 429, apikey.ErrRateLimited)
		if wait, ok := apikey.RetryAfter(err); !ok || wait != 40*time.Second {
			t.Errorf("retry after %v, %t", wait, ok)
		}
		if got := s.stored(t, k.ID); *got.Remaining != 3 || got.RequestCount != 2 {
			t.Errorf("a refused use counts: %+v", got)
		}
		// Exactly one window later the count goes on, after that it restarts.
		time.Sleep(40 * time.Second)
		_, err = s.verify(t, k.Secret)
		wantError(t, err, 429, apikey.ErrRateLimited)
		time.Sleep(time.Millisecond)
		if got := s.mustVerify(t, k.Secret); got.RequestCount != 1 || *got.Remaining != 2 {
			t.Errorf("%+v", got)
		}
	})
}

// A key without uses left takes no slot of the rate limit.
func TestExhaustedKeyTakesNoSlot(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, s *site) {
		hour := time.Hour.Milliseconds()
		k := s.create(t, apikey.CreateInput{Remaining: new(int64(1)), RefillAmount: new(int64(1)), RefillInterval: &hour, RateLimitMax: new(int64(2)), RateLimitTimeWindow: new(24 * hour)})
		s.mustVerify(t, k.Secret)
		for range 3 {
			_, err := s.verify(t, k.Secret)
			wantError(t, err, 429, apikey.ErrUsageExceeded)
		}
		if got := s.stored(t, k.ID); *got.Remaining != 0 || got.RequestCount != 1 {
			t.Errorf("%+v", got)
		}
		time.Sleep(time.Hour + time.Second)
		if got := s.mustVerify(t, k.Secret); *got.Remaining != 0 || got.RequestCount != 2 {
			t.Errorf("%+v", got)
		}
	})
}

func TestDisabledRateLimit(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, s *site) {
		k := s.create(t, apikey.CreateInput{RateLimitEnabled: new(false), RateLimitMax: new(int64(1))})
		for range 3 {
			if got := s.mustVerify(t, k.Secret); got.RequestCount != 0 || got.LastRequest == nil {
				t.Errorf("%+v", got)
			}
		}
	})
}

// Rows that another tool has written may have NULL in every column that allows
// it.
func TestSparseRow(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{})
	k := s.create(t, apikey.CreateInput{})
	set := db.Patch{}
	for _, c := range s.Schema().Table("apikey").Columns {
		if c.Nullable && c.Encode == nil {
			set[c.Name] = nil
		}
	}
	reset := func(set db.Patch) {
		if _, err := s.DB().UpdateAll[apikey.Key](t.Context(), set, db.Eq("id", k.ID)); err != nil {
			t.Fatal(err)
		}
	}
	reset(set)
	if got := s.mustVerify(t, k.Secret); !got.Enabled || !got.RateLimitEnabled || got.RequestCount != 0 {
		t.Errorf("%+v", got)
	}
	set["rateLimitMax"], set["rateLimitTimeWindow"], set["lastRequest"] = 2, 60_000, time.Now()
	reset(set)
	if got := s.mustVerify(t, k.Secret); got.RequestCount != 1 {
		t.Errorf("%+v", got)
	}
}

func TestConcurrentVerification(t *testing.T) {
	t.Parallel()
	databases := []string{"sqlite", "postgres"}
	for name, c := range stores() {
		for _, database := range databases {
			t.Run(name+"/"+database, func(t *testing.T) {
				t.Parallel()
				if name == "secondary" && database != "sqlite" {
					t.Skip("does not use the database")
				}
				const callers = 16
				var gate sync.WaitGroup
				gated := false
				c := c()
				// All callers read the key before the first one counts.
				c.Validate = func(context.Context, string) (bool, error) {
					if gated {
						gate.Done()
						gate.Wait()
					}
					return true, nil
				}
				s := &site{keys: apikey.New(c)}
				s.Instance = betterauthtest.Options{Database: betterauthtest.Database(database)}.New(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{s.keys} })
				s.userID = "user"
				burst := func(k *apikey.CreatedKey, want *betterauth.Error) (accepted int) {
					t.Helper()
					gated = true
					gate.Add(callers)
					errs := make(chan error, callers)
					for range callers {
						go func() {
							_, err := s.keys.Verify(t.Context(), apikey.VerifyInput{Key: k.Secret})
							errs <- err
						}()
					}
					for range callers {
						if err := <-errs; err == nil {
							accepted++
						} else if !errors.Is(err, want) {
							t.Error(err)
						}
					}
					gated = false
					return accepted
				}
				state := func(k *apikey.CreatedKey) *apikey.Key {
					t.Helper()
					got, err := s.keys.API.Update.Call(t.Context(), apikey.UpdateInput{KeyID: k.ID, UserID: s.userID, Name: new("x")})
					if err != nil {
						t.Fatal(err)
					}
					return &got
				}

				few := s.create(t, apikey.CreateInput{Remaining: new(int64(3)), RefillAmount: new(int64(1)), RefillInterval: new(int64(1 << 30)), RateLimitEnabled: new(false)})
				if n := burst(few, apikey.ErrUsageExceeded); n != 3 {
					t.Errorf("%d of 3 uses", n)
				}
				if got := state(few); *got.Remaining != 0 {
					t.Errorf("remaining %d", *got.Remaining)
				}

				limited := s.create(t, apikey.CreateInput{RateLimitMax: new(int64(5)), RateLimitTimeWindow: new(int64(60_000)), Remaining: new(int64(10))})
				if n := burst(limited, apikey.ErrRateLimited); n != 5 {
					t.Errorf("%d of 5 uses in the first window", n)
				}
				if n := burst(limited, apikey.ErrRateLimited); n != 0 {
					t.Errorf("%d uses beyond the limit", n)
				}
				if got := state(limited); got.RequestCount != 5 || *got.Remaining != 5 {
					t.Errorf("count %d, remaining %d", got.RequestCount, *got.Remaining)
				}
			})
		}
	}
}

// What changes while a key is being verified takes effect, and is not undone.
func TestChangesDuringVerification(t *testing.T) {
	t.Parallel()
	for name, c := range stores() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var during func()
			c := c()
			c.Validate = func(context.Context, string) (bool, error) {
				if f := during; f != nil {
					during = nil
					f()
				}
				return true, nil
			}
			s := newSite(t, c)
			update := func(k *apikey.CreatedKey, in apikey.UpdateInput) func() {
				return func() {
					in.KeyID, in.UserID = k.ID, s.userID
					if _, err := s.keys.API.Update.Call(t.Context(), in); err != nil {
						t.Error(err)
					}
				}
			}
			used := func(in apikey.CreateInput) *apikey.CreatedKey {
				t.Helper()
				k := s.create(t, in)
				s.mustVerify(t, k.Secret)
				return k
			}

			k := s.create(t, apikey.CreateInput{})
			during = update(k, apikey.UpdateInput{Enabled: new(false)})
			s.mustVerify(t, k.Secret) // the key was read before
			if s.stored(t, k.ID).Enabled {
				t.Error("the key is enabled again")
			}

			k = used(apikey.CreateInput{Remaining: new(int64(5))})
			during = update(k, apikey.UpdateInput{RateLimitMax: new(int64(1))})
			_, err := s.verify(t, k.Secret)
			wantError(t, err, 429, apikey.ErrRateLimited)
			if got := s.stored(t, k.ID); *got.RateLimitMax != 1 || got.RequestCount != 1 || *got.Remaining != 4 {
				t.Errorf("%+v", got)
			}

			k = used(apikey.CreateInput{Remaining: new(int64(5))})
			during = update(k, apikey.UpdateInput{RateLimitEnabled: new(false)})
			s.mustVerify(t, k.Secret)
			if got := s.stored(t, k.ID); got.RateLimitEnabled || got.RequestCount != 1 || *got.Remaining != 3 {
				t.Errorf("%+v", got)
			}

			k = s.create(t, apikey.CreateInput{RateLimitEnabled: new(false)})
			during = update(k, apikey.UpdateInput{RateLimitEnabled: new(true)})
			s.mustVerify(t, k.Secret)
			during = update(k, apikey.UpdateInput{Remaining: new(int64(5))})
			s.mustVerify(t, k.Secret)
			if got := s.stored(t, k.ID); got.RequestCount != 2 || *got.Remaining != 4 {
				t.Errorf("%+v", got)
			}

			k = s.create(t, apikey.CreateInput{})
			during = func() { s.user.Post(t, "/api-key/delete", body{"keyId": k.ID}).Want(t, 200) }
			if _, err := s.verify(t, k.Secret); err == nil {
				t.Error("a deleted key is valid")
			}
			s.user.Get(t, "/api-key/get?id="+k.ID).WantError(t, 404, apikey.ErrKeyNotFound)
			if c.Location != apikey.InDatabase {
				if _, ok, _ := c.SecondaryStorage.Get(t.Context(), "api-key:"+hashOf(k.Secret)); ok {
					t.Error("the deleted key was written back")
				}
			}
		})
	}
}

// Another server can change the row between reading it and counting a use.
func TestChangesDuringClaim(t *testing.T) {
	t.Parallel()
	var before func()
	s := newSite(t, apikey.Config{}, func(c *betterauth.Config) {
		c.Trace = func(ctx context.Context, op betterauth.Operation) (context.Context, func(betterauth.Outcome)) {
			if f := before; f != nil && op.Name == "db update apikey" {
				before = nil
				f()
			}
			return ctx, func(betterauth.Outcome) {}
		}
	})
	change := func(k *apikey.CreatedKey, set db.Patch) {
		before = func() {
			if _, err := s.DB().UpdateAll[apikey.Key](t.Context(), set, db.Eq("id", k.ID)); err != nil {
				t.Error(err)
			}
		}
	}
	k := s.create(t, apikey.CreateInput{Remaining: new(int64(5))})
	s.mustVerify(t, k.Secret)
	change(k, db.Patch{"rateLimitMax": 1})
	_, err := s.verify(t, k.Secret)
	if before != nil {
		t.Fatal("the change did not happen, so this test shows nothing")
	}
	wantError(t, err, 429, apikey.ErrRateLimited)

	change(k, db.Patch{"rateLimitEnabled": false})
	if _, err := s.DB().UpdateAll[apikey.Key](t.Context(), db.Patch{"rateLimitMax": 10}, db.Eq("id", k.ID)); err != nil {
		t.Fatal(err)
	}
	change(k, db.Patch{"rateLimitEnabled": false})
	s.mustVerify(t, k.Secret)
	if got := s.stored(t, k.ID); got.RequestCount != 1 || *got.Remaining != 3 {
		t.Errorf("%+v", got)
	}

	k = s.create(t, apikey.CreateInput{Remaining: new(int64(5)), RefillAmount: new(int64(5)), RefillInterval: new(int64(60_000))})
	if _, err := s.DB().UpdateAll[apikey.Key](t.Context(), db.Patch{"createdAt": time.Now().Add(-time.Hour)}, db.Eq("id", k.ID)); err != nil {
		t.Fatal(err)
	}
	change(k, db.Patch{"remaining": 100, "refillAmount": 100})
	if got := s.mustVerify(t, k.Secret); *got.Remaining != 99 || *got.RefillAmount != 100 {
		t.Errorf("%+v", got)
	}
}

func TestDeferUpdates(t *testing.T) {
	t.Parallel()
	for name, c := range stores() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				for _, background := range []bool{false, true} {
					c := c()
					c.DeferUpdates = true
					s := newSite(t, c, func(c *betterauth.Config) { c.Advanced.RunInBackground = background })
					k := s.create(t, apikey.CreateInput{Remaining: new(int64(10)), RateLimitMax: new(int64(2)), RateLimitTimeWindow: new(int64(60_000))})
					if got := s.mustVerify(t, k.Secret); *got.Remaining != 9 || got.RequestCount != 1 {
						t.Errorf("%+v", got)
					}
					synctest.Wait()
					if got := s.stored(t, k.ID); *got.Remaining != 9 || got.LastRequest == nil {
						t.Errorf("%+v", got)
					}
					s.mustVerify(t, k.Secret)
					synctest.Wait()
					_, err := s.verify(t, k.Secret)
					wantError(t, err, 429, apikey.ErrRateLimited)

					k = s.create(t, apikey.CreateInput{ExpiresIn: 86_400})
					if _, err := s.DB().UpdateAll[apikey.Key](t.Context(), db.Patch{"expiresAt": time.Now().Add(-time.Second)}, db.Eq("id", k.ID)); err != nil {
						t.Fatal(err)
					}
					if name == "database" {
						_, err = s.verify(t, k.Secret)
						wantError(t, err, 401, apikey.ErrKeyExpired)
						synctest.Wait()
						_, err = s.verify(t, k.Secret)
						wantError(t, err, 401, apikey.ErrInvalidKey)
					}
				}
			})
		})
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	calls := 0
	s := newSite(t, apikey.Config{Validate: func(_ context.Context, key string) (bool, error) {
		calls++
		if strings.HasPrefix(key, "broken") {
			return false, errors.New("validator failed")
		}
		return !strings.HasPrefix(key, "bad"), nil
	}})
	s.mustVerify(t, s.create(t, apikey.CreateInput{}).Secret)
	_, err := s.verify(t, s.create(t, apikey.CreateInput{Prefix: "bad"}).Secret)
	wantError(t, err, 401, apikey.ErrKeyNotFound)
	if calls != 2 {
		t.Errorf("%d calls", calls)
	}
	key := s.create(t, apikey.CreateInput{Prefix: "broken"}).Secret
	if _, err := s.verify(t, key); err == nil || err.Error() != "validator failed" {
		t.Error(err)
	}
	if res, err := s.keys.API.Verify.Call(t.Context(), apikey.VerifyInput{Key: key}); err != nil || res.Valid || res.Error.Code != "INVALID_API_KEY" {
		t.Errorf("%+v, %v", res, err)
	}
}
