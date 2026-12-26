package betterauth_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// verificationStore is one of the places values can live in.
type verificationStore struct {
	name       string
	kv, stored bool
}

var verificationStores = []verificationStore{{"database", false, true}, {"secondary", true, false}, {"both", true, true}}

func (s verificationStore) server(t testing.TB, configure ...func(*betterauth.Config)) (*betterauthtest.Instance, *sessionKV) {
	t.Helper()
	var kv *sessionKV
	srv := betterauthtest.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		if s.kv {
			kv = newSessionKV()
			c.SecondaryStorage = kv
			c.Verification.StoreInDatabase = s.stored
		}
	}}, configure...)...)
	return srv, kv
}

func forVerificationStores(t *testing.T, f func(t *testing.T, s verificationStore)) {
	for _, s := range verificationStores {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			f(t, s)
		})
	}
}

func addVerification(t testing.TB, srv *betterauthtest.Instance, identifier, value string, ttl time.Duration) *betterauth.Verification {
	t.Helper()
	v := &betterauth.Verification{Identifier: identifier, Value: value, ExpiresAt: time.Now().Add(ttl)}
	if err := srv.Verifications.Create(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	return v
}

func wantVerification(t testing.TB, v *betterauth.Verification, err error, value string) {
	t.Helper()
	switch {
	case value == "" && (v != nil || !errors.Is(err, db.ErrNotFound)):
		t.Errorf("got %+v, %v, want none", v, err)
	case value != "" && (err != nil || v.Value != value):
		t.Errorf("got %+v, %v, want %q", v, err, value)
	}
}

func hashedIdentifiers(c *betterauth.Config) {
	c.Verification.Identifiers = map[string]secret.Storage{"": secret.Hashed}
}

func TestVerificationsLifecycle(t *testing.T) {
	t.Parallel()
	forVerificationStores(t, func(t *testing.T, store verificationStore) {
		for name, configure := range map[string]func(*betterauth.Config){"plain": nil, "hashed": hashedIdentifiers} {
			t.Run(name, func(t *testing.T) {
				srv, kv := store.server(t, configure)
				ctx := t.Context()
				before := 0
				if kv != nil {
					before = kv.Len()
				}
				v := addVerification(t, srv, "magic:1", "one", time.Minute)
				if v.Identifier != "magic:1" || v.CreatedAt.IsZero() || v.ID == "" {
					t.Errorf("value %+v", v)
				}
				got, err := srv.Verifications.Get(ctx, "magic:1")
				wantVerification(t, got, err, "one")
				if got.Identifier != "magic:1" || !got.ExpiresAt.Equal(v.ExpiresAt.Truncate(time.Millisecond)) || !got.CreatedAt.Equal(v.CreatedAt) {
					t.Errorf("got %+v, want %+v", got, v)
				}
				if kv != nil && kv.has("verification:magic:1") != (configure == nil) {
					t.Error("the identifier is not stored as configured")
				}
				later := time.Now().Add(time.Hour).UTC().Truncate(time.Millisecond)
				got, err = srv.Verifications.Update(ctx, "magic:1", db.Patch{"value": "two", "expiresAt": later})
				wantVerification(t, got, err, "two")
				got, err = srv.Verifications.Get(ctx, "magic:1")
				wantVerification(t, got, err, "two")
				if !got.ExpiresAt.Equal(later) {
					t.Errorf("expires at %v, want %v", got.ExpiresAt, later)
				}
				got, err = srv.Verifications.Take(ctx, "magic:1")
				wantVerification(t, got, err, "two")
				got, err = srv.Verifications.Take(ctx, "magic:1")
				wantVerification(t, got, err, "")
				got, err = srv.Verifications.Get(ctx, "magic:1")
				wantVerification(t, got, err, "")
				got, err = srv.Verifications.Update(ctx, "magic:1", db.Patch{"value": "three"})
				wantVerification(t, got, err, "")

				addVerification(t, srv, "magic:2", "x", time.Minute)
				for range 2 {
					if err := srv.Verifications.Delete(ctx, "magic:2"); err != nil {
						t.Fatal(err)
					}
				}
				got, err = srv.Verifications.Get(ctx, "magic:2")
				wantVerification(t, got, err, "")
				if kv != nil && kv.Len() != before {
					t.Errorf("%d keys are left", kv.Len()-before)
				}
			})
		}
	})
}

func TestVerificationsIdentifiers(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Verification.Identifiers = map[string]secret.Storage{
			"":              secret.Hashed,
			"plain:":        nil,
			"plain:custom:": secret.HashedBy(func(_ context.Context, s string) (string, error) { return "h(" + s + ")", nil }),
			"broken:":       secret.HashedBy(func(context.Context, string) (string, error) { return "", errors.New("no key") }),
		}
	})
	ctx := t.Context()
	for identifier, stored := range map[string]string{
		"token:1":        "", // hashed
		"plain:1":        "plain:1",
		"plain:custom:1": "h(plain:custom:1)",
	} {
		addVerification(t, srv, identifier, identifier, time.Minute)
		row, err := srv.DB().First[betterauth.Verification](ctx, db.Eq("value", identifier))
		if err != nil {
			t.Fatal(err)
		}
		if stored == "" {
			if row.Identifier == identifier || len(row.Identifier) != 43 || strings.ContainsAny(row.Identifier, "+/=") {
				t.Errorf("%s is stored as %q", identifier, row.Identifier)
			}
		} else if row.Identifier != stored {
			t.Errorf("%s is stored as %q, want %q", identifier, row.Identifier, stored)
		}
		got, err := srv.Verifications.Take(ctx, identifier)
		wantVerification(t, got, err, identifier)
	}
	if err := srv.Verifications.Create(ctx, &betterauth.Verification{Identifier: "broken:1", ExpiresAt: time.Now().Add(time.Hour)}); err == nil {
		t.Error("an identifier that cannot be hashed was stored")
	}
}

// Values from before hashing was turned on stay valid.
func TestVerificationsPlainFallback(t *testing.T) {
	t.Parallel()
	forVerificationStores(t, func(t *testing.T, store verificationStore) {
		srv, kv := store.server(t)
		cfg := betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Database: srv.Config().Database}
		cfg.Verification.StoreInDatabase = store.stored
		hashedIdentifiers(&cfg)
		if kv != nil {
			cfg.SecondaryStorage = kv
		}
		upgraded, err := betterauth.New(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		addVerification(t, srv, "old", "plain", time.Minute)
		got, err := upgraded.Verifications.Get(t.Context(), "old")
		wantVerification(t, got, err, "plain")
		got, err = upgraded.Verifications.Take(t.Context(), "old")
		wantVerification(t, got, err, "plain")
		got, err = srv.Verifications.Get(t.Context(), "old")
		wantVerification(t, got, err, "")
	})
}

func TestVerificationsTakeOnce(t *testing.T) {
	t.Parallel()
	forVerificationStores(t, func(t *testing.T, store verificationStore) {
		var before, after betterauthtest.Recorder[*betterauth.Verification]
		srv, _ := store.server(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification = betterauth.Hooks[betterauth.Verification]{BeforeDelete: before.Record, AfterDelete: after.Record}
		})
		for round := range 10 {
			before.Reset()
			after.Reset()
			addVerification(t, srv, "once", "token", time.Minute)
			var winners atomic.Int32
			var wg sync.WaitGroup
			start := make(chan struct{})
			for range 8 {
				wg.Go(func() {
					<-start
					v, err := srv.Verifications.Take(t.Context(), "once")
					if err == nil && v.Value == "token" {
						winners.Add(1)
					} else if !errors.Is(err, db.ErrNotFound) {
						t.Error(err)
					}
				})
			}
			close(start)
			wg.Wait()
			if winners.Load() != 1 {
				t.Fatalf("round %d: %d callers got the value", round, winners.Load())
			}
			if store.stored && (before.Len() != 1 || after.Len() != 1) {
				t.Fatalf("round %d: before ran %d times, after %d times", round, before.Len(), after.Len())
			}
		}
	})
}

func TestVerificationsTake(t *testing.T) {
	t.Parallel()
	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		forVerificationStores(t, func(t *testing.T, store verificationStore) {
			synctest.Test(t, func(t *testing.T) {
				srv, _ := store.server(t, func(c *betterauth.Config) { c.Verification.DisableCleanup = true })
				addVerification(t, srv, "expired", "x", 1500*time.Millisecond)
				time.Sleep(1600 * time.Millisecond)
				got, err := srv.Verifications.Take(t.Context(), "expired")
				wantVerification(t, got, err, "")
				got, err = srv.Verifications.Get(t.Context(), "expired")
				wantVerification(t, got, err, "")
			})
		})
	})
	t.Run("latest", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		ctx := t.Context()
		for i, value := range []string{"oldest", "newest", "middle"} {
			v := &betterauth.Verification{Identifier: "multi", Value: value, ExpiresAt: time.Now().Add(time.Minute), CreatedAt: time.Now().Add([]time.Duration{-3, -1, -2}[i] * time.Second)}
			if err := srv.Verifications.Create(ctx, v); err != nil {
				t.Fatal(err)
			}
		}
		got, err := srv.Verifications.Get(ctx, "multi")
		wantVerification(t, got, err, "newest")
		got, err = srv.Verifications.Update(ctx, "multi", db.Patch{"value": "changed"})
		wantVerification(t, got, err, "changed")
		got, err = srv.Verifications.Take(ctx, "multi")
		wantVerification(t, got, err, "changed")
		got, err = srv.Verifications.Take(ctx, "multi")
		wantVerification(t, got, err, "")
	})
	t.Run("a value issued meanwhile stays", func(t *testing.T) {
		t.Parallel()
		var srv *betterauthtest.Instance
		issued := false
		// The hook runs between reading and removing the first value.
		srv = betterauthtest.New(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeDelete = func(ctx context.Context, v *betterauth.Verification) error {
				if issued {
					return nil
				}
				issued = true
				return srv.Verifications.Create(ctx, &betterauth.Verification{
					Identifier: v.Identifier, Value: "second", ExpiresAt: time.Now().Add(time.Minute), CreatedAt: v.CreatedAt.Add(time.Millisecond),
				})
			}
		})
		addVerification(t, srv, "reissued", "first", time.Minute)
		got, err := srv.Verifications.Take(t.Context(), "reissued")
		wantVerification(t, got, err, "first")
		got, err = srv.Verifications.Get(t.Context(), "reissued")
		wantVerification(t, got, err, "second")
	})
	t.Run("veto", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeDelete = func(context.Context, *betterauth.Verification) error { return betterauth.ErrCancelWrite }
		})
		addVerification(t, srv, "veto", "x", time.Minute)
		got, err := srv.Verifications.Take(t.Context(), "veto")
		wantVerification(t, got, err, "")
		got, err = srv.Verifications.Get(t.Context(), "veto")
		wantVerification(t, got, err, "x")
	})
	t.Run("malformed copy", func(t *testing.T) {
		t.Parallel()
		srv, kv := verificationStores[1].server(t)
		for _, raw := range []string{"nonsense", "null", `{"value":"x","expiresAt":"never"}`, `{"value":"x"}`} {
			_ = kv.Set(t.Context(), "verification:bad", raw, time.Minute)
			got, err := srv.Verifications.Take(t.Context(), "bad")
			wantVerification(t, got, err, "")
		}
	})
	t.Run("rolled back", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		addVerification(t, srv, "rollback", "x", time.Minute)
		stop := errors.New("stop")
		err := srv.DB().InTx(t.Context(), func(ctx context.Context) error {
			if _, err := srv.Verifications.Take(ctx, "rollback"); err != nil {
				return err
			}
			return stop
		})
		if !errors.Is(err, stop) {
			t.Fatal(err)
		}
		got, err := srv.Verifications.Take(t.Context(), "rollback")
		wantVerification(t, got, err, "x")
	})
}

func TestVerificationsCleanup(t *testing.T) {
	t.Parallel()
	left := func(t *testing.T, srv *betterauthtest.Instance, identifier string) int {
		n, err := srv.DB().Count[betterauth.Verification](t.Context(), db.Eq("identifier", identifier))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	lookup := func(t *testing.T, srv *betterauthtest.Instance) {
		got, err := srv.Verifications.Get(t.Context(), "lookup")
		wantVerification(t, got, err, "")
	}
	t.Run("at most once a minute", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := betterauthtest.New(t)
			addVerification(t, srv, "first", "x", -time.Second)
			lookup(t, srv)
			if left(t, srv, "first") != 0 {
				t.Error("the first lookup did not clean up")
			}
			addVerification(t, srv, "second", "x", -time.Second)
			lookup(t, srv)
			if left(t, srv, "second") != 1 {
				t.Error("cleaned up again at once")
			}
			time.Sleep(61 * time.Second)
			lookup(t, srv)
			if left(t, srv, "second") != 0 {
				t.Error("not cleaned up after a minute")
			}
		})
	})
	t.Run("a lookup removes the expired values it finds", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		ctx := t.Context()
		lookup(t, srv)
		for _, v := range []betterauth.Verification{
			{Value: "valid", CreatedAt: time.Now().Add(-3 * time.Second), ExpiresAt: time.Now().Add(time.Minute)},
			{Value: "older", CreatedAt: time.Now().Add(-2 * time.Second), ExpiresAt: time.Now().Add(-2 * time.Second)},
			{Value: "stale", CreatedAt: time.Now().Add(-time.Second), ExpiresAt: time.Now().Add(-time.Second)},
		} {
			v.Identifier = "challenge"
			if err := srv.Verifications.Create(ctx, &v); err != nil {
				t.Fatal(err)
			}
		}
		for _, want := range []string{"stale", "valid", "valid"} {
			got, err := srv.Verifications.Get(ctx, "challenge")
			wantVerification(t, got, err, want)
		}
	})
	t.Run("hooks", func(t *testing.T) {
		t.Parallel()
		var before, after betterauthtest.Recorder[*betterauth.Verification]
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification = betterauth.Hooks[betterauth.Verification]{BeforeDelete: before.Record, AfterDelete: after.Record}
		})
		addVerification(t, srv, "hooked", "x", -time.Second)
		got, err := srv.Verifications.Get(t.Context(), "hooked")
		wantVerification(t, got, err, "x")
		if before.Len() != 1 || after.Len() != 1 {
			t.Errorf("before ran %d times, after %d times", before.Len(), after.Len())
		}
		got, err = srv.Verifications.Get(t.Context(), "hooked")
		wantVerification(t, got, err, "")
	})
	// The caller does not depend on it, and some databases abort a transaction when a
	// statement in it fails.
	t.Run("a transaction does not wait for it", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.AfterDelete = func(ctx context.Context, _ *betterauth.Verification) error {
				if db.InTransaction(ctx) {
					t.Error("cleaned up inside the transaction")
				}
				return errors.New("delete hook failed")
			}
		})
		addVerification(t, srv, "abandoned", "x", -time.Second)
		if err := srv.DB().InTx(t.Context(), func(ctx context.Context) error {
			_, err := srv.Verifications.Get(ctx, "abandoned")
			if n, err := srv.DB().Count[betterauth.Verification](ctx, db.Eq("identifier", "abandoned")); n != 1 || err != nil {
				t.Errorf("%d rows inside the transaction, %v", n, err)
			}
			return err
		}); err != nil {
			t.Error(err)
		}
		if left(t, srv, "abandoned") != 0 {
			t.Error("not cleaned up after the transaction")
		}
	})
	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Verification.DisableCleanup = true })
		addVerification(t, srv, "kept", "x", -time.Second)
		for range 2 {
			got, err := srv.Verifications.Get(t.Context(), "kept")
			wantVerification(t, got, err, "x")
		}
	})
}

// Flows that only take values clean up as well.
func TestVerificationsCleanupOnTake(t *testing.T) {
	t.Parallel()
	take := func(t *testing.T, srv *betterauthtest.Instance, ctx context.Context) {
		t.Helper()
		got, err := srv.Verifications.Take(ctx, "used")
		wantVerification(t, got, err, "fresh")
	}
	prepare := func(t *testing.T, configure func(*betterauth.Config)) *betterauthtest.Instance {
		t.Helper()
		srv := betterauthtest.Options{DisableTestUser: true}.New(t, configure)
		addVerification(t, srv, "abandoned", "x", -time.Second)
		addVerification(t, srv, "used", "fresh", time.Minute)
		return srv
	}
	left := func(t *testing.T, srv *betterauthtest.Instance) int {
		t.Helper()
		n, err := srv.DB().Count[betterauth.Verification](t.Context(), db.Eq("identifier", "abandoned"))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, disabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "removes", true: "keeps"}[disabled], func(t *testing.T) {
			t.Parallel()
			srv := prepare(t, func(c *betterauth.Config) { c.Verification.DisableCleanup = disabled })
			take(t, srv, t.Context())
			if got := left(t, srv) == 1; got != disabled {
				t.Errorf("left: %t", got)
			}
		})
	}
	t.Run("in a transaction", func(t *testing.T) {
		t.Parallel()
		var log bytes.Buffer
		srv := prepare(t, func(c *betterauth.Config) {
			c.Logger = slog.New(slog.NewTextHandler(&log, nil))
			c.DatabaseHooks.Verification.AfterDelete = func(ctx context.Context, v *betterauth.Verification) error {
				if v.Identifier != "abandoned" {
					return nil
				}
				if db.InTransaction(ctx) {
					t.Error("cleaned up inside the transaction")
				}
				return errors.New("delete hook failed")
			}
		})
		err := srv.DB().InTx(t.Context(), func(ctx context.Context) error {
			take(t, srv, ctx)
			if n, err := srv.DB().Count[betterauth.Verification](ctx, db.Eq("identifier", "abandoned")); n != 1 || err != nil {
				t.Errorf("%d rows inside the transaction, %v", n, err)
			}
			return nil
		})
		if err != nil || left(t, srv) != 0 || !strings.Contains(log.String(), "failed to remove expired verification values") {
			t.Errorf("error %v, left %d, log %s", err, left(t, srv), &log)
		}
	})
	t.Run("fails", func(t *testing.T) {
		t.Parallel()
		var log bytes.Buffer
		srv := prepare(t, func(c *betterauth.Config) {
			c.Logger = slog.New(slog.NewTextHandler(&log, nil))
			c.DatabaseHooks.Verification.BeforeDelete = func(_ context.Context, v *betterauth.Verification) error {
				if v.Identifier == "abandoned" {
					return errors.New("sweep failed")
				}
				return nil
			}
		})
		take(t, srv, t.Context())
		if !strings.Contains(log.String(), "failed to remove expired verification values") {
			t.Errorf("log %s", &log)
		}
	})
}

func TestVerificationsUpdateHooks(t *testing.T) {
	t.Parallel()
	forVerificationStores(t, func(t *testing.T, store verificationStore) {
		t.Run("veto", func(t *testing.T) {
			srv, kv := store.server(t, func(c *betterauth.Config) {
				c.DatabaseHooks.Verification.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.Verification]) error {
					return betterauth.ErrCancelWrite
				}
			})
			ctx := t.Context()
			addVerification(t, srv, "veto", "stored", time.Minute)
			if v, err := srv.Verifications.Update(ctx, "veto", db.Patch{"value": "changed"}); v != nil || !errors.Is(err, betterauth.ErrCancelWrite) {
				t.Errorf("got %+v, %v", v, err)
			}
			got, err := srv.Verifications.Get(ctx, "veto")
			wantVerification(t, got, err, "stored")
			if store.kv && store.stored {
				_ = kv.Delete(ctx, "verification:veto")
				got, err = srv.Verifications.Get(ctx, "veto")
				wantVerification(t, got, err, "stored")
			}
		})
		t.Run("after", func(t *testing.T) {
			for name, inTx := range map[string]bool{"alone": false, "in a transaction": true} {
				var srv *betterauthtest.Instance
				seen := []string{}
				fail := errors.New("after hook failed")
				srv, kv := store.server(t, func(c *betterauth.Config) {
					c.DatabaseHooks.Verification.AfterUpdate = func(ctx context.Context, v *betterauth.Verification) error {
						got, err := srv.Verifications.Get(ctx, "after")
						if err == nil {
							seen = append(seen, v.Value+"/"+got.Value)
						}
						return fail
					}
				})
				ctx := t.Context()
				addVerification(t, srv, "after", "stored", time.Minute)
				update := func(ctx context.Context) error {
					_, err := srv.Verifications.Update(ctx, "after", db.Patch{"value": "changed"})
					return err
				}
				var err error
				if inTx {
					err = srv.DB().InTx(ctx, update)
				} else {
					err = update(ctx)
				}
				if !errors.Is(err, fail) || len(seen) != 1 || seen[0] != "changed/changed" {
					t.Errorf("%s: hook saw %v, error %v", name, seen, err)
				}
				if kv != nil {
					var copied struct {
						Value string `json:"value"`
					}
					kv.decode(t, "verification:after", &copied)
					if copied.Value != "changed" {
						t.Errorf("%s: copy %+v", name, copied)
					}
				}
				seen = seen[:0]
				if _, err := srv.Verifications.Update(ctx, "missing", db.Patch{"value": "x"}); !errors.Is(err, db.ErrNotFound) || len(seen) != 0 {
					t.Errorf("%s: missing value: %v, hook saw %v", name, err, seen)
				}
			}
		})
	})
	t.Run("the copy cannot be written", func(t *testing.T) {
		t.Parallel()
		var after betterauthtest.Recorder[*betterauth.Verification]
		srv, kv := verificationStores[2].server(t, func(c *betterauth.Config) { c.DatabaseHooks.Verification.AfterUpdate = after.Record })
		addVerification(t, srv, "copy", "stored", time.Minute)
		down := errors.New("cache write failed")
		kv.failWhen(func(op, _ string) error {
			if op == "set" {
				return down
			}
			return nil
		})
		if _, err := srv.Verifications.Update(t.Context(), "copy", db.Patch{"value": "changed"}); !errors.Is(err, down) || after.Len() != 1 || after.Last(t).Value != "changed" {
			t.Errorf("error %v, hook ran %d times", err, after.Len())
		}
	})
	t.Run("the row is gone", func(t *testing.T) {
		t.Parallel()
		srv, _ := verificationStores[2].server(t)
		addVerification(t, srv, "gone", "stored", time.Minute)
		if _, err := srv.DB().Delete[betterauth.Verification](t.Context(), db.Eq("identifier", "gone")); err != nil {
			t.Fatal(err)
		}
		v, err := srv.Verifications.Update(t.Context(), "gone", db.Patch{"value": "changed"})
		wantVerification(t, v, err, "")
		v, err = srv.Verifications.Get(t.Context(), "gone")
		wantVerification(t, v, err, "stored")
	})
}

func TestVerificationsStorage(t *testing.T) {
	t.Parallel()
	forVerificationStores(t, func(t *testing.T, store verificationStore) {
		srv, kv := store.server(t)
		ctx := t.Context()
		v := addVerification(t, srv, "where", "x", 5*time.Minute)
		rows, err := srv.DB().Find[betterauth.Verification](ctx)
		if store.stored && (err != nil || len(rows) != 1) || !store.stored && !errors.Is(err, db.ErrUnknownTable) {
			t.Errorf("rows %v, %v", rows, err)
		}
		if kv == nil {
			return
		}
		if ttl := kv.ttl("verification:where"); ttl > 5*time.Minute || ttl < 5*time.Minute-2*time.Second || ttl%time.Second != 0 {
			t.Errorf("ttl %v", ttl)
		}
		var copied map[string]any
		kv.decode(t, "verification:where", &copied)
		const layout = "2006-01-02T15:04:05.000Z"
		if copied["identifier"] != "where" || copied["value"] != "x" || copied["expiresAt"] != v.ExpiresAt.UTC().Format(layout) || copied["createdAt"] != v.CreatedAt.Format(layout) {
			t.Errorf("copy %v", copied)
		}
		_ = kv.Delete(ctx, "verification:where")
		got, err := srv.Verifications.Get(ctx, "where")
		if store.stored {
			wantVerification(t, got, err, "x")
		} else {
			wantVerification(t, got, err, "")
		}
	})
}

func TestVerificationsReserve(t *testing.T) {
	t.Parallel()
	reserve := func(t *testing.T, srv *betterauthtest.Instance, identifier string, ttl time.Duration) bool {
		t.Helper()
		ok, err := srv.Verifications.Reserve(t.Context(), betterauth.Reservation{Identifier: identifier, Value: "used", ExpiresAt: time.Now().Add(ttl)})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	forVerificationStores(t, func(t *testing.T, store verificationStore) {
		for name, ids := range map[string]db.IDs{"random": db.RandomIDs, "uuid": db.UUIDs} {
			t.Run(name, func(t *testing.T) {
				srv, _ := store.server(t, func(c *betterauth.Config) { c.Advanced.IDs = ids })
				if !reserve(t, srv, "jti:1", time.Minute) || reserve(t, srv, "jti:1", time.Minute) || !reserve(t, srv, "jti:2", time.Minute) {
					t.Error("not exactly the first caller won")
				}
				got, err := srv.Verifications.Get(t.Context(), "jti:1")
				wantVerification(t, got, err, "used")

				var winners atomic.Int32
				var wg sync.WaitGroup
				for range 8 {
					wg.Go(func() {
						if ok, err := srv.Verifications.Reserve(t.Context(), betterauth.Reservation{Identifier: "race", Value: "x", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
							t.Error(err)
						} else if ok {
							winners.Add(1)
						}
					})
				}
				wg.Wait()
				if winners.Load() != 1 {
					t.Errorf("%d winners", winners.Load())
				}
				if err := srv.Verifications.Delete(t.Context(), "jti:1"); err != nil {
					t.Fatal(err)
				}
				if !reserve(t, srv, "jti:1", time.Minute) {
					t.Error("a released identifier cannot be claimed")
				}
			})
		}
		t.Run("expired", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv, _ := store.server(t)
				if !reserve(t, srv, "lock", 5*time.Second) || reserve(t, srv, "lock", 5*time.Second) {
					t.Error("first claim")
				}
				time.Sleep(6 * time.Second)
				if !reserve(t, srv, "lock", 5*time.Second) || reserve(t, srv, "lock", 5*time.Second) {
					t.Error("claim after the expiry")
				}
			})
		})
	})
	t.Run("serial ids do not guard", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Advanced.IDs = db.SerialIDs })
		for range 2 {
			if !reserve(t, srv, "jti", time.Minute) {
				t.Error("a claim failed")
			}
		}
	})
	t.Run("other failures", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if ok, err := srv.Verifications.Reserve(ctx, betterauth.Reservation{Identifier: "x", Value: "x", ExpiresAt: time.Now().Add(time.Minute)}); ok || !errors.Is(err, context.Canceled) {
			t.Errorf("%v, %v", ok, err)
		}
	})
}

func TestVerificationsCreateOrGet(t *testing.T) {
	t.Parallel()
	expires := func() time.Time { return time.Now().Add(time.Minute) }
	for name, tc := range map[string]struct {
		ids  db.IDs
		rows int
		id   string
	}{
		"random": {db.RandomIDs, 1, `^[\w-]{32}$`},
		"uuid":   {db.UUIDs, 1, `^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`},
		"custom": {db.CustomIDs(func(string) string { return "id-" + rand.Text() }), 2, "^id-"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Advanced.IDs = tc.ids })
			ctx := t.Context()
			first, err := srv.Verifications.CreateOrGet(ctx, &betterauth.Verification{Identifier: "otp", Value: "111111", ExpiresAt: expires()})
			wantVerification(t, first, err, "111111")
			if len(first.ID) > 36 || !regexp.MustCompile(tc.id).MatchString(first.ID) {
				t.Errorf("id %q", first.ID) // id columns have 36 characters on some databases
			}
			second, err := srv.Verifications.CreateOrGet(ctx, &betterauth.Verification{Identifier: "otp", Value: "222222", ExpiresAt: expires()})
			wantVerification(t, second, err, map[int]string{1: "111111", 2: "222222"}[tc.rows])
			if n, err := srv.DB().Count[betterauth.Verification](ctx); err != nil || n != tc.rows {
				t.Errorf("%d rows, want %d, %v", n, tc.rows, err)
			}
			if tc.rows == 1 {
				got, err := srv.Verifications.Get(ctx, "otp")
				wantVerification(t, got, err, "111111")
			}
		})
	}
	t.Run("restore", func(t *testing.T) {
		t.Parallel()
		forVerificationStores(t, func(t *testing.T, store verificationStore) {
			srv, _ := store.server(t, hashedIdentifiers)
			ctx := t.Context()
			addVerification(t, srv, "code", "123456:0", time.Minute)
			taken, err := srv.Verifications.Take(ctx, "code")
			wantVerification(t, taken, err, "123456:0")
			taken.Value = "123456:1"
			back, err := srv.Verifications.Restore(ctx, taken)
			wantVerification(t, back, err, "123456:1")
			got, err := srv.Verifications.Get(ctx, "code")
			wantVerification(t, got, err, "123456:1")
			if !got.CreatedAt.Equal(taken.CreatedAt) {
				t.Errorf("created at %v, want %v", got.CreatedAt, taken.CreatedAt)
			}

			if taken, err = srv.Verifications.Take(ctx, "code"); err != nil {
				t.Fatal(err)
			}
			addVerification(t, srv, "code", "654321:0", time.Minute)
			taken.Value = "123456:2"
			back, err = srv.Verifications.Restore(ctx, taken)
			wantVerification(t, back, err, "654321:0")
			got, err = srv.Verifications.Get(ctx, "code")
			wantVerification(t, got, err, "654321:0")
		})
	})
	t.Run("veto", func(t *testing.T) {
		t.Parallel()
		forVerificationStores(t, func(t *testing.T, store verificationStore) {
			srv, kv := store.server(t, func(c *betterauth.Config) {
				c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error { return betterauth.ErrCancelWrite }
			})
			v := &betterauth.Verification{Identifier: "x", Value: "x", ExpiresAt: expires()}
			if got, err := srv.Verifications.CreateOrGet(t.Context(), v); got != nil || !errors.Is(err, betterauth.ErrCancelWrite) {
				t.Errorf("got %+v, %v", got, err)
			}
			if err := srv.Verifications.Create(t.Context(), v); !errors.Is(err, betterauth.ErrCancelWrite) {
				t.Errorf("create: %v", err)
			}
			if kv != nil && kv.has("verification:x") {
				t.Error("the value was stored")
			}
		})
	})
}
