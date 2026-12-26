package otp_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/otp"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// stores are the places a code can be in.
var stores = []struct {
	name      string
	opts      betterauthtest.Options
	configure func(c *betterauth.Config)
}{
	{"memory", betterauthtest.Options{Database: "memory"}, nil},
	{"sqlite", betterauthtest.Options{Database: "sqlite"}, nil},
	{"postgres", betterauthtest.Options{Database: "postgres"}, nil},
	{"custom ids", betterauthtest.Options{Database: "sqlite"}, func(c *betterauth.Config) {
		var n atomic.Int64
		c.Advanced.IDs = db.CustomIDs(func(string) string { return "id-" + time.Unix(n.Add(1), 0).UTC().Format("150405") })
	}},
	{"secondary", betterauthtest.Options{}, func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() }},
	{"mirrored", betterauthtest.Options{}, func(c *betterauth.Config) {
		c.SecondaryStorage = db.NewMemoryKV()
		c.Verification.StoreInDatabase = true
	}},
	{"hashed identifiers", betterauthtest.Options{}, func(c *betterauth.Config) {
		c.Verification.Identifiers = map[string]secret.Storage{"": secret.Hashed}
	}},
}

const key = "test-otp-ada@example.com"

func newCodes(t *testing.T, opts betterauthtest.Options, configure ...func(*betterauth.Config)) *otp.Codes {
	t.Helper()
	opts.DisableTestUser = true
	srv := opts.New(t, configure...)
	return &otp.Codes{Auth: srv.Auth, ExpiresIn: 5 * time.Minute, MaxAttempts: 3}
}

func eachStore(t *testing.T, test func(t *testing.T, c *otp.Codes)) {
	for _, s := range stores {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			test(t, newCodes(t, s.opts, s.configure))
		})
	}
}

func issue(t *testing.T, c *otp.Codes, code string) {
	t.Helper()
	got, err := c.Issue(t.Context(), key, code)
	if err != nil || got != code {
		t.Fatalf("Issue = %q, %v, want %q", got, err, code)
	}
}

func want(t *testing.T, what string, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("%s: error %v, want %v", what, err, target)
	}
}

func stored(t *testing.T, c *otp.Codes) string {
	t.Helper()
	v, err := c.Auth.Verifications.Get(t.Context(), key)
	if errors.Is(err, db.ErrNotFound) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return v.Value
}

func TestAttempts(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, c *otp.Codes) {
		ctx := t.Context()
		want(t, "no code", c.Spend(ctx, key, "111111"), otp.ErrNotFound)

		issue(t, c, "111111")
		want(t, "wrong", c.Spend(ctx, key, "000000"), otp.ErrWrong)
		if got := stored(t, c); got != "111111:1" {
			t.Errorf("stored value %q after a wrong guess", got)
		}
		want(t, "check", c.Check(ctx, key, "111111"), nil)
		if got := stored(t, c); got != "111111:1" {
			t.Errorf("stored value %q after a check", got)
		}
		want(t, "wrong check", c.Check(ctx, key, "000000"), otp.ErrWrong)
		want(t, "right", c.Spend(ctx, key, "111111"), nil)
		want(t, "used", c.Spend(ctx, key, "111111"), otp.ErrNotFound)

		issue(t, c, "222222")
		for range 3 {
			want(t, "wrong", c.Spend(ctx, key, "000000"), otp.ErrWrong)
		}
		want(t, "right, too late", c.Spend(ctx, key, "222222"), otp.ErrTooManyAttempts)
		want(t, "gone", c.Spend(ctx, key, "222222"), otp.ErrNotFound)

		issue(t, c, "333333")
		issue(t, c, "444444")
		want(t, "replaced", c.Spend(ctx, key, "333333"), otp.ErrWrong)
		want(t, "latest", c.Spend(ctx, key, "444444"), nil)
	})
}

// A burst of guesses must not get more tries than guesses one after another.
func TestConcurrentGuesses(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, c *otp.Codes) {
		var compared atomic.Int64
		c.Storage.Hash = func(_ context.Context, code string) (string, error) {
			compared.Add(1)
			return "stored-" + code, nil
		}
		issue(t, c, "111111")
		compared.Store(0)

		var wg sync.WaitGroup
		var wrong, exhausted atomic.Int64
		for range 40 {
			wg.Go(func() {
				switch err := c.Spend(t.Context(), key, "000000"); {
				case errors.Is(err, otp.ErrWrong):
					wrong.Add(1)
				case errors.Is(err, otp.ErrTooManyAttempts):
					exhausted.Add(1)
				case errors.Is(err, otp.ErrTaken), errors.Is(err, otp.ErrNotFound):
				default:
					t.Errorf("Spend: %v", err)
				}
			})
		}
		wg.Wait()
		if n := compared.Load(); n > 3 || n != wrong.Load() {
			t.Errorf("%d guesses were compared and %d counted, with 3 attempts", n, wrong.Load())
		}
		if exhausted.Load() > 1 {
			t.Errorf("%d requests found the attempts used up, but the first deletes the code", exhausted.Load())
		}
		// Attempts that are left are the ones that were not used.
		for range 3 - wrong.Load() {
			want(t, "wrong", c.Spend(t.Context(), key, "000000"), otp.ErrWrong)
		}
		if err := c.Spend(t.Context(), key, "111111"); err == nil {
			t.Error("the code was accepted after its attempts were used up")
		}
	})
}

func TestConcurrentUse(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, c *otp.Codes) {
		for range 5 {
			issue(t, c, "111111")
			var wg sync.WaitGroup
			var accepted atomic.Int64
			for range 20 {
				wg.Go(func() {
					switch err := c.Spend(t.Context(), key, "111111"); {
					case err == nil:
						accepted.Add(1)
					case errors.Is(err, otp.ErrTaken), errors.Is(err, otp.ErrNotFound):
					default:
						t.Errorf("Spend: %v", err)
					}
				})
			}
			wg.Wait()
			if n := accepted.Load(); n != 1 {
				t.Fatalf("the code was accepted %d times", n)
			}
		}
	})
}

// hold returns a storage whose comparison of a code waits until release is
// called, after another request may have done something.
func hold(code string) (s otp.Storage, started <-chan struct{}, release func()) {
	begin, end := make(chan struct{}), make(chan struct{})
	var once sync.Once
	s.Hash = func(ctx context.Context, given string) (string, error) {
		if given == code {
			wait := false
			once.Do(func() { wait = true })
			if wait {
				close(begin)
				select {
				case <-end:
				case <-ctx.Done():
					return "", ctx.Err()
				}
			}
		}
		return "stored-" + given, nil
	}
	return s, begin, func() { close(end) }
}

// While one request compares a guess, others have nothing to compare with, and a
// code that is issued meanwhile replaces the old one.
func TestIssueDuringComparison(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, guess string
		check       bool
		want        error
	}{
		{"wrong guess", "000000", false, otp.ErrWrong},
		{"wrong check", "000000", true, otp.ErrWrong},
		{"right check", "111111", true, otp.ErrTaken},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			eachStore(t, func(t *testing.T, c *otp.Codes) {
				plain := otp.Storage{Hash: func(_ context.Context, code string) (string, error) { return "stored-" + code, nil }}
				c.Storage = plain
				issue(t, c, "111111")
				slow := *c
				storage, started, release := hold(test.guess)
				slow.Storage = storage
				result := make(chan error, 1)
				go func() {
					if test.check {
						result <- slow.Check(t.Context(), key, test.guess)
					} else {
						result <- slow.Spend(t.Context(), key, test.guess)
					}
				}()
				<-started
				if err := c.Spend(t.Context(), key, "111111"); !errors.Is(err, otp.ErrNotFound) {
					t.Errorf("a second request got %v while the first held the code", err)
				}
				issue(t, c, "222222")
				release()
				want(t, "first request", <-result, test.want)
				if got := stored(t, c); got != "stored-222222:0" {
					t.Errorf("stored value %q", got)
				}
				want(t, "old code", c.Spend(t.Context(), key, "111111"), otp.ErrWrong)
				want(t, "new code", c.Spend(t.Context(), key, "222222"), nil)
			})
		})
	}
}

// The server that issues the new code may have a clock behind the one that
// checks the old one.
func TestIssueWithSlowClock(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, c *otp.Codes) {
		storage, started, release := hold("000000")
		c.Storage = storage
		issue(t, c, "111111")
		result := make(chan error, 1)
		go func() { result <- c.Spend(t.Context(), key, "000000") }()
		<-started
		past := time.Now().Add(-2 * time.Second)
		err := c.Auth.Verifications.Create(t.Context(), &betterauth.Verification{
			Identifier: key, Value: "stored-222222:0", ExpiresAt: past.Add(5 * time.Minute), CreatedAt: past, UpdatedAt: past,
		})
		if err != nil {
			t.Fatal(err)
		}
		release()
		want(t, "wrong guess", <-result, otp.ErrWrong)
		if got := stored(t, c); got != "stored-222222:0" {
			t.Errorf("stored value %q", got)
		}
		want(t, "new code", c.Spend(t.Context(), key, "222222"), nil)
	})
}

// arrive returns a hook that holds the first two inserts until both are there.
func arrive() func(context.Context, *betterauth.Verification) error {
	var n atomic.Int64
	both := make(chan struct{})
	return func(ctx context.Context, _ *betterauth.Verification) error {
		switch n.Add(1) {
		case 1:
			select {
			case <-both:
			case <-ctx.Done():
				return ctx.Err()
			}
		case 2:
			close(both)
		}
		return nil
	}
}

func TestConcurrentIssue(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		database string
		storage  otp.Storage
		unique   bool
		valid    int // how many of the two codes that are sent are accepted
	}{
		{"both send the same code", "sqlite", otp.Storage{Encrypted: true}, false, 2},
		{"both send the same code on postgres", "postgres", otp.Storage{}, false, 2},
		{"unique identifiers", "sqlite", otp.Storage{Encrypted: true}, true, 2},
		{"one code is valid if they are hashed", "sqlite", otp.Storage{Hashed: true}, false, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			c := newCodes(t, betterauthtest.Options{Database: betterauthtest.Database(test.database)}, func(c *betterauth.Config) {
				c.DatabaseHooks.Verification.BeforeCreate = arrive()
				if test.unique {
					c.Verification.Table.Indexes = []db.Index{{Columns: []string{"identifier"}, Unique: true}}
				}
			})
			c.Storage = test.storage
			sent := make([]string, 2)
			var wg sync.WaitGroup
			for i, code := range []string{"111111", "222222"} {
				wg.Go(func() {
					var err error
					if sent[i], err = c.Issue(t.Context(), key, code); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			valid := 0
			for _, code := range sent {
				if c.Check(t.Context(), key, code) == nil {
					valid++
				}
			}
			if valid != test.valid {
				t.Errorf("%d of the codes %q are valid, want %d", valid, sent, test.valid)
			}
		})
	}
}

func TestVeto(t *testing.T) {
	t.Parallel()
	var refuseCreate, refuseUpdate atomic.Bool
	refuse := func(b *atomic.Bool) error {
		if b.Load() {
			return betterauth.ErrCancelWrite
		}
		return nil
	}
	c := newCodes(t, betterauthtest.Options{}, func(c *betterauth.Config) {
		c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error { return refuse(&refuseCreate) }
		c.DatabaseHooks.Verification.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.Verification]) error { return refuse(&refuseUpdate) }
	})
	ctx := t.Context()
	issue(t, c, "111111")
	refuseUpdate.Store(true)
	if code, err := c.Reuse(ctx, key); code != "" || err != nil {
		t.Errorf("Reuse = %q, %v although its life was not extended", code, err)
	}
	refuseCreate.Store(true)
	want(t, "check", c.Check(ctx, key, "111111"), betterauth.ErrCancelWrite)
	if got := stored(t, c); got != "" {
		t.Errorf("stored value %q", got)
	}
	_, err := c.Issue(ctx, key, "222222")
	want(t, "issue", err, betterauth.ErrCancelWrite)
	want(t, "store", c.Store(ctx, key, "222222"), betterauth.ErrCancelWrite)

	refuseCreate.Store(false)
	refuseUpdate.Store(false)
	issue(t, c, "333333")
	refuseCreate.Store(true)
	want(t, "wrong guess", c.Spend(ctx, key, "000000"), otp.ErrWrong)
	want(t, "not restored", c.Spend(ctx, key, "333333"), otp.ErrNotFound)
}

func TestExpiryAndReuse(t *testing.T) {
	t.Parallel()
	for _, kv := range []bool{false, true} {
		name := "database"
		if kv {
			name = "secondary"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c := newCodes(t, betterauthtest.Options{}, func(c *betterauth.Config) {
					if kv {
						c.SecondaryStorage = db.NewMemoryKV()
					}
				})
				ctx := t.Context()
				reuse := func(want string) {
					t.Helper()
					if got, err := c.Reuse(ctx, key); got != want || err != nil {
						t.Fatalf("Reuse = %q, %v, want %q", got, err, want)
					}
				}
				reuse("")
				issue(t, c, "111111")
				time.Sleep(4 * time.Minute)
				reuse("111111")
				time.Sleep(4 * time.Minute)
				if code, ok, err := c.Peek(ctx, key); code != "111111" || !ok || err != nil {
					t.Errorf("Peek = %q, %v, %v", code, ok, err)
				}
				time.Sleep(2 * time.Minute)
				expired := otp.ErrExpired
				if kv {
					expired = otp.ErrNotFound // the store has dropped it
				}
				want(t, "expired", c.Spend(ctx, key, "111111"), expired)
				reuse("")
				_, _, err := c.Peek(ctx, key)
				want(t, "peek", err, otp.ErrNotFound)

				// Attempts survive, and a code without any is not sent again.
				issue(t, c, "222222")
				want(t, "wrong", c.Spend(ctx, key, "0"), otp.ErrWrong)
				want(t, "wrong", c.Spend(ctx, key, "0"), otp.ErrWrong)
				reuse("222222")
				want(t, "wrong", c.Spend(ctx, key, "0"), otp.ErrWrong)
				reuse("")
				want(t, "right, too late", c.Spend(ctx, key, "222222"), otp.ErrTooManyAttempts)
			})
		})
	}
}

func TestStorage(t *testing.T) {
	t.Parallel()
	custom := func(_ context.Context, s string) (string, error) { return "custom:" + s, nil }
	for _, test := range []struct {
		name     string
		storage  otp.Storage
		want     string // "" for one that is not known
		readable bool
	}{
		{"plain", otp.Storage{}, "123456:0", true},
		{"hashed", otp.Storage{Hashed: true}, "jZae727K08KaOmKSgOaGzww_XVqGr_PKEgIMkjrcbJI:0", false},
		{"encrypted", otp.Storage{Encrypted: true}, "", true},
		{"custom hash", otp.Storage{Hash: custom}, "custom:123456:0", false},
		{"custom cipher", otp.Storage{Encrypt: custom, Decrypt: func(_ context.Context, s string) (string, error) {
			return strings.TrimPrefix(s, "custom:"), nil
		}}, "custom:123456:0", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			c := newCodes(t, betterauthtest.Options{})
			c.Storage = test.storage
			if err := c.Storage.Validate(); err != nil {
				t.Fatal(err)
			}
			issue(t, c, "123456")
			value := stored(t, c)
			if test.want != "" && value != test.want || test.want == "" && strings.Contains(value, "123456") {
				t.Errorf("stored value %q, want %q", value, test.want)
			}
			code, ok, err := c.Peek(t.Context(), key)
			if ok != test.readable || err != nil || ok && code != "123456" {
				t.Errorf("Peek = %q, %v, %v", code, ok, err)
			}
			want(t, "wrong", c.Spend(t.Context(), key, "123457"), otp.ErrWrong)
			want(t, "stored form", c.Spend(t.Context(), key, strings.TrimSuffix(value, ":0")), map[bool]error{true: nil, false: otp.ErrWrong}[test.name == "plain"])
			if test.name != "plain" {
				want(t, "right", c.Spend(t.Context(), key, "123456"), nil)
			}
		})
	}

	fail := errors.New("no key")
	broken := func(context.Context, string) (string, error) { return "", fail }
	c := newCodes(t, betterauthtest.Options{})
	c.Storage = otp.Storage{Hash: broken}
	_, err := c.Issue(t.Context(), key, "1")
	want(t, "issue", err, fail)
	for _, s := range []otp.Storage{{Hashed: true, Encrypted: true}, {Encrypt: broken}, {Decrypt: broken}, {Hash: broken, Hashed: true}} {
		if s.Validate() == nil {
			t.Errorf("Validate accepts %+v", s)
		}
	}
}

// Values that another version or a mistake left behind must not get endless
// attempts.
func TestDamagedCounter(t *testing.T) {
	t.Parallel()
	c := newCodes(t, betterauthtest.Options{})
	for _, value := range []string{"123456:x", "123456:-5", "123456"} {
		issue(t, c, "123456")
		if _, err := c.Auth.Verifications.Update(t.Context(), key, db.Patch{"value": value}); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			want(t, "wrong", c.Spend(t.Context(), key, "0"), otp.ErrWrong)
		}
		want(t, "right, too late", c.Spend(t.Context(), key, "123456"), otp.ErrTooManyAttempts)
	}
}

func TestDigits(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for range 100 {
		code := otp.Digits(8)
		if len(code) != 8 || strings.Trim(code, "0123456789") != "" {
			t.Fatalf("Digits(8) = %q", code)
		}
		seen[code] = true
	}
	if len(seen) < 99 {
		t.Errorf("100 codes, only %d different ones", len(seen))
	}
}
