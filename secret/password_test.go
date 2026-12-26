package secret

import (
	"context"
	"errors"
	"math"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestHasher(t *testing.T) {
	t.Parallel()
	h := NewHasher(HasherOptions{})
	hash := func(t *testing.T, password string) string {
		t.Helper()
		return must(h.Hash(t.Context(), password))
	}
	verify := func(t *testing.T, hash, password string) bool {
		t.Helper()
		return must(h.Verify(t.Context(), hash, password))
	}

	t.Run("format", func(t *testing.T) {
		t.Parallel()
		first, second := hash(t, "samePassword123!"), hash(t, "samePassword123!")
		if !regexp.MustCompile(`^[0-9a-f]{32}:[0-9a-f]{128}$`).MatchString(first) {
			t.Errorf("Hash = %q", first)
		}
		if first == second {
			t.Error("two hashes of a password are equal")
		}
	})
	t.Run("verify", func(t *testing.T) {
		t.Parallel()
		stored := hash(t, "CaseSensitivePassword123!")
		for password, want := range map[string]bool{
			"CaseSensitivePassword123!": true,
			"casesensitivepassword123!": false,
			"CASESENSITIVEPASSWORD123!": false,
			"wrongPassword456!":         false,
			"":                          false,
		} {
			if got := verify(t, stored, password); got != want {
				t.Errorf("Verify(%q) = %t, want %t", password, got, want)
			}
		}
	})
	for name, password := range map[string]string{"long": strings.Repeat("x", 10000), "unicode": "пароль123!", "empty": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if stored := hash(t, password); !verify(t, stored, password) || verify(t, stored, password+"!") {
				t.Error("round trip failed")
			}
		})
	}
	t.Run("vectors", func(t *testing.T) {
		t.Parallel()
		for _, v := range readVectors(t).Passwords {
			if !verify(t, v.Hash, v.Password) {
				t.Errorf("Verify(%.20q) = false", v.Password)
			}
			if verify(t, v.Hash, v.Password+"!") {
				t.Errorf("Verify(%.20q) accepts another password", v.Password)
			}
		}
	})
	t.Run("invalid hash", func(t *testing.T) {
		t.Parallel()
		for _, stored := range []string{"", ":", "salt", "salt:", ":key", "$2b$10$abcdefghijklmnopqrstuv"} {
			if ok, err := h.Verify(t.Context(), stored, "x"); ok || !errors.Is(err, ErrInvalidHash) {
				t.Errorf("Verify(%q) = %t, %v", stored, ok, err)
			}
		}
	})
}

func TestHasherWaits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := NewHasher(HasherOptions{Concurrency: 1})
		if !h.slots.TryAcquire(1) {
			t.Fatal("no slot")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		if _, err := h.Hash(ctx, "x"); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
			t.Errorf("Hash = %v after %v, want a timeout after a second", err, time.Since(start))
		}
		if err := h.VerifyDummy(ctx, "x"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("VerifyDummy = %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- h.VerifyDummy(t.Context(), "x") }()
		synctest.Wait()
		select {
		case <-done:
			t.Error("hashing exceeds the concurrency limit")
		default:
		}
		h.slots.Release(1)
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
}

func TestHasherCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewHasher(HasherOptions{}).Hash(ctx, "x"); !errors.Is(err, context.Canceled) {
		t.Errorf("Hash = %v, want context.Canceled", err)
	}
}

func TestDefaultConcurrency(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		procs int
		limit int64
		want  int
	}{
		{8, math.MaxInt64, 8},
		{8, 1 << 30, 8},
		{8, 512 << 20, 4},
		{8, 64 << 20, 1},
		{1, 0, 1},
	} {
		if got := defaultConcurrency(tt.procs, tt.limit); got != tt.want {
			t.Errorf("defaultConcurrency(%d, %d) = %d, want %d", tt.procs, tt.limit, got, tt.want)
		}
	}
}

func BenchmarkHash(b *testing.B) {
	h := NewHasher(HasherOptions{})
	b.ReportAllocs()
	for b.Loop() {
		must(h.Hash(b.Context(), "correct horse battery staple"))
	}
}
