package db_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/db/dbtest"
)

func TestMemoryKV(t *testing.T) {
	t.Parallel()
	dbtest.TestKV(t, func(*testing.T) db.KV { return db.NewMemoryKV() })
	t.Run("Redacted", func(t *testing.T) {
		t.Parallel()
		dbtest.TestKV(t, func(*testing.T) db.KV { return db.RedactKV(db.NewMemoryKV()) })
	})
}

func TestMemoryKVSweepsExpiredEntries(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		kv := db.NewMemoryKV()
		for range 20 {
			for i := range 1000 {
				if err := kv.Set(t.Context(), fmt.Sprint(time.Now(), i), "v", time.Minute); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(time.Minute)
		}
		if n := kv.Len(); n > 3000 {
			t.Errorf("%d entries, although at most 1000 are alive", n)
		}
	})
}

const token = "secret-session-token"

// brokenKV fails every call with an error built from the arguments.
type brokenKV struct{ fail func(args ...string) error }

func (b brokenKV) Get(_ context.Context, key string) (string, bool, error) {
	return "", false, b.fail(key)
}
func (b brokenKV) Set(_ context.Context, key, value string, _ time.Duration) error {
	return b.fail(key, value)
}
func (b brokenKV) Delete(_ context.Context, key string) error { return b.fail(key) }
func (b brokenKV) GetAndDelete(_ context.Context, key string) (string, bool, error) {
	return "", false, b.fail(key)
}
func (b brokenKV) Increment(_ context.Context, key string, _ time.Duration) (int64, error) {
	return 0, b.fail(key)
}

// replyError keeps the failed command next to a harmless text.
type replyError struct {
	Command string
	Args    []string
	cause   error
}

func (e *replyError) Error() string { return "READONLY You can't write against a read only replica." }
func (e *replyError) Unwrap() error { return e.cause }

// leaks reports whether any usual way to print err shows the token.
func leaks(err error) bool {
	var log strings.Builder
	slog.New(slog.NewTextHandler(&log, nil)).Error("x", "error", err)
	slog.New(slog.NewJSONHandler(&log, nil)).Error("x", "error", err, "group", slog.AnyValue(err))
	b, _ := json.Marshal(err)
	for err := err; err != nil; err = errors.Unwrap(err) {
		fmt.Fprintf(&log, "%v %+v %#v %s", err, err, err, err)
	}
	return strings.Contains(log.String()+string(b), token) || strings.Contains(log.String(), "0x73, 0x65, 0x63, 0x72, 0x65, 0x74")
}

type bytesError struct{ Key []byte }

func (bytesError) Error() string { return "failed" }

// verboseError shows more with %+v, like errors that carry a stack trace.
type verboseError struct{}

func (verboseError) Error() string { return "failed" }

func (verboseError) Format(f fmt.State, _ rune) {
	fmt.Fprint(f, "failed")
	if f.Flag('+') {
		fmt.Fprint(f, " for ", token)
	}
}

func TestRedactKV(t *testing.T) {
	t.Parallel()
	replica := errors.New("replica")
	ctx := t.Context()
	calls := map[string]func(db.KV) error{
		"Get":          func(kv db.KV) error { _, _, err := kv.Get(ctx, token); return err },
		"GetAndDelete": func(kv db.KV) error { _, _, err := kv.GetAndDelete(ctx, token); return err },
		"Increment":    func(kv db.KV) error { _, err := kv.Increment(ctx, token, time.Minute); return err },
		"Set":          func(kv db.KV) error { return kv.Set(ctx, token, `{"token":"`+token+`"}`, time.Minute) },
		"Delete":       func(kv db.KV) error { return kv.Delete(ctx, token) },
	}
	for name, call := range calls {
		// The key is only in a field, as with clients that attach the command.
		err := call(db.RedactKV(brokenKV{func(args ...string) error {
			return &replyError{Command: name, Args: append([]string{"better-auth:" + args[0]}, args[1:]...), cause: replica}
		}}))
		if err == nil || leaks(err) || !errors.Is(err, replica) || err.Error() != "READONLY You can't write against a read only replica." {
			t.Errorf("%s with attached command: %v", name, err)
		}
		if re, ok := errors.AsType[*replyError](err); ok {
			t.Errorf("%s hands out the original: %v", name, re.Args)
		}
		// The whole command is in the text.
		err = call(db.RedactKV(brokenKV{func(args ...string) error {
			b, _ := json.Marshal(args)
			return fmt.Errorf("max requests limit exceeded, command was: %s: %w", b, replica)
		}}))
		if err == nil || leaks(err) || !errors.Is(err, replica) || !strings.HasPrefix(err.Error(), "max requests limit exceeded, command was: ") {
			t.Errorf("%s with the command in the text: %v", name, err)
		}
	}

	get := func(key string, fail func(string) error) error {
		_, _, err := db.RedactKV(brokenKV{func(args ...string) error { return fail(args[0]) }}).Get(ctx, key)
		return err
	}
	const mail = "verification:user@example.com"
	for _, tt := range []struct {
		name, key string
		fail      func(string) error
		want      string
	}{
		{"URL-encoded key", mail, func(k string) error { return errors.New("GET /get/" + url.QueryEscape(k) + " failed") }, "GET /get/[redacted] failed"},
		{"path-encoded key", mail, func(k string) error { return errors.New("GET /get/" + url.PathEscape(k) + " failed") }, "GET /get/[redacted] failed"},
		{"escaped key", "say \"hi\" \\ to", func(k string) error { return fmt.Errorf("bad key %q", k) }, `bad key "[redacted]"`},
		{"invalid UTF-8", "\xff\xfe" + token, func(k string) error { return errors.New("bad key " + k) }, "bad key [redacted]"},
		{"key is the whole text", "k", func(k string) error { return errors.New(k) }, "[redacted]"},
		{"short key elsewhere in the text", "1", func(string) error { return errors.New("connect 127.0.0.1:6379") }, "connect 127.0.0.1:6379"},
		{"short key in quotes", "1234", func(k string) error { return fmt.Errorf(`command was: ["get",%q]`, k) }, `command was: ["get",[redacted]]`},
		{"empty key", "", func(string) error { return errors.New("ERR") }, "ERR"},
		{"nested and joined", token, func(k string) error {
			return fmt.Errorf("outer: %w", errors.Join(errors.New("a"), fmt.Errorf("get %s", k)))
		}, "outer: a\nget [redacted]"},
	} {
		if err := get(tt.key, tt.fail); err == nil || err.Error() != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, err, tt.want)
		}
	}

	deep := error(&replyError{Args: []string{token}})
	for range 50 {
		deep = fmt.Errorf("wrapped: %w", deep)
	}
	for name, original := range map[string]error{
		"deeply nested": deep,
		"key as bytes":  bytesError{Key: []byte("prefix:" + token)},
		"verbose form":  verboseError{},
	} {
		if err := get(token, func(string) error { return original }); errors.Is(original, err) || leaks(err) || err.Error() != original.Error() {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Values are longer than the keys inside them.
	err := db.RedactKV(brokenKV{func(args ...string) error { return errors.New("SET " + args[0] + " " + args[1]) }}).
		Set(ctx, token, "before "+token+" after", 0)
	if err.Error() != "SET [redacted] [redacted]" {
		t.Errorf("value that contains the key: %v", err)
	}
	// An error without a secret keeps its identity.
	plain := &replyError{Command: "get"}
	if err := get(token, func(string) error { return plain }); err != error(plain) {
		t.Errorf("harmless error was replaced by %v", err)
	}
	if err := get(token, func(string) error { return nil }); err != nil {
		t.Errorf("success became %v", err)
	}
	once := db.RedactKV(db.NewMemoryKV())
	if db.RedactKV(once) != once {
		t.Error("a redacted store was wrapped again")
	}
}
