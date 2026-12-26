package db

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// KV is secondary storage: a key-value store with expiry, such as Redis, for
// sessions, verification values and rate limit counters. Keys and values are
// secrets. Implementations are safe for concurrent use and should not put them
// into errors; the server wraps every KV with [RedactKV] in any case.
type KV interface {
	// Get returns the value of key and whether it exists. A missing or expired
	// key is not an error.
	Get(ctx context.Context, key string) (value string, ok bool, err error)
	// Set stores a value. It expires after ttl, or never if ttl is not
	// positive.
	Set(ctx context.Context, key, value string, ttl time.Duration) error
	// Delete removes a key. A missing key is not an error.
	Delete(ctx context.Context, key string) error
	// GetAndDelete is an atomic Get and Delete: of concurrent callers, only
	// one receives the value.
	GetAndDelete(ctx context.Context, key string) (value string, ok bool, err error)
	// Increment atomically adds one to a counter and returns the new value. A
	// missing counter starts at zero and expires after ttl, which must be
	// positive. Later calls do not extend it.
	Increment(ctx context.Context, key string, ttl time.Duration) (int64, error)
}

// MemoryKV is a [KV] in the memory of the process, for tests and servers with
// one instance.
type MemoryKV struct {
	mu      sync.Mutex
	entries map[string]kvEntry
	sweepAt int
}

type kvEntry struct {
	value   string
	expires time.Time // zero for never
}

func (e kvEntry) expired(now time.Time) bool { return !e.expires.IsZero() && !now.Before(e.expires) }

// NewMemoryKV returns an empty store.
func NewMemoryKV() *MemoryKV { return &MemoryKV{entries: map[string]kvEntry{}, sweepAt: minSweep} }

const minSweep = 1024

// load returns a live entry. The caller holds the lock.
func (m *MemoryKV) load(key string, now time.Time) (kvEntry, bool) {
	e, ok := m.entries[key]
	if ok && e.expired(now) {
		delete(m.entries, key)
		return kvEntry{}, false
	}
	return e, ok
}

// store adds an entry and drops expired ones whenever the map has doubled, so
// keys that nobody reads again do not pile up.
func (m *MemoryKV) store(key, value string, ttl time.Duration, now time.Time) {
	e := kvEntry{value: value}
	if ttl > 0 {
		e.expires = now.Add(ttl)
	}
	m.entries[key] = e
	if len(m.entries) < m.sweepAt {
		return
	}
	for k, e := range m.entries {
		if e.expired(now) {
			delete(m.entries, k)
		}
	}
	m.sweepAt = max(minSweep, 2*len(m.entries))
}

// Get implements [KV].
func (m *MemoryKV) Get(ctx context.Context, key string) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.load(key, time.Now())
	return e.value, ok, nil
}

// Set implements [KV].
func (m *MemoryKV) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.store(key, value, ttl, time.Now())
	return nil
}

// Delete implements [KV].
func (m *MemoryKV) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, key)
	return nil
}

// GetAndDelete implements [KV].
func (m *MemoryKV) GetAndDelete(ctx context.Context, key string) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.load(key, time.Now())
	delete(m.entries, key)
	return e.value, ok, nil
}

// Increment implements [KV].
func (m *MemoryKV) Increment(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if ttl <= 0 {
		return 0, errors.New("db: increment needs a positive ttl")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	e, ok := m.load(key, now)
	if !ok {
		m.store(key, "1", ttl, now)
		return 1, nil
	}
	n, err := strconv.ParseInt(e.value, 10, 64)
	if err != nil {
		return 0, errors.New("db: value is not a counter")
	}
	n++
	e.value = strconv.FormatInt(n, 10)
	m.entries[key] = e
	return n, nil
}

// Len returns the number of entries, which may include expired ones.
func (m *MemoryKV) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

const (
	redacted = "[redacted]"
	// Shorter secrets, such as a counter of "1", are only replaced where they
	// are the whole text or quoted, so that they do not mangle addresses.
	minSecretLength = 8
)

type redactedKV struct{ kv KV }

// RedactKV returns a KV whose errors never carry the keys and values it was
// called with. Clients like to add the failed command to their errors, and
// errors reach logs and callers.
//
// An error without a secret is returned as it is. Any other one is replaced by
// one that keeps the rest of the text and still matches the same targets with
// errors.Is, but not with errors.As, since that would hand out the original.
func RedactKV(kv KV) KV {
	if r, ok := kv.(redactedKV); ok {
		return r
	}
	return redactedKV{kv}
}

func (r redactedKV) Get(ctx context.Context, key string) (string, bool, error) {
	v, ok, err := r.kv.Get(ctx, key)
	return v, ok, redactError(err, key)
}

func (r redactedKV) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	return redactError(r.kv.Set(ctx, key, value, ttl), key, value)
}

func (r redactedKV) Delete(ctx context.Context, key string) error {
	return redactError(r.kv.Delete(ctx, key), key)
}

func (r redactedKV) GetAndDelete(ctx context.Context, key string) (string, bool, error) {
	v, ok, err := r.kv.GetAndDelete(ctx, key)
	return v, ok, redactError(err, key)
}

func (r redactedKV) Increment(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	n, err := r.kv.Increment(ctx, key, ttl)
	return n, redactError(err, key)
}

// redactedError has no Unwrap, so nothing that prints an error chain can reach
// the original.
type redactedError struct {
	text string
	is   func(target error) bool
}

func (e *redactedError) Error() string        { return e.text }
func (e *redactedError) GoString() string     { return strconv.Quote(e.text) }
func (e *redactedError) Is(target error) bool { return e.is(target) }

func redactError(err error, args ...string) error {
	if err == nil {
		return nil
	}
	secrets := secretsOf(args)
	if !chainHas(err, secrets) {
		return err
	}
	text := secrets.redact(err.Error())
	if secrets.in(text) {
		text = "secondary storage operation failed"
	}
	return &redactedError{text: text, is: func(target error) bool { return errors.Is(err, target) }}
}

// chainHas reports whether err or an error it wraps shows a secret in one of
// the ways errors get printed.
func chainHas(err error, s secrets) bool {
	if s.in(err.Error()) || s.in(fmt.Sprintf("%+v", err)) || s.in(fmt.Sprintf("%#v", err)) {
		return true
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		inner := u.Unwrap()
		return inner != nil && chainHas(inner, s)
	case interface{ Unwrap() []error }:
		return slices.ContainsFunc(u.Unwrap(), func(inner error) bool { return inner != nil && chainHas(inner, s) })
	}
	return false
}

type secrets struct {
	exact      []string
	substrings []string // longest first, so a key inside a value is not split
}

func secretsOf(args []string) secrets {
	var s secrets
	for _, arg := range args {
		if arg == "" {
			continue
		}
		component := strings.ReplaceAll(url.QueryEscape(arg), "+", "%20")
		for _, form := range []string{arg, component, url.QueryEscape(arg), url.PathEscape(arg)} {
			s.exact = append(s.exact, form)
			quoted := []string{strconv.Quote(form), strconv.Quote(form)}
			if b, err := json.Marshal(form); err == nil {
				quoted[1] = string(b)
			}
			for _, q := range quoted {
				if len(form) < minSecretLength {
					s.substrings = append(s.substrings, q)
				} else {
					s.substrings = append(s.substrings, form, q[1:len(q)-1])
				}
			}
		}
	}
	for _, arg := range args {
		if len(arg) < minSecretLength {
			continue
		}
		// A []byte field prints as numbers, which are as good as the text.
		s.substrings = append(s.substrings,
			strings.Trim(fmt.Sprint([]byte(arg)), "[]"),
			strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", []byte(arg)), "[]byte{"), "}"))
	}
	slices.Sort(s.substrings)
	s.substrings = slices.Compact(s.substrings)
	slices.SortStableFunc(s.substrings, func(a, b string) int { return len(b) - len(a) })
	return s
}

func (s secrets) in(text string) bool {
	return slices.Contains(s.exact, text) ||
		slices.ContainsFunc(s.substrings, func(secret string) bool { return strings.Contains(text, secret) })
}

func (s secrets) redact(text string) string {
	if slices.Contains(s.exact, text) {
		return redacted
	}
	for _, secret := range s.substrings {
		text = strings.ReplaceAll(text, secret, redacted)
	}
	return text
}
