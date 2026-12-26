package apikey_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// recordingKV counts calls by entry, and can be slow or fail.
type recordingKV struct {
	*db.MemoryKV
	delay   time.Duration
	forever bool // ignores the ttl

	mu              sync.Mutex
	calls           map[string]int // "get <entry>" and so on
	ttls            map[string]time.Duration
	running, atOnce int
	fail            error
}

func (kv *recordingKV) record(op, entry string, ttl time.Duration) func() {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	if kv.calls == nil {
		kv.calls, kv.ttls = map[string]int{}, map[string]time.Duration{}
	}
	kv.calls[op+" "+entry]++
	if op == "set" {
		kv.ttls[entry] = ttl
	}
	kv.running++
	kv.atOnce = max(kv.atOnce, kv.running)
	return func() {
		if kv.delay > 0 {
			time.Sleep(kv.delay)
		}
		kv.mu.Lock()
		defer kv.mu.Unlock()
		kv.running--
	}
}

func (kv *recordingKV) reset() {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	kv.calls, kv.atOnce = map[string]int{}, 0
}

func (kv *recordingKV) Get(ctx context.Context, key string) (string, bool, error) {
	defer kv.record("get", key, 0)()
	if kv.fail != nil {
		return "", false, &commandError{kv.fail, []string{"get", key}}
	}
	return kv.MemoryKV.Get(ctx, key)
}

func (kv *recordingKV) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	defer kv.record("set", key, ttl)()
	if kv.forever {
		ttl = 0
	}
	return kv.MemoryKV.Set(ctx, key, value, ttl)
}

func (kv *recordingKV) Delete(ctx context.Context, key string) error {
	defer kv.record("delete", key, 0)()
	return kv.MemoryKV.Delete(ctx, key)
}

// commandError is like the errors of Redis clients that carry the command.
type commandError struct {
	error
	Command []string
}

func (e *commandError) Unwrap() error { return e.error }
func (e *commandError) Error() string { return e.error.Error() + ": " + strings.Join(e.Command, " ") }

func TestSecondaryStorageFormat(t *testing.T) {
	t.Parallel()
	for name, storage := range map[string]apikey.Location{"secondary": apikey.InSecondaryStorage, "both": apikey.InBoth} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			kv := db.NewMemoryKV()
			// The storage of the server is used unless the plugin has its own.
			s := newSite(t, apikey.Config{Location: storage, EnableMetadata: true}, func(c *betterauth.Config) { c.SecondaryStorage = kv })
			k := s.create(t, apikey.CreateInput{Name: "ci", Metadata: body{"plan": "premium"}, Permissions: access.Statements{"files": {"read"}}})
			for _, entry := range []string{"api-key:" + hashOf(k.Secret), "api-key:by-id:" + k.ID} {
				text, ok, err := kv.Get(t.Context(), entry)
				if !ok || err != nil {
					t.Fatalf("%s: %t, %v", entry, ok, err)
				}
				var got body
				if err := json.Unmarshal([]byte(text), &got); err != nil {
					t.Fatal(err)
				}
				want := body{
					"id": k.ID, "key": hashOf(k.Secret), "referenceId": s.userID, "configId": "default", "name": "ci", "enabled": true,
					"permissions": `{"files":["read"]}`, "expiresAt": nil, "requestCount": 0.0, "createdAt": k.CreatedAt.Format("2006-01-02T15:04:05.000Z"),
				}
				for name, v := range want {
					if got[name] != v {
						t.Errorf("%s: %s is %v, want %v", entry, name, got[name], v)
					}
				}
				if m, _ := got["metadata"].(map[string]any); m["plan"] != "premium" {
					t.Errorf("%s: metadata %v", entry, got["metadata"])
				}
			}
			s.user.Get(t, "/api-key/list").Want(t, 200)
			if text, _, _ := kv.Get(t.Context(), "api-key:by-ref:"+s.userID); text != `["`+k.ID+`"]` {
				t.Errorf("list %s", text)
			}
			if got := s.mustVerify(t, k.Secret); !got.Allows(access.Permission("files:read")) {
				t.Errorf("%+v", got)
			}
			s.user.Post(t, "/api-key/delete", body{"keyId": k.ID}).Want(t, 200)
			for _, entry := range []string{"api-key:" + hashOf(k.Secret), "api-key:by-id:" + k.ID, "api-key:by-ref:" + s.userID} {
				if text, ok, _ := kv.Get(t.Context(), entry); ok {
					t.Errorf("%s is left: %s", entry, text)
				}
			}
		})
	}
}

func TestSecondaryStorageOnly(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		kv := &recordingKV{MemoryKV: db.NewMemoryKV(), delay: 20 * time.Millisecond}
		s := newSite(t, apikey.Config{Location: apikey.InSecondaryStorage, SecondaryStorage: kv})
		// Writers of the list do not lose each other's keys.
		var wg sync.WaitGroup
		ids := make([]string, 5)
		for i := range ids {
			wg.Go(func() { ids[i] = s.create(t, apikey.CreateInput{}).ID })
		}
		wg.Wait()
		if n, err := s.DB().Count[apikey.Key](t.Context()); n != 0 || err != nil {
			t.Errorf("%d rows, %v", n, err)
		}
		kv.reset()
		list := func() (got []string) {
			for _, k := range s.user.Get(t, "/api-key/list").Want(t, 200).Decode[apikey.ListResult](t).Keys {
				got = append(got, k.ID)
			}
			slices.Sort(got)
			return got
		}
		slices.Sort(ids)
		if got := list(); !slices.Equal(got, ids) {
			t.Errorf("listed %v, want %v", got, ids)
		}
		if kv.atOnce != len(ids) {
			t.Errorf("%d keys read at once", kv.atOnce)
		}
		s.user.Post(t, "/api-key/update", body{"keyId": ids[0], "name": "renamed"}).Want(t, 200)
		if k := s.stored(t, ids[0]); *k.Name != "renamed" {
			t.Errorf("%+v", k)
		}
		s.user.Post(t, "/api-key/delete", body{"keyId": ids[0]}).Want(t, 200)
		if got := list(); !slices.Equal(got, ids[1:]) {
			t.Errorf("listed %v, want %v", got, ids[1:])
		}
	})
}

func TestFallbackToDatabase(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		kv := &recordingKV{MemoryKV: db.NewMemoryKV(), delay: 20 * time.Millisecond}
		s := newSite(t, apikey.Config{Location: apikey.InBoth, SecondaryStorage: kv})
		list := "api-key:by-ref:" + s.userID

		// Keys of an earlier configuration are only in the database.
		var ids []string
		for i := range 5 {
			k := &apikey.Key{ConfigID: "default", Hash: string(rune('a' + i)), ReferenceID: s.userID, Enabled: true, CreatedAt: time.Now(), UpdatedAt: time.Now()}
			if err := s.DB().Insert(t.Context(), k); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, k.ID)
		}
		s.stored(t, ids[0])
		for _, entry := range []string{"api-key:a", "api-key:by-id:" + ids[0]} {
			if _, ok, _ := kv.MemoryKV.Get(t.Context(), entry); !ok {
				t.Errorf("%s was not copied", entry)
			}
		}
		kv.reset()
		if res := s.user.Get(t, "/api-key/list").Want(t, 200).Decode[apikey.ListResult](t); res.Total != 5 {
			t.Errorf("%d keys", res.Total)
		}
		if kv.calls["get "+list] != 1 || kv.calls["set "+list] != 1 || kv.atOnce < 5 {
			t.Errorf("calls %v, %d at once", kv.calls, kv.atOnce)
		}
		for _, id := range ids {
			if _, ok, _ := kv.MemoryKV.Get(t.Context(), "api-key:by-id:"+id); !ok {
				t.Errorf("%s was not copied", id)
			}
		}

		// The list is dropped, not changed, so that writers cannot lose keys.
		kv.reset()
		a := s.create(t, apikey.CreateInput{Name: "a"})
		if kv.calls["get "+list] != 0 || kv.calls["set "+list] != 0 || kv.calls["delete "+list] != 1 {
			t.Errorf("calls %v", kv.calls)
		}
		var wg sync.WaitGroup
		for _, name := range []string{"b", "c"} {
			wg.Go(func() { s.create(t, apikey.CreateInput{Name: name}) })
		}
		wg.Wait()
		if res := s.user.Get(t, "/api-key/list").Want(t, 200).Decode[apikey.ListResult](t); res.Total != 8 {
			t.Errorf("%d keys", res.Total)
		}

		// Changes reach both stores.
		s.user.Post(t, "/api-key/update", body{"keyId": a.ID, "name": "renamed"}).Want(t, 200)
		row, err := s.DB().First[apikey.Key](t.Context(), db.Eq("id", a.ID))
		if err != nil || *row.Name != "renamed" || *s.stored(t, a.ID).Name != "renamed" {
			t.Errorf("%+v, %v", row, err)
		}
		kv.reset()
		s.user.Post(t, "/api-key/delete", body{"keyId": a.ID}).Want(t, 200)
		if kv.calls["set "+list] != 0 || kv.calls["delete "+list] != 1 {
			t.Errorf("calls %v", kv.calls)
		}
		if _, err := s.DB().First[apikey.Key](t.Context(), db.Eq("id", a.ID)); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("the row is left: %v", err)
		}
	})
}

// The database counts uses, so an evicted copy does not give any back.
func TestEvictedCopy(t *testing.T) {
	t.Parallel()
	kv := db.NewMemoryKV()
	s := newSite(t, apikey.Config{Location: apikey.InBoth, SecondaryStorage: kv})
	k := s.create(t, apikey.CreateInput{Remaining: new(int64(1))})
	stale, _, _ := kv.Get(t.Context(), "api-key:"+hashOf(k.Secret))
	if got := s.mustVerify(t, k.Secret); *got.Remaining != 0 {
		t.Errorf("%+v", got)
	}
	// A copy another server has written back late is no better.
	if err := kv.Set(t.Context(), "api-key:"+hashOf(k.Secret), stale, 0); err != nil {
		t.Fatal(err)
	}
	_, err := s.verify(t, k.Secret)
	wantError(t, err, 429, apikey.ErrUsageExceeded)
	for _, entry := range []string{"api-key:" + hashOf(k.Secret), "api-key:by-id:" + k.ID} {
		if err := kv.Delete(t.Context(), entry); err != nil {
			t.Fatal(err)
		}
	}
	_, err = s.verify(t, k.Secret)
	wantError(t, err, 429, apikey.ErrUsageExceeded)
}

func TestMalformedEntries(t *testing.T) {
	t.Parallel()
	kv := db.NewMemoryKV()
	s := newSite(t, apikey.Config{Location: apikey.InSecondaryStorage, SecondaryStorage: kv})
	for entry, text := range map[string]string{"api-key:by-id:x": "{", "api-key:by-id:y": `{"id":""}`, "api-key:" + hashOf("key"): `[]`, "api-key:by-ref:" + s.userID: "x"} {
		if err := kv.Set(t.Context(), entry, text, 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"x", "y"} {
		s.user.Get(t, "/api-key/get?id="+id).WantError(t, 404, apikey.ErrKeyNotFound)
	}
	_, err := s.verify(t, "key")
	wantError(t, err, 401, apikey.ErrInvalidKey)
	if res := s.user.Get(t, "/api-key/list").Want(t, 200).Decode[apikey.ListResult](t); res.Total != 0 {
		t.Errorf("%+v", res)
	}
}

// Redis clients put the failed command, and with it the key, into their errors.
func TestStoreErrorsHideTheKey(t *testing.T) {
	t.Parallel()
	kv := &recordingKV{MemoryKV: db.NewMemoryKV()}
	var log bytes.Buffer
	s := newSite(t, apikey.Config{Location: apikey.InSecondaryStorage, SecondaryStorage: kv, Storage: secret.Plain}, func(c *betterauth.Config) {
		c.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	k := s.create(t, apikey.CreateInput{})
	kv.fail = errors.New("LOADING Redis is loading")
	if _, err := s.verify(t, k.Secret); !errors.Is(err, kv.fail) || strings.Contains(err.Error(), k.Secret) {
		t.Errorf("%v", err)
	}
	res, err := s.keys.API.Verify.Call(t.Context(), apikey.VerifyInput{Key: k.Secret})
	if err != nil || res.Valid || res.Error.Code != "INVALID_API_KEY" {
		t.Errorf("%+v, %v", res, err)
	}
	if got := log.String(); strings.Contains(got, k.Secret) || !strings.Contains(got, "LOADING Redis is loading") {
		t.Errorf("log %s", got)
	}
}
