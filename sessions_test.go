package betterauth_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// sessionKV is secondary storage that tests can look into and break.
type sessionKV struct {
	*db.MemoryKV
	mu   sync.Mutex
	ttls map[string]time.Duration // of existing keys
	fail func(op, key string) error
	// failCommand is fail for errors that quote the command, as clients do.
	failCommand func(op string, args ...string) error
}

func newSessionKV() *sessionKV {
	return &sessionKV{MemoryKV: db.NewMemoryKV(), ttls: map[string]time.Duration{}}
}

func (k *sessionKV) failWhen(f func(op, key string) error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.fail = f
}

func (k *sessionKV) check(op, key string, value ...string) error {
	k.mu.Lock()
	f, command := k.fail, k.failCommand
	k.mu.Unlock()
	if command != nil {
		return command(op, append([]string{key}, value...)...)
	}
	if f == nil {
		return nil
	}
	return f(op, key)
}

func (k *sessionKV) Get(ctx context.Context, key string) (string, bool, error) {
	if err := k.check("get", key); err != nil {
		return "", false, err
	}
	return k.MemoryKV.Get(ctx, key)
}

func (k *sessionKV) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if err := k.check("set", key, value); err != nil {
		return err
	}
	k.mu.Lock()
	k.ttls[key] = ttl
	k.mu.Unlock()
	return k.MemoryKV.Set(ctx, key, value, ttl)
}

func (k *sessionKV) Delete(ctx context.Context, key string) error {
	if err := k.check("delete", key); err != nil {
		return err
	}
	k.mu.Lock()
	delete(k.ttls, key)
	k.mu.Unlock()
	return k.MemoryKV.Delete(ctx, key)
}

func (k *sessionKV) has(key string) bool {
	_, ok, _ := k.MemoryKV.Get(context.Background(), key)
	return ok
}

func (k *sessionKV) ttl(key string) time.Duration {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.ttls[key]
}

func (k *sessionKV) decode(t *testing.T, key string, v any) {
	t.Helper()
	raw, ok, _ := k.MemoryKV.Get(context.Background(), key)
	if !ok {
		t.Fatalf("no key %q", key)
	}
	if err := json.Unmarshal([]byte(raw), v); err != nil {
		t.Fatal(err)
	}
}

type sessionRef struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expiresAt"`
}

func (k *sessionKV) active(t *testing.T, userID string) []sessionRef {
	t.Helper()
	if !k.has("active-sessions-" + userID) {
		return nil
	}
	var refs []sessionRef
	k.decode(t, "active-sessions-"+userID, &refs)
	return refs
}

// sessionStore is one of the places sessions can live in.
type sessionStore struct {
	name                 string
	kv, stored, preserve bool
}

var sessionStores = []sessionStore{
	{name: "database", stored: true},
	{name: "secondary", kv: true},
	{name: "both", kv: true, stored: true},
	{name: "preserved", kv: true, stored: true, preserve: true},
}

// server returns a server with the store. The storage is nil without one.
func (s sessionStore) server(t testing.TB, configure ...func(*betterauth.Config)) (*betterauthtest.Instance, *sessionKV) {
	t.Helper()
	var kv *sessionKV
	srv := betterauthtest.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		if s.kv {
			kv = newSessionKV()
			c.SecondaryStorage = kv
			c.Session.StoreInDatabase, c.Session.PreserveInDatabase = s.stored, s.preserve
		}
	}}, configure...)...)
	return srv, kv
}

// forSessionStores runs a test for every store that keep accepts.
func forSessionStores(t *testing.T, keep func(sessionStore) bool, f func(t *testing.T, s sessionStore)) {
	for _, s := range sessionStores {
		if keep != nil && !keep(s) {
			continue
		}
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			f(t, s)
		})
	}
}

func withKV(s sessionStore) bool { return s.kv }

var sessionTestSource = betterauth.ProvisioningSource{Method: "test"}

func sessionUser(t testing.TB, srv *betterauthtest.Instance, email string) *betterauth.User {
	t.Helper()
	u := &betterauth.User{Name: "Session User", Email: email}
	if err := srv.Users.Create(t.Context(), u, sessionTestSource); err != nil {
		t.Fatal(err)
	}
	return u
}

func newSession(t testing.TB, srv *betterauthtest.Instance, userID string) *betterauth.Session {
	t.Helper()
	s, err := srv.Sessions.Create(t.Context(), betterauth.SessionParams{UserID: userID})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sessionGone(t testing.TB, srv *betterauthtest.Instance, token string) bool {
	t.Helper()
	su, err := srv.Sessions.Get(t.Context(), token)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		t.Fatal(err)
	}
	return su == nil
}

func sessionTokens(sessions []betterauth.Session) []string {
	out := []string{}
	for _, s := range sessions {
		out = append(out, s.Token)
	}
	slices.Sort(out)
	return out
}

func sortedTokens(tokens ...string) []string { slices.Sort(tokens); return tokens }

func TestSessionsLifecycle(t *testing.T) {
	t.Parallel()
	forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
		srv, kv := store.server(t)
		ctx := t.Context()
		u := sessionUser(t, srv, "life@test.com")
		s := newSession(t, srv, u.ID)
		if len(s.Token) != 32 || s.ID == "" || s.UserID != u.ID {
			t.Fatalf("session %+v", s)
		}
		if left := time.Until(s.ExpiresAt); left > 7*24*time.Hour || left < 7*24*time.Hour-time.Minute {
			t.Errorf("expires in %v", left)
		}
		if *s.IPAddress != "" || *s.UserAgent != "" {
			t.Errorf("address %q, agent %q outside a request", *s.IPAddress, *s.UserAgent)
		}

		got, err := srv.Sessions.Get(ctx, s.Token)
		if err != nil {
			t.Fatal(err)
		}
		if got.Session.ID != s.ID || !got.Session.CreatedAt.Equal(s.CreatedAt) || got.User.Email != u.Email || !got.User.CreatedAt.Equal(u.CreatedAt) {
			t.Errorf("got %+v, want %+v", got, s)
		}

		later := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Millisecond)
		updated, err := srv.Sessions.Update(ctx, s.Token, db.Patch{"expiresAt": later, "userAgent": "changed"})
		if err != nil {
			t.Fatal(err)
		}
		got, err = srv.Sessions.Get(ctx, s.Token)
		if err != nil || !got.Session.ExpiresAt.Equal(later) || *got.Session.UserAgent != "changed" || !updated.ExpiresAt.Equal(later) {
			t.Errorf("after update: %+v, %v", got, err)
		}
		if kv != nil {
			refs := kv.active(t, u.ID)
			if len(refs) != 1 || refs[0].ExpiresAt != later.UnixMilli() {
				t.Errorf("active list %v", refs)
			}
			for _, key := range []string{s.Token, "active-sessions-" + u.ID} {
				if ttl := kv.ttl(key); ttl > 30*24*time.Hour || ttl < 30*24*time.Hour-time.Minute || ttl%time.Second != 0 {
					t.Errorf("ttl of %s is %v", key, ttl)
				}
			}
		}

		if err := srv.Sessions.Delete(ctx, s.Token); err != nil {
			t.Fatal(err)
		}
		if !sessionGone(t, srv, s.Token) {
			t.Error("session is still there")
		}
		if _, err := srv.Sessions.Update(ctx, s.Token, db.Patch{"userAgent": "x"}); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("update after delete: %v", err)
		}
		if !sessionGone(t, srv, s.Token) {
			t.Error("the update revived the session")
		}
		if err := srv.Sessions.Delete(ctx, s.Token, "unknown", ""); err != nil {
			t.Errorf("delete again: %v", err)
		}
		if kv != nil && (kv.has(s.Token) || kv.has("active-sessions-"+u.ID)) {
			t.Error("secondary storage is not clean")
		}
	})
}

func TestSessionsCreateOptions(t *testing.T) {
	t.Parallel()
	forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
		srv, _ := store.server(t, func(c *betterauth.Config) {
			c.Session.Table.Extra = []*db.Column{
				{Name: "theme", Kind: db.KindString, Default: func() any { return "light" }},
				{Name: "seenAt", Kind: db.KindTime, Nullable: true},
				{Name: "level", Kind: db.KindInt, Nullable: true},
			}
		})
		ctx := t.Context()
		u := sessionUser(t, srv, "options@test.com")
		created := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Millisecond)
		seen := created.Add(time.Hour)
		s, err := srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: u.ID, Temporary: betterauth.On, Customize: func(s *betterauth.Session) {
			s.ID, s.CreatedAt = "taken over", created
			s.Extra["seenAt"], s.Extra["level"] = seen, int64(3)
		}})
		if err != nil {
			t.Fatal(err)
		}
		if s.ID == "taken over" || s.ID == "" {
			t.Errorf("id %q", s.ID)
		}
		if left := time.Until(s.ExpiresAt); left > 24*time.Hour || left < 23*time.Hour {
			t.Errorf("a temporary session expires in %v", left)
		}
		got, err := srv.Sessions.Get(ctx, s.Token)
		if err != nil {
			t.Fatal(err)
		}
		if x := got.Session.Extra; x["theme"] != "light" || x["level"] != int64(3) {
			t.Errorf("columns %v", x)
		}
		if at, ok := got.Session.Extra["seenAt"].(time.Time); !ok || !at.Equal(seen) {
			t.Errorf("time column %v (%[1]T)", got.Session.Extra["seenAt"])
		}
		if !got.Session.CreatedAt.Equal(created) {
			t.Errorf("created at %v, want %v", got.Session.CreatedAt, created)
		}
		if _, err := srv.Sessions.Update(ctx, s.Token, db.Patch{"nope": 1}); !errors.Is(err, db.ErrUnknownColumn) {
			t.Errorf("unknown column: %v", err)
		}
		if _, err := srv.Sessions.Update(ctx, s.Token, db.Patch{"theme": "dark"}); err != nil {
			t.Fatal(err)
		}
		if got, err = srv.Sessions.Get(ctx, s.Token); err != nil || got.Session.Extra["theme"] != "dark" || got.Session.Extra["level"] != int64(3) {
			t.Errorf("after update %v, %v", got, err)
		}
	})
}

func TestSessionsList(t *testing.T) {
	t.Parallel()
	forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
		srv, kv := store.server(t)
		ctx := t.Context()
		u := sessionUser(t, srv, "list@test.com")
		a, b := newSession(t, srv, u.ID), newSession(t, srv, u.ID)
		expired, err := srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: u.ID, Customize: func(s *betterauth.Session) { s.ExpiresAt = time.Now().Add(-time.Minute) }})
		if err != nil {
			t.Fatal(err)
		}
		active, err := srv.Sessions.ByUser(ctx, u.ID)
		if err != nil || !slices.Equal(sessionTokens(active), sortedTokens(a.Token, b.Token)) {
			t.Errorf("active %v, %v", sessionTokens(active), err)
		}
		all, err := srv.Sessions.AllByUser(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if want := 2; store.kv && len(all) != want || !store.kv && len(all) != want+1 {
			t.Errorf("%d sessions", len(all))
		}
		many, err := srv.Sessions.GetMany(ctx, []string{b.Token, "unknown", a.Token, b.Token, expired.Token, ""})
		if err != nil || len(many) != 2 || many[0].Session.Token != b.Token || many[1].Session.Token != a.Token || many[0].User.ID != u.ID {
			t.Errorf("many %+v, %v", many, err)
		}
		if none, err := srv.Sessions.ByUser(ctx, "nobody"); err != nil || none == nil || len(none) != 0 {
			t.Errorf("nobody: %v, %v", none, err)
		}
		if !store.kv {
			return
		}

		// The cached copies are lost.
		for _, token := range []string{a.Token, b.Token} {
			_ = kv.Delete(ctx, token)
		}
		fallback := store.stored && !store.preserve
		if gone := sessionGone(t, srv, a.Token); gone == fallback {
			t.Errorf("gone after eviction: %v", gone)
		}
		many, err = srv.Sessions.GetMany(ctx, []string{b.Token, a.Token, expired.Token})
		if err != nil || fallback && (len(many) != 2 || many[0].Session.Token != b.Token) || !fallback && len(many) != 0 {
			t.Errorf("many after eviction %+v, %v", many, err)
		}
	})
}

func TestSessionsListIsNotCapped(t *testing.T) {
	t.Parallel()
	forSessionStores(t, func(s sessionStore) bool { return s.stored && !s.preserve }, func(t *testing.T, store sessionStore) {
		srv, kv := store.server(t, func(c *betterauth.Config) { c.Advanced.DefaultFindLimit = 1 })
		u := sessionUser(t, srv, "cap@test.com")
		a, b := newSession(t, srv, u.ID), newSession(t, srv, u.ID)
		if kv != nil {
			_, _ = kv.Delete(t.Context(), a.Token), kv.Delete(t.Context(), b.Token)
		}
		many, err := srv.Sessions.GetMany(t.Context(), []string{a.Token, b.Token})
		if err != nil || len(many) != 2 {
			t.Errorf("%d sessions, %v", len(many), err)
		}
		if list, err := srv.Sessions.ByUser(t.Context(), u.ID); err != nil || len(list) != 2 {
			t.Errorf("list of %d, %v", len(list), err)
		}
	})
}

func TestSessionsOfDeletedUser(t *testing.T) {
	t.Parallel()
	// The memory driver has no foreign keys, so an orphan is possible.
	srv := betterauthtest.Options{Database: "memory"}.New(t)
	keep, gone := sessionUser(t, srv, "keep@test.com"), sessionUser(t, srv, "gone@test.com")
	kept, orphan := newSession(t, srv, keep.ID), newSession(t, srv, gone.ID)
	if _, err := srv.DB().Delete[betterauth.User](t.Context(), db.Eq("id", gone.ID)); err != nil {
		t.Fatal(err)
	}
	if !sessionGone(t, srv, orphan.Token) {
		t.Error("a session without a user was returned")
	}
	many, err := srv.Sessions.GetMany(t.Context(), []string{orphan.Token, kept.Token})
	if err != nil || len(many) != 1 || many[0].Session.Token != kept.Token {
		t.Errorf("many %+v, %v", many, err)
	}
}

func TestSessionsMalformedCopies(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"not json": "invalid-json{{{", "null": "null", "wrong shape": `{"session":null,"user":null}`,
		"another key's value": `[{"token":"x","expiresAt":1}]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forSessionStores(t, withKV, func(t *testing.T, store sessionStore) {
				srv, kv := store.server(t)
				ctx := t.Context()
				u := sessionUser(t, srv, "malformed@test.com")
				a, broken, b := newSession(t, srv, u.ID), newSession(t, srv, u.ID), newSession(t, srv, u.ID)
				_ = kv.Set(ctx, broken.Token, value, time.Hour)
				if !sessionGone(t, srv, broken.Token) {
					t.Error("a malformed copy was accepted")
				}
				many, err := srv.Sessions.GetMany(ctx, []string{a.Token, broken.Token, b.Token})
				if err != nil || len(many) != 2 {
					t.Errorf("many %+v, %v", many, err)
				}
				list, err := srv.Sessions.ByUser(ctx, u.ID)
				if want := 2; err != nil || !store.preserve && store.stored && len(list) != want+1 || !store.stored && len(list) != want {
					t.Errorf("list %v, %v", sessionTokens(list), err)
				}
				if err := srv.Sessions.Delete(ctx, broken.Token); err != nil {
					t.Fatal(err)
				}
				if kv.has(broken.Token) {
					t.Error("the malformed copy was not removed")
				}
			})
		})
	}
	t.Run("malformed list", func(t *testing.T) {
		t.Parallel()
		srv, kv := sessionStore{kv: true}.server(t)
		u := sessionUser(t, srv, "badlist@test.com")
		s := newSession(t, srv, u.ID)
		_ = kv.Set(t.Context(), "active-sessions-"+u.ID, "nonsense", time.Hour)
		if list, err := srv.Sessions.ByUser(t.Context(), u.ID); err != nil || len(list) != 0 {
			t.Errorf("list %v, %v", list, err)
		}
		next := newSession(t, srv, u.ID)
		if refs := kv.active(t, u.ID); len(refs) != 1 || refs[0].Token != next.Token {
			t.Errorf("list %v", refs)
		}
		if sessionGone(t, srv, s.Token) {
			t.Error("the first session is gone")
		}
	})
	t.Run("duplicates", func(t *testing.T) {
		t.Parallel()
		srv, kv := sessionStore{kv: true}.server(t)
		u := sessionUser(t, srv, "duplicates@test.com")
		s := newSession(t, srv, u.ID)
		ref := sessionRef{s.Token, s.ExpiresAt.UnixMilli()}
		raw, _ := json.Marshal([]sessionRef{ref, ref, ref})
		_ = kv.Set(t.Context(), "active-sessions-"+u.ID, string(raw), time.Hour)
		if list, err := srv.Sessions.ByUser(t.Context(), u.ID); err != nil || len(list) != 1 {
			t.Errorf("list %v, %v", list, err)
		}
	})
}

// The format is shared with servers in JavaScript.
func TestSessionsStorageFormat(t *testing.T) {
	t.Parallel()
	hidden := &db.Column{Name: "note", Kind: db.KindString, Nullable: true, Hidden: true}
	srv, kv := sessionStore{kv: true}.server(t, func(c *betterauth.Config) { c.User.Table.Extra = []*db.Column{hidden} })
	ctx := t.Context()
	u := sessionUser(t, srv, "format@test.com")
	s := newSession(t, srv, u.ID)

	var entry map[string]map[string]any
	kv.decode(t, s.Token, &entry)
	const layout = "2006-01-02T15:04:05.000Z"
	wantSession := map[string]any{
		"id": s.ID, "token": s.Token, "userId": u.ID, "ipAddress": "", "userAgent": "",
		"expiresAt": s.ExpiresAt.Format(layout), "createdAt": s.CreatedAt.Format(layout), "updatedAt": s.UpdatedAt.Format(layout),
	}
	if !maps.Equal(entry["session"], wantSession) {
		t.Errorf("session %v, want %v", entry["session"], wantSession)
	}
	wantUser := map[string]any{
		"id": u.ID, "name": u.Name, "email": u.Email, "emailVerified": false, "image": nil, "note": nil,
		"createdAt": u.CreatedAt.Format(layout), "updatedAt": u.UpdatedAt.Format(layout),
	}
	if !maps.Equal(entry["user"], wantUser) {
		t.Errorf("user %v, want %v", entry["user"], wantUser)
	}
	if refs := kv.active(t, u.ID); len(refs) != 1 || refs[0] != (sessionRef{s.Token, s.ExpiresAt.UnixMilli()}) {
		t.Errorf("list %v", refs)
	}

	// An entry written by such a server, which knows no hidden or missing
	// columns and may have failed to load the user.
	const token = "written-by-another-server-000000"
	expires := time.Now().Add(time.Hour).UTC().Format(layout)
	_ = kv.Set(ctx, token, `{"session":{"id":"s1","userId":"`+u.ID+`","token":"`+token+`","expiresAt":"`+expires+
		`","createdAt":"`+expires+`","updatedAt":"`+expires+`","ipAddress":"","userAgent":""},"user":null}`, time.Hour)
	got, err := srv.Sessions.Get(ctx, token)
	if err != nil || got.Session.ID != "s1" || got.User.Email != u.Email {
		t.Errorf("got %+v, %v", got, err)
	}
	if many, err := srv.Sessions.GetMany(ctx, []string{token}); err != nil || len(many) != 1 || many[0].User.Email != u.Email {
		t.Errorf("many %+v, %v", many, err)
	}
}

func TestSessionsUserIsRefreshed(t *testing.T) {
	t.Parallel()
	forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
		srv, kv := store.server(t)
		ctx := t.Context()
		u := sessionUser(t, srv, "refresh@test.com")
		sessions := []*betterauth.Session{newSession(t, srv, u.ID), newSession(t, srv, u.ID)}
		if _, err := srv.Users.Update(ctx, u.ID, db.Patch{"name": "Renamed"}); err != nil {
			t.Fatal(err)
		}
		for _, s := range sessions {
			if su, err := srv.Sessions.Get(ctx, s.Token); err != nil || su.User.Name != "Renamed" {
				t.Errorf("user %+v, %v", su, err)
			}
		}
		if kv == nil {
			return
		}
		// A rolled back update must not reach the copies.
		stop := errors.New("stop")
		err := srv.DB().InTx(ctx, func(ctx context.Context) error {
			if _, err := srv.Users.Update(ctx, u.ID, db.Patch{"name": "Undone"}); err != nil {
				return err
			}
			return stop
		})
		if !errors.Is(err, stop) {
			t.Fatal(err)
		}
		if su, err := srv.Sessions.Get(ctx, sessions[0].Token); err != nil || su.User.Name != "Renamed" {
			t.Errorf("after rollback %+v, %v", su, err)
		}
		// A storage that fails does not fail the update.
		kv.failWhen(func(op, _ string) error {
			if op == "set" {
				return errors.New("down")
			}
			return nil
		})
		if updated, err := srv.Users.Update(ctx, u.ID, db.Patch{"name": "Again"}); err != nil || updated.Name != "Again" {
			t.Errorf("update with failing storage: %v, %v", updated, err)
		}
	})
}

func TestSessionsDeleteByUser(t *testing.T) {
	t.Parallel()
	forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
		srv, kv := store.server(t)
		ctx := t.Context()
		u, other := sessionUser(t, srv, "many@test.com"), sessionUser(t, srv, "other@test.com")
		a, b, stays := newSession(t, srv, u.ID), newSession(t, srv, u.ID), newSession(t, srv, other.ID)
		if err := srv.Sessions.DeleteByUser(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		if !sessionGone(t, srv, a.Token) || !sessionGone(t, srv, b.Token) {
			t.Error("a session is left")
		}
		if sessionGone(t, srv, stays.Token) {
			t.Error("another user was signed out")
		}
		if store.stored {
			rows, err := srv.DB().Find[betterauth.Session](ctx, db.Eq("userId", u.ID))
			want := 0
			if store.preserve {
				want = 2
			}
			if err != nil || len(rows) != want {
				t.Errorf("%d rows, %v", len(rows), err)
			}
			for _, row := range rows {
				if row.ExpiresAt.After(time.Now()) {
					t.Error("a preserved session has not ended")
				}
			}
		}
		if kv != nil {
			raw, _, _ := kv.Get(ctx, "revoked-sessions-before-"+u.ID)
			if ms, err := strconv.ParseInt(raw, 10, 64); err != nil || time.Since(time.UnixMilli(ms)) > time.Minute {
				t.Errorf("cutoff %q", raw)
			}
			if ttl := kv.ttl("revoked-sessions-before-" + u.ID); ttl != 7*24*time.Hour {
				t.Errorf("ttl of the cutoff %v", ttl)
			}
		}
	})
}

// A concurrent writer can drop a session from the list, so the cutoff has to
// end it.
func TestSessionsRevokeUnlisted(t *testing.T) {
	t.Parallel()
	forSessionStores(t, withKV, func(t *testing.T, store sessionStore) {
		for name, revoke := range map[string]func(ctx context.Context, srv *betterauthtest.Instance, id string) error{
			"sessions": func(ctx context.Context, srv *betterauthtest.Instance, id string) error {
				return srv.Sessions.DeleteByUser(ctx, id)
			},
			"user": func(ctx context.Context, srv *betterauthtest.Instance, id string) error {
				return srv.Users.Delete(ctx, id)
			},
		} {
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					srv, kv := store.server(t)
					u := sessionUser(t, srv, "unlisted@test.com")
					s := newSession(t, srv, u.ID)
					_ = kv.Set(t.Context(), "active-sessions-"+u.ID, "[]", time.Hour)
					time.Sleep(time.Second)
					if err := revoke(t.Context(), srv, u.ID); err != nil {
						t.Fatal(err)
					}
					if !sessionGone(t, srv, s.Token) {
						t.Error("the unlisted session is still valid")
					}
					if many, err := srv.Sessions.GetMany(t.Context(), []string{s.Token}); err != nil || len(many) != 0 {
						t.Errorf("many %v, %v", many, err)
					}
					if name == "user" {
						return
					}
					time.Sleep(time.Second)
					if next := newSession(t, srv, u.ID); sessionGone(t, srv, next.Token) {
						t.Error("a later session is revoked too")
					}
				})
			})
		}
	})
}

func TestSessionsTransactions(t *testing.T) {
	t.Parallel()
	stop := errors.New("stop")
	forSessionStores(t, withKV, func(t *testing.T, store sessionStore) {
		srv, kv := store.server(t)
		ctx := t.Context()
		u := sessionUser(t, srv, "tx@test.com")

		t.Run("revocation waits for the commit", func(t *testing.T) {
			s := newSession(t, srv, u.ID)
			err := srv.DB().InTx(ctx, func(ctx context.Context) error {
				if err := srv.Sessions.DeleteByUser(ctx, u.ID); err != nil {
					return err
				}
				if !kv.has(s.Token) {
					t.Error("removed before the commit")
				}
				return stop
			})
			if !errors.Is(err, stop) || sessionGone(t, srv, s.Token) {
				t.Errorf("after rollback: %v", err)
			}
			var next *betterauth.Session
			err = srv.DB().InTx(ctx, func(ctx context.Context) (err error) {
				if err := srv.Sessions.DeleteByUser(ctx, u.ID); err != nil {
					return err
				}
				next, err = srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: u.ID})
				return err
			})
			if err != nil || !sessionGone(t, srv, s.Token) {
				t.Errorf("after commit: %v", err)
			}
			if sessionGone(t, srv, next.Token) {
				t.Error("the replacement session was revoked")
			}
			if refs := kv.active(t, u.ID); len(refs) != 1 || refs[0].Token != next.Token {
				t.Errorf("list %v", refs)
			}
		})
		t.Run("single revocation is undone", func(t *testing.T) {
			if !store.stored {
				t.Skip("secondary storage takes part in no transaction")
			}
			s := newSession(t, srv, u.ID)
			_ = srv.DB().InTx(ctx, func(ctx context.Context) error {
				if err := srv.Sessions.Delete(ctx, s.Token); err != nil {
					t.Error(err)
				}
				return stop
			})
			if sessionGone(t, srv, s.Token) {
				t.Error("the session is gone after a rollback")
			}
		})
		t.Run("creation", func(t *testing.T) {
			var token string
			deferred := store.stored && !store.preserve
			create := func(ctx context.Context) error {
				s, err := srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: u.ID})
				if err != nil {
					return err
				}
				if token = s.Token; kv.has(token) == deferred {
					t.Errorf("copy exists before the commit: %v", !deferred)
				}
				return nil
			}
			if err := srv.DB().InTx(ctx, create); err != nil || !kv.has(token) {
				t.Errorf("no copy after the commit: %v", err)
			}
			_ = srv.DB().InTx(ctx, func(ctx context.Context) error { _ = create(ctx); return stop })
			if deferred && (kv.has(token) || !sessionGone(t, srv, token)) {
				t.Error("the session exists after a rollback")
			}
		})
	})
}

func TestSessionsStorageFailures(t *testing.T) {
	t.Parallel()
	down := errors.New("secondary storage unavailable")
	writes := func(op, _ string) error {
		if op == "set" || op == "delete" {
			return down
		}
		return nil
	}
	forSessionStores(t, withKV, func(t *testing.T, store sessionStore) {
		srv, kv := store.server(t)
		ctx := t.Context()
		u := sessionUser(t, srv, "failures@test.com")
		s := newSession(t, srv, u.ID)

		kv.failWhen(func(op, key string) error {
			if op == "get" && strings.HasPrefix(key, "active-sessions-") {
				return down
			}
			return nil
		})
		if err := srv.Sessions.DeleteByUser(ctx, u.ID); !errors.Is(err, down) {
			t.Errorf("revocation without the list: %v", err)
		}
		kv.failWhen(nil)
		if sessionGone(t, srv, s.Token) {
			t.Error("the failed revocation removed the session")
		}

		kv.failWhen(writes)
		if err := srv.Sessions.DeleteByUser(ctx, u.ID); !errors.Is(err, down) {
			t.Errorf("revocation that leaves the copy usable: %v", err)
		}
		_, err := srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: u.ID})
		if fallback := store.stored && !store.preserve; fallback && err != nil || !fallback && !errors.Is(err, down) {
			t.Errorf("create: %v", err)
		}
		if !store.stored {
			// The write is the session itself, so it undoes the rest.
			err := srv.DB().InTx(ctx, func(ctx context.Context) error {
				late := &betterauth.User{Name: "x", Email: "rolled-back@test.com"}
				if err := srv.Users.Create(ctx, late, sessionTestSource); err != nil {
					return err
				}
				_, err := srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: late.ID})
				return err
			})
			if !errors.Is(err, down) {
				t.Errorf("create in a transaction: %v", err)
			}
			if _, err := srv.Users.ByEmail(ctx, "rolled-back@test.com"); !errors.Is(err, db.ErrNotFound) {
				t.Errorf("the user was stored: %v", err)
			}
		}
	})
}

func TestSessionsListExpiry(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv, kv := sessionStore{kv: true}.server(t)
		ctx := t.Context()
		u := sessionUser(t, srv, "expiry@test.com")
		key := "active-sessions-" + u.ID
		until := func(d time.Duration) *betterauth.Session {
			s, err := srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: u.ID, Customize: func(s *betterauth.Session) { s.ExpiresAt = time.Now().Add(d) }})
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		for _, d := range []time.Duration{-48 * time.Hour, -time.Hour, 0} {
			if s := until(d); kv.has(key) || kv.has(s.Token) {
				t.Fatalf("a session that ended %v ago was stored", -d)
			}
		}
		late, early := until(3*time.Hour), until(time.Hour)
		if refs := kv.active(t, u.ID); len(refs) != 2 || refs[0].Token != early.Token || refs[1].Token != late.Token {
			t.Errorf("list %v is not sorted by expiry", refs)
		}
		if ttl := kv.ttl(key); ttl != 3*time.Hour {
			t.Errorf("ttl %v", ttl)
		}
		if err := srv.Sessions.Delete(ctx, late.Token); err != nil {
			t.Fatal(err)
		}
		if ttl := kv.ttl(key); ttl != time.Hour {
			t.Errorf("ttl %v after the last session was removed", ttl)
		}
		// Less than a second is left, which would be stored without expiry.
		second := until(2 * time.Hour)
		time.Sleep(time.Hour - 300*time.Millisecond)
		if err := srv.Sessions.Delete(ctx, second.Token); err != nil {
			t.Fatal(err)
		}
		if kv.has(key) {
			t.Errorf("the list was stored with ttl %v", kv.ttl(key))
		}
	})
}

type longSessions struct{}

func (longSessions) ID() string { return "long-sessions" }
func (longSessions) Register(reg *betterauth.Registry) error {
	reg.SessionLifetime(72 * time.Hour)
	return nil
}

func TestSessionsCutoffLifetime(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		configure func(*betterauth.Config)
		want      time.Duration
	}{
		"session lifetime":   {func(c *betterauth.Config) { c.Session.ExpiresIn = 90 * 24 * time.Hour }, 90 * 24 * time.Hour},
		"temporary sessions": {func(c *betterauth.Config) { c.Session.ExpiresIn = time.Hour }, 24 * time.Hour},
		"plugin": {func(c *betterauth.Config) {
			c.Session.ExpiresIn = time.Hour
			c.Plugins = append(c.Plugins, longSessions{})
		}, 72 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, kv := sessionStore{kv: true}.server(t, tc.configure)
			u := sessionUser(t, srv, "cutoff@test.com")
			if err := srv.Sessions.DeleteByUser(t.Context(), u.ID); err != nil {
				t.Fatal(err)
			}
			if ttl := kv.ttl("revoked-sessions-before-" + u.ID); ttl != tc.want {
				t.Errorf("ttl %v, want %v", ttl, tc.want)
			}
		})
	}
}

func TestSessionsDeleteHooks(t *testing.T) {
	t.Parallel()
	forSessionStores(t, func(s sessionStore) bool { return s.stored }, func(t *testing.T, store sessionStore) {
		t.Run("run once", func(t *testing.T) {
			var before, after betterauthtest.Recorder[*betterauth.Session]
			srv, _ := store.server(t, func(c *betterauth.Config) {
				c.DatabaseHooks.Session = betterauth.Hooks[betterauth.Session]{BeforeDelete: before.Record, AfterDelete: after.Record}
			})
			u := sessionUser(t, srv, "hooks@test.com")
			s := newSession(t, srv, u.ID)
			for range 2 {
				if err := srv.Sessions.Delete(t.Context(), s.Token); err != nil {
					t.Fatal(err)
				}
			}
			if err := srv.Sessions.DeleteByUser(t.Context(), u.ID); err != nil {
				t.Fatal(err)
			}
			if before.Len() != 1 || after.Len() != 1 || before.Last(t).ID != s.ID {
				t.Errorf("before ran %d times, after %d times", before.Len(), after.Len())
			}
		})
		t.Run("veto", func(t *testing.T) {
			srv, kv := store.server(t, func(c *betterauth.Config) {
				c.DatabaseHooks.Session.BeforeDelete = func(context.Context, *betterauth.Session) error { return betterauth.ErrCancelWrite }
			})
			ctx := t.Context()
			u := sessionUser(t, srv, "veto@test.com")
			s := newSession(t, srv, u.ID)
			for name, revoke := range map[string]func() error{
				"one": func() error { return srv.Sessions.Delete(ctx, s.Token) },
				"all": func() error { return srv.Sessions.DeleteByUser(ctx, u.ID) },
			} {
				if err := revoke(); err != nil || sessionGone(t, srv, s.Token) {
					t.Errorf("%s: %v, gone %v", name, err, sessionGone(t, srv, s.Token))
				}
			}
			if kv != nil && (!kv.has(s.Token) || !kv.has("active-sessions-"+u.ID)) {
				t.Error("the copies are gone")
			}
			// Deleting the user ends its sessions regardless.
			if err := srv.Users.Delete(ctx, u.ID); err != nil {
				t.Fatal(err)
			}
			if !sessionGone(t, srv, s.Token) {
				t.Error("the session outlived its user")
			}
			if kv != nil && (kv.has(s.Token) || kv.has("active-sessions-"+u.ID) || !kv.has("revoked-sessions-before-"+u.ID)) {
				t.Error("secondary storage was not cleaned")
			}
		})
		t.Run("failing after hook", func(t *testing.T) {
			fail := errors.New("after hook failed")
			srv, _ := store.server(t, func(c *betterauth.Config) {
				c.DatabaseHooks.Session.AfterDelete = func(context.Context, *betterauth.Session) error { return fail }
			})
			ctx := t.Context()
			u := sessionUser(t, srv, "failing@test.com")
			s := newSession(t, srv, u.ID)
			if err := srv.Sessions.DeleteByUser(ctx, u.ID); !errors.Is(err, fail) || !sessionGone(t, srv, s.Token) {
				t.Errorf("%v, gone %v", err, sessionGone(t, srv, s.Token))
			}
			s = newSession(t, srv, u.ID)
			if err := srv.Users.Delete(ctx, u.ID); !errors.Is(err, fail) || !sessionGone(t, srv, s.Token) {
				t.Errorf("user: %v, gone %v", err, sessionGone(t, srv, s.Token))
			}
		})
		t.Run("replacement created by a hook", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var srv *betterauthtest.Instance
				var next *betterauth.Session
				srv, _ = store.server(t, func(c *betterauth.Config) {
					c.DatabaseHooks.Session.AfterDelete = func(ctx context.Context, old *betterauth.Session) (err error) {
						next, err = srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: old.UserID})
						// Revocation must not happen later than this.
						time.Sleep(time.Second)
						return err
					}
				})
				u := sessionUser(t, srv, "replacement@test.com")
				s := newSession(t, srv, u.ID)
				time.Sleep(time.Second)
				if err := srv.Sessions.DeleteByUser(t.Context(), u.ID); err != nil {
					t.Fatal(err)
				}
				if !sessionGone(t, srv, s.Token) || sessionGone(t, srv, next.Token) {
					t.Errorf("old gone %v, new gone %v", sessionGone(t, srv, s.Token), sessionGone(t, srv, next.Token))
				}
			})
		})
		t.Run("session created while a before hook runs", func(t *testing.T) {
			for name, wait := range map[string]time.Duration{"same millisecond": 0, "earlier": time.Second} {
				synctest.Test(t, func(t *testing.T) {
					var srv *betterauthtest.Instance
					var late *betterauth.Session
					srv, _ = store.server(t, func(c *betterauth.Config) {
						c.DatabaseHooks.Session.BeforeDelete = func(ctx context.Context, s *betterauth.Session) (err error) {
							time.Sleep(time.Second)
							late, err = srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: s.UserID})
							time.Sleep(wait)
							return err
						}
					})
					u := sessionUser(t, srv, "late@test.com")
					newSession(t, srv, u.ID)
					if err := srv.Sessions.DeleteByUser(t.Context(), u.ID); err != nil {
						t.Fatal(err)
					}
					if !sessionGone(t, srv, late.Token) {
						t.Errorf("%s: the late session is valid", name)
					}
				})
			}
		})
	})
}

// Refreshing a session while it is revoked must not bring it back.
func TestSessionsConcurrentRefreshAndRevoke(t *testing.T) {
	t.Parallel()
	forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
		srv, kv := store.server(t)
		ctx := t.Context()
		u := sessionUser(t, srv, "race@test.com")
		for round := range 25 {
			s := newSession(t, srv, u.ID)
			var wg sync.WaitGroup
			start := make(chan struct{})
			for range 4 {
				wg.Go(func() {
					<-start
					_, err := srv.Sessions.Update(ctx, s.Token, db.Patch{"expiresAt": time.Now().Add(time.Hour)})
					if err != nil && !errors.Is(err, db.ErrNotFound) {
						t.Error(err)
					}
				})
			}
			wg.Go(func() {
				<-start
				var err error
				if round%2 == 0 {
					err = srv.Sessions.Delete(ctx, s.Token)
				} else {
					err = srv.Sessions.DeleteByUser(ctx, u.ID)
				}
				if err != nil {
					t.Error(err)
				}
			})
			close(start)
			wg.Wait()
			if !sessionGone(t, srv, s.Token) {
				t.Fatalf("round %d: the revoked session is valid", round)
			}
			if kv != nil && kv.has(s.Token) {
				t.Fatalf("round %d: the copy is still there", round)
			}
		}
	})
}

// Concurrent sign-ins must not lose each other's entry in the list.
func TestSessionsConcurrentCreate(t *testing.T) {
	t.Parallel()
	srv, kv := sessionStore{kv: true}.server(t)
	u := sessionUser(t, srv, "concurrent@test.com")
	var wg sync.WaitGroup
	const n = 20
	for range n {
		wg.Go(func() {
			if _, err := srv.Sessions.Create(t.Context(), betterauth.SessionParams{UserID: u.ID}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if refs := kv.active(t, u.ID); len(refs) != n {
		t.Errorf("%d of %d sessions are listed", len(refs), n)
	}
}

// The lock of one process does not stop another server from revoking a session
// between the update of the row and that of its copy.
func TestSessionsRevokedByAnotherServer(t *testing.T) {
	t.Parallel()
	srv, kv := sessionStore{kv: true, stored: true}.server(t)
	other, err := betterauth.New(t.Context(), betterauth.Config{
		BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Database: srv.Config().Database,
		SecondaryStorage: kv.MemoryKV, Session: betterauth.SessionConfig{StoreInDatabase: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	u := sessionUser(t, srv, "servers@test.com")
	s := newSession(t, srv, u.ID)
	revoked := false
	kv.failWhen(func(op, key string) error {
		if op == "set" && key == s.Token && !revoked {
			revoked = true
			return other.Sessions.Delete(t.Context(), s.Token)
		}
		return nil
	})
	if _, err := srv.Sessions.Update(t.Context(), s.Token, db.Patch{"expiresAt": time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if !revoked || !sessionGone(t, srv, s.Token) || kv.has(s.Token) || kv.has("active-sessions-"+u.ID) {
		t.Errorf("revoked %v, session gone %v, copy left %v", revoked, sessionGone(t, srv, s.Token), kv.has(s.Token))
	}
}

// TestSessionsUserIsOvertaken has a second update between the first one and its
// copies of the user. The copies must not keep what the second one has taken away.
func TestSessionsUserIsOvertaken(t *testing.T) {
	t.Parallel()
	forSessionStores(t, withKV, func(t *testing.T, store sessionStore) {
		demote := func(t *testing.T, srv *betterauth.Auth, id string) {
			if _, err := srv.Users.Update(t.Context(), id, db.Patch{"name": "member"}); err != nil {
				t.Error(err)
			}
		}
		check := func(t *testing.T, srv *betterauthtest.Instance, token string) {
			t.Helper()
			if su, err := srv.Sessions.Get(t.Context(), token); err != nil || su.User.Name != "member" {
				t.Errorf("the session has %+v, %v", su, err)
			}
		}
		t.Run("during a hook", func(t *testing.T) {
			var srv *betterauthtest.Instance
			srv, _ = store.server(t, func(c *betterauth.Config) {
				c.DatabaseHooks.User.AfterUpdate = func(_ context.Context, u *betterauth.User) error {
					if u.Name == "admin" {
						demote(t, srv.Auth, u.ID)
					}
					return nil
				}
			})
			u := sessionUser(t, srv, "overtaken@test.com")
			s := newSession(t, srv, u.ID)
			if _, err := srv.Users.Update(t.Context(), u.ID, db.Patch{"name": "admin"}); err != nil {
				t.Fatal(err)
			}
			check(t, srv, s.Token)
		})
		t.Run("on another server", func(t *testing.T) {
			srv, kv := store.server(t)
			other, err := betterauth.New(t.Context(), betterauth.Config{
				BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Database: srv.Config().Database, SecondaryStorage: kv.MemoryKV,
				Session: betterauth.SessionConfig{StoreInDatabase: store.stored, PreserveInDatabase: store.preserve},
			})
			if err != nil {
				t.Fatal(err)
			}
			u := sessionUser(t, srv, "overtaken@test.com")
			s := newSession(t, srv, u.ID)
			overtaken := false
			kv.failWhen(func(op, key string) error {
				if op == "set" && key == s.Token && !overtaken {
					overtaken = true
					demote(t, other, u.ID)
				}
				return nil
			})
			if _, err := srv.Users.Update(t.Context(), u.ID, db.Patch{"name": "admin"}); err != nil || !overtaken {
				t.Fatal(err, overtaken)
			}
			check(t, srv, s.Token)
		})
	})
}

func TestSessionsDeleteExpired(t *testing.T) {
	t.Parallel()
	forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
		for _, hooks := range []bool{false, true} {
			var gone betterauthtest.Recorder[*betterauth.Session]
			srv, _ := store.server(t, func(c *betterauth.Config) {
				if !hooks {
					return
				}
				c.DatabaseHooks.Session.BeforeDelete = func(_ context.Context, s *betterauth.Session) error {
					if *s.UserAgent == "keep" {
						return betterauth.ErrCancelWrite
					}
					return nil
				}
				c.DatabaseHooks.Session.AfterDelete = gone.Record
			})
			ctx := t.Context()
			u := sessionUser(t, srv, "expired@test.com")
			active := newSession(t, srv, u.ID)
			add := func(n int, age time.Duration, agent string) {
				for range n {
					_, err := srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: u.ID, Customize: func(s *betterauth.Session) { s.UserAgent = &agent }})
					if err != nil {
						t.Fatal(err)
					}
				}
				if store.stored {
					if _, err := srv.DB().UpdateAll[betterauth.Session](ctx, db.Patch{"expiresAt": time.Now().Add(-age)}, db.Eq("userAgent", agent)); err != nil {
						t.Fatal(err)
					}
				}
			}
			add(3, 48*time.Hour, "old")
			add(2, 48*time.Hour, "keep")
			add(4, time.Hour, "recent")
			many := 0
			if store.name == "database" && !hooks { // more than one batch
				many = 501
			}
			for i := range many {
				old := time.Now().Add(-48 * time.Hour)
				if err := srv.DB().Insert(ctx, &betterauth.Session{Token: "many" + strconv.Itoa(i), UserID: u.ID, ExpiresAt: old, CreatedAt: old, UpdatedAt: old}); err != nil {
					t.Fatal(err)
				}
			}
			day, now := 5, 4
			switch {
			case !store.stored:
				day, now = 0, 0
			case hooks:
				day = 3
			default:
				day += many
			}
			if n, err := srv.Sessions.DeleteExpired(ctx, time.Now().Add(-24*time.Hour)); n != day || err != nil {
				t.Errorf("hooks %t: removed %d older than a day, want %d: %v", hooks, n, day, err)
			}
			if n, err := srv.Sessions.DeleteExpired(ctx, time.Now().Add(time.Hour*1000)); n != now || err != nil {
				t.Errorf("hooks %t: removed %d others, want %d: %v", hooks, n, now, err)
			}
			if want := 7; hooks && store.stored && gone.Len() != want {
				t.Errorf("AfterDelete ran %d times, want %d", gone.Len(), want)
			}
			if sessionGone(t, srv, active.Token) {
				t.Errorf("hooks %t: the active session is gone", hooks)
			}
		}
	})
}
