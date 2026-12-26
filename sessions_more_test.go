package betterauth_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

func TestVerificationsDeleteHooks(t *testing.T) {
	t.Parallel()
	var before, after betterauthtest.Recorder[*betterauth.Verification]
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.DatabaseHooks.Verification = betterauth.Hooks[betterauth.Verification]{BeforeDelete: before.Record, AfterDelete: after.Record}
	})
	addVerification(t, srv, "deleted", "x", time.Minute)
	for range 2 {
		if err := srv.Verifications.Delete(t.Context(), "deleted"); err != nil {
			t.Fatal(err)
		}
	}
	if before.Len() != 1 || after.Len() != 1 || after.Last(t).Value != "x" {
		t.Errorf("before ran %d times, after %d times", before.Len(), after.Len())
	}
}

// unreadableUsers fails to load users by id.
type unreadableUsers struct {
	db.Driver
	err error
}

func (d unreadableUsers) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	if q.Table.Key == "user" {
		return nil, d.err
	}
	return d.Driver.Select(ctx, q)
}

func TestSessionsUserCannotBeRead(t *testing.T) {
	t.Parallel()
	srv, kv := sessionStore{kv: true}.server(t)
	timeout := errors.New("database read timed out")
	broken, err := betterauth.New(t.Context(), betterauth.Config{
		BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, SecondaryStorage: kv,
		Database: wrappedDatabase{srv.Config().Database, func(d db.Driver) db.Driver { return unreadableUsers{d, timeout} }},
	})
	if err != nil {
		t.Fatal(err)
	}
	// A copy without the user, which has to be loaded.
	const token = "copy-without-its-user-0000000000"
	at := time.Now().Add(time.Hour).UTC().Format("2006-01-02T15:04:05.000Z")
	_ = kv.Set(t.Context(), token, `{"session":{"id":"s","userId":"u","token":"`+token+`","expiresAt":"`+at+`","createdAt":"`+at+`","updatedAt":"`+at+`"},"user":null}`, time.Hour)
	if got, err := broken.Sessions.GetMany(t.Context(), []string{token}); got != nil || !errors.Is(err, timeout) {
		t.Errorf("many %+v, %v", got, err)
	}
	if got, err := broken.Sessions.Get(t.Context(), token); got != nil || !errors.Is(err, timeout) {
		t.Errorf("one %+v, %v", got, err)
	}
}

func TestSessionUserReferencesAppTable(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.Options{Database: "memory"}.New(t, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{{Name: "roleId", Kind: db.KindString, Nullable: true, Ref: &db.Reference{Table: "roles", Column: "id"}}}
	})
	if s := currentSession(t, srv.SignedIn(t), ""); s == nil || s.Session["id"] == "" {
		t.Errorf("session %+v", s)
	}
}

// Every endpoint that loads the session renews its cached copy.
func TestSessionCacheIsRenewedByOtherEndpoints(t *testing.T) {
	t.Parallel()
	srv := cacheModes[2].server(t)
	browser := srv.SignedIn(t)
	browser.SetCookie(dataCookie, "")
	r := browser.Get(t, "/list-sessions").Want(t, http.StatusOK)
	if c, ok := r.Cookie(dataCookie); !ok || c.Value == "" || c.MaxAge != 5*time.Minute {
		t.Errorf("cookie %+v", c)
	}
	srv.reads.Store(0)
	if currentSession(t, browser, "") == nil || srv.reads.Load() != 0 {
		t.Errorf("%d reads", srv.reads.Load())
	}
}

func TestCookieCacheBothInvalid(t *testing.T) {
	t.Parallel()
	forCacheModes(t, func(t *testing.T, m cacheMode) {
		srv := m.server(t)
		browser := srv.SignedIn(t)
		browser.SetCookie(dataCookie, "invalid")
		browser.SetCookie(tokenCookie, "invalid.signature")
		if currentSession(t, browser, "") != nil || srv.reads.Load() != 0 {
			t.Errorf("signed in after %d reads", srv.reads.Load())
		}
	})
}

// A newer or older version of the server may have written members that this one
// has no column for.
func TestCookieCacheUnknownMembers(t *testing.T) {
	t.Parallel()
	srv := cacheModes[0].server(t)
	browser := srv.SignedIn(t)
	cached, err := srv.CachedSession(requestOf(t, browser))
	if err != nil {
		t.Fatal(err)
	}
	cached.User.Extra = db.Values{"department": "engineering"}
	cached.Session.Extra = db.Values{"device": map[string]any{"os": "linux"}}
	keys, err := secret.New(betterauthtest.Secret)
	if err != nil {
		t.Fatal(err)
	}
	value, err := cookie.SealCompact(keys, cached, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	browser.SetCookie(dataCookie, value)
	srv.reads.Store(0)
	s := currentSession(t, browser, "")
	if s == nil || srv.reads.Load() != 0 || s.User["department"] != "engineering" || s.User["email"] != betterauthtest.TestUser.Email {
		t.Errorf("session %+v after %d reads", s, srv.reads.Load())
	}
	if got, err := cacheModes[0].reader(srv).Read(requestOf(t, browser)); err != nil || got == nil || got.User.Extra["department"] != "engineering" {
		t.Errorf("reader %+v, %v", got, err)
	}
}

func TestCookieCacheTooManyChunks(t *testing.T) {
	t.Parallel()
	// Other databases limit the length of a name.
	srv := cacheModes[0].server(t, func(c *betterauth.Config) { c.Database = memory.New() })
	browser := srv.Client()
	r := browser.SignUp(t, betterauthtest.Credentials{Name: strings.Repeat("x", 500_000), Email: "huge@test.com", Password: "password1234"}).Want(t, http.StatusOK)
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, dataCookie) && c.Value != "" {
			t.Errorf("cookie %s with %d bytes", c.Name, len(c.Value))
		}
	}
	if !strings.Contains(srv.logs.String(), "too large even after splitting") {
		t.Error("no warning")
	}
	if s := currentSession(t, browser, ""); s == nil || len(s.User["name"].(string)) != 500_000 {
		t.Error("the store did not answer")
	}
}
