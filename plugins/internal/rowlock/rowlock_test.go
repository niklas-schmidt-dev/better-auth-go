package rowlock_test

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/rowlock"
)

func user(t *testing.T, srv *betterauthtest.Instance) *betterauth.User {
	t.Helper()
	u, err := srv.Users.ByEmail(t.Context(), betterauthtest.TestUser().Email)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// eachDatabase runs a server whose users have another column that changes with
// every update.
func eachDatabase(t *testing.T, test func(t *testing.T, srv *betterauthtest.Instance)) {
	for _, name := range []betterauthtest.Database{"sqlite", "memory", "postgres", "mysql", "mssql", "mongodb"} {
		t.Run(string(name), func(t *testing.T) {
			t.Parallel()
			test(t, betterauthtest.Options{Database: name}.New(t, func(c *betterauth.Config) {
				c.User.Table.Extra = []*db.Column{
					{Name: "seenAt", Kind: db.KindTime, Nullable: true, OnUpdate: func() any { return time.Now() }},
					{Name: "nickname", Kind: db.KindString, Nullable: true},
				}
			}))
		})
	}
}

// Of transactions that count and then insert, each sees what the others have
// inserted.
func TestLock(t *testing.T) {
	t.Parallel()
	eachDatabase(t, func(t *testing.T, srv *betterauthtest.Instance) {
		const limit = 3
		conn, u := srv.DB(), user(t, srv)
		full := errors.New("full")
		mine := db.HasPrefix("identifier", "note-")
		var wg sync.WaitGroup
		for i := range 10 {
			wg.Go(func() {
				err := conn.InTx(t.Context(), func(ctx context.Context) error {
					if err := rowlock.User(ctx, conn, u); err != nil {
						return err
					}
					if n, err := conn.Count[betterauth.Verification](ctx, mine); err != nil {
						return err
					} else if n >= limit {
						return full
					}
					return conn.Insert(ctx, &betterauth.Verification{Identifier: "note-" + strconv.Itoa(i), Value: "x", ExpiresAt: time.Now().Add(time.Hour)})
				})
				if err != nil && !errors.Is(err, full) {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n, err := conn.Count[betterauth.Verification](t.Context(), mine); n != limit || err != nil {
			t.Errorf("%d rows, %v, want %d", n, err, limit)
		}
	})
}

func TestLockChangesNothing(t *testing.T) {
	t.Parallel()
	eachDatabase(t, func(t *testing.T, srv *betterauthtest.Instance) {
		conn := srv.DB()
		lock := func(u *betterauth.User) error {
			return conn.InTx(t.Context(), func(ctx context.Context) error { return rowlock.User(ctx, conn, u) })
		}
		unchanged := func(what string, copy *betterauth.User) {
			t.Helper()
			before := user(t, srv)
			if err := lock(copy); err != nil {
				t.Errorf("%s: %v", what, err)
			}
			if after := user(t, srv); !reflect.DeepEqual(after, before) {
				t.Errorf("%s: changed from %+v to %+v", what, before, after)
			}
		}
		created := user(t, srv)
		if created.Extra["seenAt"] != nil {
			t.Fatalf("user %+v", created)
		}
		unchanged("new row", created)
		time.Sleep(3 * time.Millisecond)
		if _, err := srv.Users.Update(t.Context(), created.ID, db.Patch{"nickname": "ada"}); err != nil {
			t.Fatal(err)
		}
		updated := user(t, srv)
		if !updated.UpdatedAt.After(created.UpdatedAt) || updated.Extra["seenAt"] == nil {
			t.Fatalf("user %+v", updated)
		}
		unchanged("copy from before the last change", created)
		unchanged("current copy", updated)

		if err := srv.Users.Delete(t.Context(), created.ID); err != nil {
			t.Fatal(err)
		}
		if err := lock(updated); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("a row that is gone: %v", err)
		}
	})
}
