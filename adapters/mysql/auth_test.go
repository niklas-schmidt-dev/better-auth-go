package mysql_test

import (
	"encoding/json/v2"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mysql"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// TestRevocationPrecision covers databases whose session.createdAt was created
// without milliseconds, so that a session may seem to start after the moment
// that revoked it, and its replacement before that.
func TestRevocationPrecision(t *testing.T) {
	t.Parallel()
	type session struct {
		Token  string `json:"token"`
		UserID string `json:"userId"`
	}
	for _, columnType := range []string{"DATETIME(0)", "DATETIME(3)"} {
		start := func(t *testing.T) (*betterauthtest.Instance, *db.MemoryKV) {
			pool, kv := newDB(t, nil), db.NewMemoryKV()
			srv := betterauthtest.New(t, func(c *betterauth.Config) {
				c.Database, c.SecondaryStorage, c.Session.StoreInDatabase = mysql.New(pool, mysql.Options{}), kv, true
			})
			if _, err := pool.ExecContext(t.Context(), "ALTER TABLE session MODIFY createdAt "+columnType+" NOT NULL"); err != nil {
				t.Fatal(err)
			}
			return srv, kv
		}
		current := func(t *testing.T, c *betterauthtest.Client) session {
			t.Helper()
			res := c.Get(t, "/get-session").Want(t, 200).Decode[*struct {
				Session session `json:"session"`
			}](t)
			if res == nil {
				return session{}
			}
			return res.Session
		}
		t.Run(columnType+" session that is not indexed", func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv, kv := start(t)
				owner := srv.SignIn(t)
				time.Sleep(600 * time.Millisecond) // rounded up to a second
				lost := srv.SignIn(t)
				s := current(t, lost)
				index := "active-sessions-" + s.UserID
				value, _, err := kv.Get(t.Context(), index)
				if err != nil {
					t.Fatal(err)
				}
				var entries []map[string]any
				if err := json.Unmarshal([]byte(value), &entries); err != nil {
					t.Fatal(err)
				}
				n := len(entries)
				entries = slices.DeleteFunc(entries, func(e map[string]any) bool { return e["token"] == s.Token })
				if len(entries) != n-1 {
					t.Fatalf("index %s", value)
				}
				rest, err := json.Marshal(entries)
				if err != nil {
					t.Fatal(err)
				}
				if err := kv.Set(t.Context(), index, string(rest), time.Hour); err != nil {
					t.Fatal(err)
				}
				time.Sleep(250 * time.Millisecond)
				owner.Post(t, "/revoke-sessions", nil).Want(t, 200)
				if current(t, lost).Token != "" {
					t.Error("the session was not revoked")
				}
			})
		})
		t.Run(columnType+" replacement", func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv, kv := start(t)
				owner, other := srv.SignIn(t), srv.SignIn(t)
				time.Sleep(1200 * time.Millisecond) // rounded down to a second
				owner.Post(t, "/change-password", map[string]any{
					"currentPassword": betterauthtest.TestUser().Password, "newPassword": "password-654321", "revokeOtherSessions": true,
				}).Want(t, 200)
				s := current(t, owner)
				if s.Token == "" || current(t, other).Token != "" {
					t.Fatalf("replacement %+v, other %+v", s, current(t, other))
				}
				if err := kv.Delete(t.Context(), s.Token); err != nil {
					t.Fatal(err)
				}
				if current(t, owner).Token != s.Token {
					t.Error("the replacement is lost with its copy")
				}
			})
		})
	}
}

// The default collation of MySQL ignores case and accents.
func TestLookalikeAddress(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Database = mysql.New(newDB(t, nil), mysql.Options{}) })
	u := &betterauth.User{Name: "Ada", Email: "ada@example.com"}
	if err := srv.Users.Create(t.Context(), u, betterauth.ProvisioningSource{Action: "create-user", Method: "admin"}); err != nil {
		t.Fatal(err)
	}
	if n, err := srv.DB().Count[betterauth.User](t.Context(), db.Eq("email", "ada@exámple.com")); n != 1 || err != nil {
		t.Fatalf("the database finds %d rows, %v", n, err)
	}
	for _, email := range []string{"ada@exámple.com", "ada@exa\u0301mple.com"} {
		if got, err := srv.Users.ByEmail(t.Context(), email); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("%s: %+v, %v", email, got, err)
		}
	}
	if got, err := srv.Users.ByEmail(t.Context(), "ADA@EXAMPLE.COM"); err != nil || got.ID != u.ID {
		t.Errorf("another case: %+v, %v", got, err)
	}
}
