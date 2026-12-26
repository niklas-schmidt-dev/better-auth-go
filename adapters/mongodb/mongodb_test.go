package mongodb_test

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldbtest"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mongodb"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/db/dbtest"
)

// newDatabase returns an empty database that is dropped afterwards.
func newDatabase(tb testing.TB, opts ...*options.ClientOptions) *mongo.Database {
	tb.Helper()
	client := connect(tb, opts...)
	database := client.Database("ba_" + strings.ToLower(rand.Text()))
	tb.Cleanup(func() {
		ctx := context.WithoutCancel(tb.Context())
		if err := database.Drop(ctx); err != nil {
			tb.Error(err)
		}
		if err := client.Disconnect(ctx); err != nil {
			tb.Error(err)
		}
	})
	return database
}

func connect(tb testing.TB, opts ...*options.ClientOptions) *mongo.Client {
	tb.Helper()
	uri := os.Getenv("BETTERAUTH_TEST_MONGODB")
	if uri == "" {
		tb.Skip("BETTERAUTH_TEST_MONGODB is not set, see scripts/testdb.sh")
	}
	client, err := mongo.Connect(append([]*options.ClientOptions{options.Client().ApplyURI(uri)}, opts...)...)
	if err != nil {
		tb.Fatal(err)
	}
	return client
}

// open opens a driver, which stops its background work before the database is
// dropped.
func open(tb testing.TB, o db.Opener, schema db.Schema, ids db.IDs, log *slog.Logger) db.Driver {
	tb.Helper()
	d, err := o.Open(tb.Context(), db.OpenOptions{Schema: schema, IDs: ids, Logger: log})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { d.(interface{ Close() error }).Close() })
	return d
}

func migrate(tb testing.TB, d db.Driver) *db.Migration {
	tb.Helper()
	m, err := d.(db.Migrator).PlanMigration(tb.Context())
	if err != nil {
		tb.Fatal(err)
	}
	if err := m.Apply(tb.Context()); err != nil {
		tb.Fatal(err)
	}
	return m
}

func TestConformance(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		migrate bool
		opts    mongodb.Options
	}{
		"migrated":             {migrate: true},
		"lazy indexes":         {},
		"without transactions": {opts: mongodb.Options{DisableTransactions: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			open := func(t *testing.T, schema db.Schema, ids db.IDs) db.Driver {
				if ids.Serial() {
					t.Skip("MongoDB has no auto-incrementing ids")
				}
				d := open(t, mongodb.New(newDatabase(t), tt.opts), schema, ids, nil)
				if tt.migrate {
					migrate(t, d)
				}
				return d
			}
			t.Run("Driver", func(t *testing.T) { dbtest.TestDriver(t, open) })
			t.Run("Conn", func(t *testing.T) { dbtest.TestConn(t, open) })
		})
	}
}

func TestPool(t *testing.T) { // not parallel: it counts goroutines
	name := "ba_" + strings.ToLower(rand.Text())
	drop := func(client *mongo.Client) {
		if err := client.Database(name).Drop(context.WithoutCancel(t.Context())); err != nil {
			t.Error(err)
		}
	}
	disconnect := func(client *mongo.Client) {
		if err := client.Disconnect(context.WithoutCancel(t.Context())); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() {
		client := connect(t)
		drop(client)
		disconnect(client)
	})
	sqldbtest.TestPool(t, func(t *testing.T, conns int) sqldbtest.Pool {
		client := connect(t, options.Client().SetMaxPoolSize(uint64(conns)))
		drop(client)
		return sqldbtest.Pool{Opener: mongodb.New(client.Database(name), mongodb.Options{}), InUse: client.NumberSessionsInProgress, Close: func() { disconnect(client) }}
	})
}

func TestOpenErrors(t *testing.T) {
	t.Parallel()
	client, err := mongo.Connect(options.Client().ApplyURI("mongodb://127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Disconnect(context.WithoutCancel(t.Context())) })
	table := func(name, column string) db.Schema {
		return db.Schema{{Key: "user", Name: name, Columns: []*db.Column{{Name: "id", Kind: db.KindString}, {Name: "x", DBName: column, Kind: db.KindString}}}}
	}
	for name, tt := range map[string]struct {
		db   *mongo.Database
		opts db.OpenOptions
		want string
	}{
		"nil database": {nil, db.OpenOptions{}, "nil database"},
		"serial ids":   {client.Database("x"), db.OpenOptions{IDs: db.SerialIDs}, "auto-incrementing ids are not supported"},
		"path":         {client.Database("x"), db.OpenOptions{Schema: table("user", "a.b")}, `"a.b" is not a valid field name`},
		"operator":     {client.Database("x"), db.OpenOptions{Schema: table("user", "$where")}, `"$where" is not a valid field name`},
		"collection":   {client.Database("x"), db.OpenOptions{Schema: table("us$er", "a")}, `"us$er" is not a valid collection name`},
		"fine":         {client.Database("x"), db.OpenOptions{Schema: table("auth.user", "a")}, ""},
	} {
		_, err := mongodb.New(tt.db, mongodb.Options{}).Open(t.Context(), tt.opts)
		if (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A server that cannot be reached must not look like one without transactions.
func TestUnreachable(t *testing.T) {
	t.Parallel()
	client, err := mongo.Connect(options.Client().ApplyURI("mongodb://127.0.0.1:1/?serverSelectionTimeoutMS=50"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Disconnect(context.WithoutCancel(t.Context())) })
	d := open(t, mongodb.New(client.Database("x"), mongodb.Options{}), dbtest.Schema(db.RandomIDs), db.RandomIDs, nil)
	if _, err := d.Begin(t.Context()); err == nil || errors.Is(err, db.ErrNoTransactions) {
		t.Errorf("Begin: %v", err)
	}
	if _, err := d.Count(t.Context(), dbtest.Schema(db.RandomIDs).Table("item"), nil); err == nil {
		t.Error("Count succeeded")
	}
}

func Benchmark(b *testing.B) { sqldbtest.Benchmark(b, mongodb.New(newDatabase(b), mongodb.Options{})) }
