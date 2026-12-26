package mongodb_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mongodb"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// logs collects log lines.
type logs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logs) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(b)
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *logs) logger() *slog.Logger { return slog.New(slog.NewTextHandler(l, nil)) }

func str(name string) *db.Column { return &db.Column{Name: name, Kind: db.KindString} }

// people is a schema with a unique column and an index of the table.
func people(t *testing.T, opts db.SchemaOptions) db.Schema {
	t.Helper()
	email, code := str("email"), str("code")
	email.Unique, code.Unique = true, true
	schema, err := db.ResolveSchema(opts,
		&db.Table{Key: "user", Columns: []*db.Column{email, str("name")}},
		&db.Table{Key: "employee", Columns: []*db.Column{{Name: "connectionId", DBName: "connection_id", Kind: db.KindString}, {Name: "externalId", DBName: "external_id", Kind: db.KindString}},
			Indexes: []db.Index{{Columns: []string{"connectionId", "externalId"}, Unique: true}}},
		&db.Table{Key: "external", Unmanaged: true, Columns: []*db.Column{code}},
	)
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

const (
	emailIndex    = "user_email_uidx"
	employeeIndex = "employee_connection_id_external_id_uidx"
)

func insert(ctx context.Context, d db.Driver, t *db.Table, values ...string) error {
	q := &db.Insert{Table: t}
	for i := 0; i < len(values); i += 2 {
		q.Values = append(q.Values, db.Assign{Column: t.Column(values[i]), Value: values[i+1]})
	}
	_, err := d.Insert(ctx, q)
	return err
}

func liveIndexes(t *testing.T, c *mongo.Collection) map[string]bson.M {
	t.Helper()
	cursor, err := c.Indexes().List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var list []bson.M
	if err := cursor.All(t.Context(), &list); err != nil {
		t.Fatal(err)
	}
	out := map[string]bson.M{}
	for _, ix := range list {
		if name := ix["name"].(string); name != "_id_" {
			delete(ix, "name")
			delete(ix, "v")
			out[name] = ix
		}
	}
	return out
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("%s did not happen", what)
}

func TestIndexDefinitions(t *testing.T) {
	t.Parallel()
	unique := func(name string, kind db.Kind, ref *db.Reference) *db.Column {
		return &db.Column{Name: name, Kind: kind, Unique: true, Nullable: true, Ref: ref}
	}
	required, slug, code, lookup := str("email"), str("slug"), str("code"), str("userId")
	required.Unique, slug.Index, code.Unique, lookup.Index = true, true, true, true
	lookup.DBName = "user_id"
	table := &db.Table{
		Key: "member", Columns: []*db.Column{
			required, slug, code, lookup, str("a"), str("b"),
			unique("handle", db.KindString, nil), unique("badge", db.KindInt, nil), unique("rate", db.KindFloat, nil),
			unique("bornAt", db.KindTime, nil), unique("chief", db.KindBool, nil),
			unique("partnerId", db.KindString, &db.Reference{Table: "member", Column: "id"}),
			unique("settings", db.KindJSON, nil), unique("tags", db.KindStrings, nil),
		},
		Indexes: []db.Index{
			{Name: "member_code_lookup", Columns: []string{"code"}},
			{Name: "member_slug_lookup", Columns: []string{"slug"}},
			{Columns: []string{"a", "b", "id"}, Unique: true},
			{Columns: []string{"b"}, Advisory: true},
		},
	}
	schema, err := db.ResolveSchema(db.SchemaOptions{Plural: true}, table)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bson.M{}
	key := func(names ...string) bson.D {
		var out bson.D
		for _, n := range names {
			out = append(out, bson.E{Key: n, Value: int32(1)})
		}
		return out
	}
	partial := func(field, op string, v any) {
		want["members_"+field+"_uidx"] = bson.M{"key": key(field), "unique": true, "partialFilterExpression": bson.D{{Key: field, Value: bson.D{{Key: op, Value: v}}}}}
	}
	want["members_email_uidx"] = bson.M{"key": key("email"), "unique": true}
	want["members_code_uidx"] = bson.M{"key": key("code"), "unique": true}
	want["members_user_id_idx"] = bson.M{"key": key("user_id")}
	want["member_code_lookup"] = bson.M{"key": key("code")}
	want["member_slug_lookup"] = bson.M{"key": key("slug")}
	want["members_b_idx"] = bson.M{"key": key("b")}
	want["members_a_b_id_uidx"] = bson.M{"key": key("a", "b", "_id"), "unique": true}
	partial("handle", "$gte", "")
	partial("badge", "$gte", math.Inf(-1))
	partial("rate", "$gte", math.Inf(-1))
	partial("bornAt", "$gte", bson.DateTime(-8.64e15))
	partial("chief", "$type", "bool")
	partial("partnerId", "$type", bson.A{"string", "objectId", "binData"})

	database := newDatabase(t)
	d := open(t, mongodb.New(database, mongodb.Options{}), schema, db.RandomIDs, nil)
	m := migrate(t, d)
	got := liveIndexes(t, database.Collection("members"))
	if names := slices.Sorted(maps.Keys(got)); !slices.Equal(names, slices.Sorted(maps.Keys(want))) {
		t.Errorf("indexes %v", names)
	}
	for name := range want {
		check(t, name, got[name], want[name])
	}
	if len(m.Statements) != len(want) {
		t.Errorf("%d statements for %d indexes", len(m.Statements), len(want))
	}
	for _, s := range []string{
		`db.getCollection("members").createIndex({"a":1,"b":1,"_id":1},{"name":"members_a_b_id_uidx","unique":true})`,
		`db.getCollection("members").createIndex({"bornAt":1},{"name":"members_bornAt_uidx","unique":true,"partialFilterExpression":{"bornAt":{"$gte":new Date(-8640000000000000)}}})`,
	} {
		if !slices.Contains(m.Statements, s) {
			t.Errorf("no statement %s", s)
		}
	}
	// A driver that finds everything in place creates nothing.
	if again := migrate(t, open(t, mongodb.New(database, mongodb.Options{}), schema, db.RandomIDs, nil)); len(again.Statements)+len(again.Problems) != 0 {
		t.Errorf("second migration: %+v", again)
	}

	// Several documents without a value do not collide, two equal values do.
	member := schema.Table("member")
	for i, email := range []string{"1", "2"} {
		if err := insert(t.Context(), d, member, "email", email, "code", email, "a", email, "b", "x"); err != nil {
			t.Errorf("document %d without optional values: %v", i, err)
		}
	}
	if err := insert(t.Context(), d, member, "email", "3", "code", "3", "handle", "ada"); err != nil {
		t.Fatal(err)
	}
	if err := insert(t.Context(), d, member, "email", "4", "code", "4", "handle", "ada"); !errors.Is(err, db.ErrUnique) {
		t.Errorf("second handle: %v", err)
	}
}

// watched is a driver behind a proxy that logs.
type watched struct {
	db.Driver
	*proxy
	logs     *logs
	schema   db.Schema
	database *mongo.Database
	users    *mongo.Collection
}

func watch(t *testing.T, seed bool) *watched {
	t.Helper()
	w := &watched{proxy: &proxy{}, logs: &logs{}, schema: people(t, db.SchemaOptions{})}
	w.database = newDatabase(t, w.client())
	w.users = w.database.Collection("user")
	if seed {
		for _, c := range []*mongo.Collection{w.users, w.database.Collection("employee")} {
			if _, err := c.InsertOne(t.Context(), bson.D{{Key: "email", Value: "seed@example.com"}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	w.Driver = open(t, mongodb.New(w.database, mongodb.Options{}), w.schema, db.RandomIDs, w.logs.logger())
	return w
}

func (w *watched) table(key string) *db.Table { return w.schema.Table(key) }

func (w *watched) read(t *testing.T) {
	t.Helper()
	if _, err := w.Count(t.Context(), w.table("user"), nil); err != nil {
		t.Fatal(err)
	}
}

func (w *watched) add(t *testing.T, email string) {
	t.Helper()
	if err := insert(t.Context(), w, w.table("user"), "email", email); err != nil {
		t.Fatal(err)
	}
}

func TestAutomaticIndexes(t *testing.T) {
	t.Parallel()
	w := watch(t, false)
	for _, e := range []string{"a", "b"} {
		w.add(t, e)
	}
	// They exist before the first document of an empty collection.
	if err := insert(t.Context(), w, w.table("user"), "email", "a"); !errors.Is(err, db.ErrUnique) {
		t.Errorf("duplicate: %v", err)
	}
	employee := []string{"connectionId", "okta", "externalId", "1"}
	if err := insert(t.Context(), w, w.table("employee"), employee...); err != nil {
		t.Fatal(err)
	}
	if err := insert(t.Context(), w, w.table("employee"), employee...); !errors.Is(err, db.ErrUnique) {
		t.Errorf("duplicate pair: %v", err)
	}
	if err := insert(t.Context(), w, w.table("external"), "code", "a"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{emailIndex, employeeIndex} {
		if n := w.count("createIndexes", name); n != 1 {
			t.Errorf("%s was created %d times", name, n)
		}
	}
	if n := w.count("createIndexes", ""); n != 2 {
		t.Errorf("%d indexes were created, one of them for an unmanaged table", n)
	}
	if w.logs.String() != "" {
		t.Errorf("logged %s", w.logs)
	}
}

// Building an index of a big collection must not hold up requests.
func TestIndexesInBackground(t *testing.T) {
	t.Parallel()
	w := watch(t, true)
	hold := make(chan struct{})
	w.fail(&fault{command: "createIndexes", index: emailIndex, hold: hold})
	w.read(t) // a read is enough to start
	eventually(t, "index creation", func() bool { return w.count("createIndexes", emailIndex) == 1 })
	w.read(t)
	w.add(t, "a")
	close(hold)
}

func TestTransactionsWaitForTableIndexes(t *testing.T) {
	t.Parallel()
	w := watch(t, true)
	conn, err := db.NewConn(w, w.schema, db.ConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// The transaction already uses the collection when it needs the index.
	attempts := 0
	err = conn.InTx(t.Context(), func(ctx context.Context) error {
		attempts++
		if _, err := conn.Count[employee](ctx); err != nil {
			return err
		}
		return conn.Insert(ctx, &employee{ConnectionID: "okta", ExternalID: "1"})
	})
	if err != nil || attempts != 2 {
		t.Errorf("%d attempts, %v", attempts, err)
	}
	if _, ok := liveIndexes(t, w.database.Collection("employee"))[employeeIndex]; !ok {
		t.Error("no index")
	}
}

type employee struct {
	ID           string `db:"id"`
	ConnectionID string `db:"connectionId"`
	ExternalID   string `db:"externalId"`
}

func (employee) TableKey() string { return "employee" }

// Without its table-level index a table takes no writes, but duplicates can be
// removed.
func TestTableIndexOverDuplicates(t *testing.T) {
	t.Parallel()
	w := watch(t, false)
	docs := w.database.Collection("employee")
	pair := bson.D{{Key: "connection_id", Value: "secret"}, {Key: "external_id", Value: "1"}}
	if _, err := docs.InsertMany(t.Context(), []any{pair, pair}); err != nil {
		t.Fatal(err)
	}
	write := func() error {
		return insert(t.Context(), w, w.table("employee"), "connectionId", "okta", "externalId", "2")
	}
	for range 2 {
		if err := write(); err == nil || errors.Is(err, db.ErrUnique) || !strings.Contains(err.Error(), employeeIndex) ||
			!strings.Contains(err.Error(), "already contains duplicate values") || strings.Contains(err.Error(), "secret") {
			t.Fatalf("write = %v", err)
		}
	}
	conn, err := db.NewConn(w, w.schema, db.ConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	inTx := func() error {
		return conn.InTx(t.Context(), func(ctx context.Context) error {
			return conn.Insert(ctx, &employee{ConnectionID: "okta", ExternalID: "3"})
		})
	}
	if err := inTx(); err == nil || errors.Is(err, db.ErrTxConflict) || !strings.Contains(err.Error(), "already contains duplicate values") {
		t.Errorf("write in a transaction = %v", err)
	}
	if n, err := conn.Delete[employee](t.Context(), db.Eq("connectionId", "secret")); n != 2 || err != nil {
		t.Fatalf("delete = %d, %v", n, err)
	}
	if err := inTx(); err != nil {
		t.Errorf("write in a transaction after the cleanup: %v", err)
	}
	if err := write(); err != nil {
		t.Errorf("write after the cleanup: %v", err)
	}
}

func TestTableIndexMismatch(t *testing.T) {
	t.Parallel()
	w := watch(t, false)
	docs := w.database.Collection("employee")
	if _, err := docs.Indexes().CreateOne(t.Context(), mongo.IndexModel{Keys: bson.D{{Key: "external_id", Value: 1}}, Options: options.Index().SetName(employeeIndex)}); err != nil {
		t.Fatal(err)
	}
	err := insert(t.Context(), w, w.table("employee"), "connectionId", "okta", "externalId", "2")
	if err == nil || !strings.Contains(err.Error(), "an existing index has the same name and another definition") {
		t.Errorf("write = %v", err)
	}
	m, err := w.Driver.(db.Migrator).PlanMigration(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Problems) != 1 || !strings.Contains(m.Problems[0], employeeIndex) {
		t.Errorf("problems %v", m.Problems)
	}
}

func TestMigrationOverDuplicates(t *testing.T) {
	t.Parallel()
	w := watch(t, false)
	if _, err := w.users.InsertMany(t.Context(), []any{bson.D{{Key: "email", Value: "secret"}}, bson.D{{Key: "email", Value: "secret"}}}); err != nil {
		t.Fatal(err)
	}
	m, err := w.Driver.(db.Migrator).PlanMigration(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Unsafe) != 1 || !strings.Contains(m.Unsafe[0], emailIndex) || strings.Contains(m.Unsafe[0], "secret") {
		t.Errorf("unsafe %v", m.Unsafe)
	}
	if err := m.Apply(t.Context()); !errors.Is(err, db.ErrUnsafeMigration) {
		t.Errorf("Apply = %v", err)
	}
	if n := w.count("createIndexes", ""); n != 0 {
		t.Errorf("%d indexes were created", n)
	}
}

func TestIndexFailures(t *testing.T) {
	t.Parallel()
	existing := func(name string, unique bool) mongo.IndexModel {
		opts := options.Index().SetName(name)
		if unique {
			opts.SetUnique(true)
		}
		return mongo.IndexModel{Keys: bson.D{{Key: "email", Value: 1}}, Options: opts}
	}
	for name, tt := range map[string]struct {
		existing, meanwhile []mongo.IndexModel
		seed                string
		reply               bson.D
		tries               int
		want                string // logged once, or nothing
	}{
		"duplicates": {seed: "seed@example.com", tries: 1, want: "the collection already contains duplicate values"},
		"equivalent index with another name": {
			existing: []mongo.IndexModel{existing("email_1", true)}, tries: 0},
		"equivalent index created meanwhile": {
			meanwhile: []mongo.IndexModel{existing("email_1", true)}, reply: serverError(85), tries: 1},
		"index without uniqueness": {
			existing: []mongo.IndexModel{existing("email_1", false)}, reply: serverError(85), tries: 1,
			want: `the index \"email_1\" has the same key and different options`},
		"unique index next to another one": {
			existing: []mongo.IndexModel{existing("email_1", false), existing("email_u", true)}, reply: serverError(85), tries: 0},
		"name in use":   {reply: serverError(86), tries: 1, want: "an existing index has the same name and another definition"},
		"no permission": {reply: serverError(13), tries: 1, want: "the database user may not create indexes"},
		"other failure": {reply: serverError(0), tries: 1, want: "simulated failure"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := watch(t, true)
			if tt.seed != "" {
				if _, err := w.users.InsertOne(t.Context(), bson.D{{Key: "email", Value: tt.seed}}); err != nil {
					t.Fatal(err)
				}
			}
			for _, ix := range tt.existing {
				if _, err := w.users.Indexes().CreateOne(t.Context(), ix); err != nil {
					t.Fatal(err)
				}
			}
			if tt.reply != nil {
				w.fail(&fault{command: "createIndexes", index: emailIndex, reply: tt.reply, before: func() {
					for _, ix := range tt.meanwhile {
						if _, err := w.users.Indexes().CreateOne(t.Context(), ix); err != nil {
							t.Error(err)
						}
					}
				}})
			}
			w.read(t)
			if tt.meanwhile != nil {
				eventually(t, "second look", func() bool { return w.count("listIndexes", "") == 3 })
			}
			w.settle(t)
			for _, e := range []string{"a", "b", "c"} {
				w.add(t, e)
			}
			w.settle(t)
			if n := w.count("createIndexes", emailIndex); n != tt.tries {
				t.Errorf("%d attempts, want %d", n, tt.tries)
			}
			eventually(t, "log line", func() bool { return strings.Contains(w.logs.String(), tt.want) })
			out := w.logs.String()
			if tt.want == "" {
				if out != "" {
					t.Errorf("logged %s", out)
				}
				return
			}
			if strings.Count(out, tt.want) != 1 || strings.Count(out, "\n") != 1 || !strings.Contains(out, "level=ERROR") || !strings.Contains(out, emailIndex) {
				t.Errorf("logged %s", out)
			}
			if strings.Contains(out, "example.com") {
				t.Error("the log shows a stored value")
			}
		})
	}
}

// settle waits until the background work has looked at every collection and
// then for the attempts that follow.
func (w *watched) settle(t *testing.T) {
	t.Helper()
	eventually(t, "check of both collections", func() bool { return w.count("listIndexes", "") >= 2 })
	last := -1
	eventually(t, "end of index creation", func() bool {
		n := w.count("createIndexes", "") + w.count("listIndexes", "")
		time.Sleep(50 * time.Millisecond)
		same := n == last
		last = n
		return same
	})
}

func TestIndexRetries(t *testing.T) {
	t.Parallel()
	for name, reply := range map[string]bson.D{"network error": nil, "primary steps down": serverError(189)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := watch(t, true)
			f := w.fail(&fault{command: "createIndexes", index: emailIndex, times: 2, reply: reply})
			attempts := func() int { return w.count("createIndexes", emailIndex) }
			w.read(t)
			eventually(t, "first attempt", func() bool { return attempts() == 1 })

			// A transaction does not start another one.
			w.settle(t)
			conn, err := db.NewConn(w, w.schema, db.ConnOptions{})
			if err != nil {
				t.Fatal(err)
			}
			before := 0
			if err := conn.InTx(t.Context(), func(ctx context.Context) error {
				// Again if the failure above has cost it the connection.
				before = attempts()
				return conn.Insert(ctx, &person{Email: "tx"})
			}); err != nil {
				t.Fatal(err)
			}
			w.settle(t)
			if n := attempts(); n > before+1 {
				t.Errorf("%d attempts during a transaction", n-before)
			}

			eventually(t, "index", func() bool {
				w.read(t)
				_, ok := liveIndexes(t, w.users)[emailIndex]
				return ok
			})
			w.settle(t)
			if n := attempts(); n != f.used+1 {
				t.Errorf("%d attempts for %d failures", n, f.used)
			}
			w.read(t)
			w.settle(t)
			if n := attempts(); n != f.used+1 {
				t.Error("an attempt after success")
			}
			if n := w.count("createIndexes", employeeIndex); n != 0 {
				t.Errorf("a table-level index was created %d times without a write", n)
			}
			out := w.logs.String()
			if strings.Count(out, "\n") != 1 || !strings.Contains(out, "level=WARN") {
				t.Errorf("logged %s", out)
			}
		})
	}
}

// Two drivers of one adapter, each with its own schema, retry on their own.
func TestRetriesPerDriver(t *testing.T) {
	t.Parallel()
	p := &proxy{}
	database := newDatabase(t, p.client())
	adapter := mongodb.New(database, mongodb.Options{})
	count := map[string]func(){}
	for _, name := range []string{"first", "second"} {
		schema := people(t, db.SchemaOptions{Tables: map[string]db.TableOptions{"user": {Name: name}, "employee": {Name: name + "_employee"}}})
		if _, err := database.Collection(name).InsertOne(t.Context(), bson.D{{Key: "email", Value: "seed"}}); err != nil {
			t.Fatal(err)
		}
		d := open(t, adapter, schema, db.RandomIDs, nil)
		count[name] = func() {
			if _, err := d.Count(t.Context(), schema.Table("user"), nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	p.fail(&fault{command: "createIndexes", index: "first_email_uidx", times: 1, reply: serverError(11600)})
	created := func(name string) func() bool {
		return func() bool { _, ok := liveIndexes(t, database.Collection(name))[name+"_email_uidx"]; return ok }
	}
	count["first"]()
	eventually(t, "first attempt", func() bool { return p.count("createIndexes", "first_email_uidx") == 1 })
	eventually(t, "index of the second driver", func() bool { count["second"](); return created("second")() })
	eventually(t, "index of the first driver", func() bool { count["first"](); return created("first")() })
	if n := p.count("createIndexes", "first_email_uidx"); n != 2 {
		t.Errorf("%d attempts", n)
	}
}

func TestCloseStopsIndexCreation(t *testing.T) {
	t.Parallel()
	w := watch(t, true)
	w.fail(&fault{command: "createIndexes", index: emailIndex, hold: make(chan struct{})})
	w.read(t)
	eventually(t, "index creation", func() bool { return w.count("createIndexes", emailIndex) == 1 })
	closed := make(chan struct{})
	go func() { w.Driver.(interface{ Close() error }).Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waits for the index")
	}
	if out := w.logs.String(); out != "" {
		t.Errorf("logged %s", out)
	}
	w.read(t) // statements still work
}
