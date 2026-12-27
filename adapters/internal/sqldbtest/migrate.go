package sqldbtest

import (
	"context"
	_ "embed"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldb"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

//go:embed testdata/upstream.json
var upstreamJSON []byte

type plans struct {
	Create []string `json:"create"`
	Alter  []string `json:"alter"`
}

// upstream returns the statements of the TypeScript version.
func upstream(t *testing.T, dialect, ids string) plans {
	t.Helper()
	var all map[string]map[string]plans
	if err := json.Unmarshal(upstreamJSON, &all); err != nil {
		t.Fatal(err)
	}
	p, ok := all[dialect][ids]
	if !ok {
		p = all[dialect]["random"]
	}
	if len(p.Create) == 0 || len(p.Alter) == 0 {
		t.Fatalf("no upstream statements for %s with %s ids", dialect, ids)
	}
	return p
}

// Database is a new, empty database.
type Database struct {
	db.Opener
	Exec func(ctx context.Context, query string) error
}

func (d Database) exec(t *testing.T, statements ...string) {
	t.Helper()
	for _, s := range statements {
		if err := d.Exec(t.Context(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// tables are the statements of a schema that is migrated with Go.
func (d Database) tables(t *testing.T, s db.Schema) {
	t.Helper()
	Open(t, d, s, db.RandomIDs)
}

// quote adapts statements written with double quotes to MySQL.
func quote(dialect, s string) string {
	if dialect == "mysql" {
		return strings.ReplaceAll(s, `"`, "`")
	}
	return s
}

// plan is the result of planning a migration.
type plan struct {
	*db.Migration
	driver   db.Driver
	warnings []string
}

func (d Database) plan(t *testing.T, s db.Schema, ids db.IDs) (*plan, error) {
	t.Helper()
	var log recorder
	driver, err := d.Open(t.Context(), db.OpenOptions{Schema: s, IDs: ids, Logger: slog.New(&log)})
	if err != nil {
		t.Fatal(err)
	}
	m, err := driver.(db.Migrator).PlanMigration(t.Context())
	return &plan{m, driver, log.messages}, err
}

func (d Database) mustPlan(t *testing.T, s db.Schema, ids db.IDs) *plan {
	t.Helper()
	p, err := d.plan(t, s, ids)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *plan) apply(t *testing.T) {
	t.Helper()
	if err := p.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// settled fails unless the database needs no change for the schema.
func (d Database) settled(t *testing.T, s db.Schema, ids db.IDs) {
	t.Helper()
	p := d.mustPlan(t, s, ids)
	if len(p.Statements) > 0 || len(p.warnings) > 0 || len(p.Problems) > 0 || len(p.Unsafe) > 0 {
		t.Errorf("database is not settled:\nstatements %q\nwarnings %q\nproblems %q\nunsafe %q", p.Statements, p.warnings, p.Problems, p.Unsafe)
	}
	if found := p.check(t); len(found) > 0 {
		t.Errorf("schema check: %v", found)
	}
}

func (p *plan) check(t *testing.T) []db.SchemaFinding {
	t.Helper()
	found, err := p.driver.(db.SchemaChecker).CheckSchema(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return found
}

type recorder struct{ messages []string }

func (r *recorder) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelWarn }
func (r *recorder) WithAttrs([]slog.Attr) slog.Handler           { return r }
func (r *recorder) WithGroup(string) slog.Handler                { return r }
func (r *recorder) Handle(_ context.Context, rec slog.Record) error {
	r.messages = append(r.messages, rec.Message)
	return nil
}

func contains(list []string, parts ...string) bool {
	return slices.ContainsFunc(list, func(s string) bool {
		return !slices.ContainsFunc(parts, func(p string) bool { return !strings.Contains(s, p) })
	})
}

// TestMigrations checks migrations and the schema check of an adapter. open is
// called for every test and returns a new database.
func TestMigrations(t *testing.T, dialect string, open func(t *testing.T) Database) {
	m := migrations{dialect, open}
	for name, ids := range map[string]db.IDs{"random": db.RandomIDs, "uuid": db.UUIDs, "serial": db.SerialIDs} {
		t.Run("Statements/"+name, func(t *testing.T) { t.Parallel(); m.statements(t, name, ids) })
		t.Run("CreatedByUpstream/"+name, func(t *testing.T) { t.Parallel(); m.createdByUpstream(t, name, ids) })
	}
	for name, run := range map[string]func(*testing.T){
		"Types":           m.types,
		"UniqueColumn":    m.uniqueColumn,
		"StaticDefault":   m.staticDefault,
		"Unsafe":          m.unsafe,
		"Problems":        m.problems,
		"Drift":           m.drift,
		"CompoundIndex":   m.compoundIndex,
		"IndexConflicts":  m.indexConflicts,
		"UnboundedIndex":  m.unboundedIndex,
		"AdvisoryIndex":   m.advisoryIndex,
		"References":      m.references,
		"SharedTable":     m.sharedTable,
		"Unmanaged":       m.unmanaged,
		"CreationOrder":   m.creationOrder,
		"ConcurrentApply": m.concurrentApply,
		"ChangedDatabase": m.changedDatabase,
		"CheckSchema":     m.checkSchema,
	} {
		t.Run(name, func(t *testing.T) { t.Parallel(); run(t) })
	}
}

type migrations struct {
	dialect string
	open    func(t *testing.T) Database
}

func (m migrations) sql(s string) string { return quote(m.dialect, s) }

// statements compares the plan with the one of the TypeScript version.
func (m migrations) statements(t *testing.T, name string, ids db.IDs) {
	want := upstream(t, m.dialect, name)
	if m.dialect == "sqlite" && ids.Serial() {
		// Intended difference: SQLite would otherwise reuse deleted ids.
		for i, s := range want.Create {
			want.Create[i] = strings.Replace(s, `"id" integer not null primary key`, `"id" integer not null primary key autoincrement`, 1)
		}
	}
	if m.dialect == "mysql" {
		// Intended difference: a reference to another column than an id is as long
		// as that column. A client id, for example, may be a URL.
		for i, s := range want.Create {
			want.Create[i] = strings.Replace(s, "`userEmail` varchar(36)", "`userEmail` varchar(255)", 1)
		}
	}
	d := m.open(t)
	for _, stage := range []struct {
		later bool
		want  []string
	}{{false, want.Create}, {true, want.Alter}} {
		p := d.mustPlan(t, Schema(ids, stage.later), ids)
		if len(p.warnings) > 0 || len(p.Unsafe) > 0 || len(p.Problems) > 0 {
			t.Errorf("warnings %q, unsafe %q, problems %q", p.warnings, p.Unsafe, p.Problems)
		}
		for i := range max(len(p.Statements), len(stage.want)) {
			var got, want string
			if i < len(p.Statements) {
				got = p.Statements[i]
			}
			if i < len(stage.want) {
				want = stage.want[i]
			}
			if got != want {
				t.Errorf("statement %d\n got %s\nwant %s", i, got, want)
			}
		}
		p.apply(t)
		d.settled(t, Schema(ids, stage.later), ids)
	}
}

// createdByUpstream finds nothing to do in a database of the TypeScript
// version.
func (m migrations) createdByUpstream(t *testing.T, name string, ids db.IDs) {
	statements := upstream(t, m.dialect, name)
	d := m.open(t)
	d.exec(t, statements.Create...)
	d.settled(t, Schema(ids, false), ids)
	d.exec(t, statements.Alter...)
	d.settled(t, Schema(ids, true), ids)
}

// types has a column of every type a migration declares.
func (m migrations) types(t *testing.T) {
	d := m.open(t)
	s := db.Schema{{Key: "all", Name: "all_types", Columns: []*db.Column{
		id(),
		str("label"),
		kind("ratio", db.KindFloat),
		kind("count", db.KindInt, null),
		kind("total", db.KindInt, bigint),
		kind("active", db.KindBool),
		at("seenAt"),
		kind("meta", db.KindJSON),
		kind("tags", db.KindStrings),
		kind("scores", db.KindInts),
		str("status", enum("a", "b")),
	}}}
	d.mustPlan(t, s, db.RandomIDs).apply(t)
	d.settled(t, s, db.RandomIDs)
}

// uniqueColumn enforces a unique column on new and existing tables, and lets
// several rows leave a nullable one empty.
func (m migrations) uniqueColumn(t *testing.T) {
	d := m.open(t)
	table := func(cols ...*db.Column) db.Schema {
		return db.Schema{{Key: "item", Name: "item", Columns: append([]*db.Column{id()}, cols...)}}
	}
	created := []*db.Column{str("slug", unique, index), str("alias", unique, null)}
	p := d.mustPlan(t, table(created...), db.RandomIDs)
	if contains(p.Statements, "item_slug_uidx") {
		t.Errorf("the unique constraint is duplicated by an index: %q", p.Statements)
	}
	p.apply(t)
	insert := func(columns, values string) error {
		return d.Exec(t.Context(), m.sql(`INSERT INTO "item" (`+columns+`) VALUES (`+values+`)`))
	}
	for _, id := range []string{"1", "2"} {
		if err := insert(`"id", "slug"`, "'"+id+"', 's"+id+"'"); err != nil {
			t.Fatalf("second row without a value for a nullable unique column: %v", err)
		}
	}
	if insert(`"id", "slug"`, "'3', 's1'") == nil {
		t.Error("duplicate slug was accepted")
	}
	if err := insert(`"id", "slug", "alias"`, "'3', 's3', 'a'"); err != nil {
		t.Fatal(err)
	}
	if insert(`"id", "slug", "alias"`, "'4', 's4', 'a'") == nil {
		t.Error("duplicate alias was accepted")
	}

	later := table(append(created, str("key", unique, null))...)
	p = d.mustPlan(t, later, db.RandomIDs)
	if !contains(p.Statements, "create unique index", "item_key_uidx") || contains(p.Statements, "alter table", " unique") {
		t.Errorf("statements %q", p.Statements)
	}
	p.apply(t)
	d.settled(t, later, db.RandomIDs)
	if err := insert(`"id", "slug", "key"`, "'5', 's5', 'k'"); err != nil {
		t.Fatal(err)
	}
	if insert(`"id", "slug", "key"`, "'6', 's6', 'k'") == nil {
		t.Error("duplicate key was accepted")
	}
}

// staticDefault fills the rows of an existing table.
func (m migrations) staticDefault(t *testing.T) {
	d := m.open(t)
	base := func(more ...*db.Column) db.Schema {
		return db.Schema{{Key: "item", Name: "item", Columns: append([]*db.Column{id()}, more...)}}
	}
	d.tables(t, base())
	d.exec(t, m.sql(`INSERT INTO "item" ("id") VALUES ('1')`))
	text := `it's a \ "quoted" default`
	s := base(
		str("note", def(text)),
		kind("on", db.KindBool, def(true)),
		kind("off", db.KindBool, def(false)),
		kind("count", db.KindInt, def(int64(-3))),
		str("code", unique, def("unset")),
	)
	p := d.mustPlan(t, s, db.RandomIDs)
	if !contains(p.warnings, `Adding unique column "code"`) {
		t.Errorf("no warning about the shared default of a unique column: %q", p.warnings)
	}
	p.apply(t)
	d.settled(t, s, db.RandomIDs)
	rows, err := p.driver.Select(t.Context(), &db.Select{Table: s[0], Columns: s[0].Columns[1:]})
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var (
		note, code string
		on, off    bool
		count      int64
	)
	if !rows.Next() {
		t.Fatal("no row", rows.Err())
	}
	if err := rows.Scan(&note, &on, &off, &count, &code); err != nil {
		t.Fatal(err)
	}
	if note != text || !on || off || count != -3 || code != "unset" {
		t.Errorf("got %q %t %t %d %q", note, on, off, count, code)
	}
}

// unsafe refuses a required column that existing rows have no value for.
func (m migrations) unsafe(t *testing.T) {
	d := m.open(t)
	base := func(more ...*db.Column) db.Schema {
		return db.Schema{{Key: "item", Name: "item", Columns: append([]*db.Column{id()}, more...)}}
	}
	d.tables(t, base())
	s := base(str("issuer", named("connection_issuer")), kind("seats", db.KindInt), str("note", null))

	// An empty table has nothing to fill.
	p := d.mustPlan(t, s, db.RandomIDs)
	if len(p.Unsafe) > 0 || !contains(p.Statements, "connection_issuer", "not null") {
		t.Errorf("empty table: unsafe %q, statements %q", p.Unsafe, p.Statements)
	}

	d.exec(t, m.sql(`INSERT INTO "item" ("id") VALUES ('1')`))
	p = d.mustPlan(t, s, db.RandomIDs)
	if len(p.Unsafe) != 2 ||
		!strings.Contains(p.Unsafe[0], `Cannot add required column "connection_issuer" to populated table "item"`) ||
		!strings.Contains(p.Unsafe[0], "same empty string") ||
		!strings.Contains(p.Unsafe[1], `"seats"`) || strings.Contains(p.Unsafe[1], "empty string") {
		t.Errorf("unsafe %q", p.Unsafe)
	}
	if !contains(p.Statements, "connection_issuer") {
		t.Errorf("the plan cannot be inspected: %q", p.Statements)
	}
	if err := p.Apply(t.Context()); !errors.Is(err, db.ErrUnsafeMigration) || !strings.Contains(err.Error(), "connection_issuer") {
		t.Errorf("Apply = %v", err)
	}
	if found := p.check(t); len(found) != 3 {
		t.Errorf("a refused migration changed the table: %v", found)
	}
}

// problems reports a column that no insert fills.
func (m migrations) problems(t *testing.T) {
	d := m.open(t)
	table := func(cols ...*db.Column) db.Schema {
		return db.Schema{{Key: "account", Name: "account", Columns: append([]*db.Column{id()}, cols...)}}
	}
	d.tables(t, table(str("issuer"), str("legacy", null), at("since", now)))
	if m.dialect == "sqlite" { // has no default for times
		d.exec(t, `ALTER TABLE "account" DROP COLUMN "since"`)
	}
	p := d.mustPlan(t, table(), db.RandomIDs)
	if len(p.Statements) > 0 || len(p.Problems) != 1 || !strings.Contains(p.Problems[0], `Column "issuer" on table "account" is required but Better Auth never writes it`) {
		t.Errorf("statements %q, problems %q", p.Statements, p.Problems)
	}
	want := []db.SchemaFinding{{Problem: db.UnexpectedRequiredColumn, Table: "account", Column: "issuer"}}
	if got := p.check(t); !slices.Equal(got, want) {
		t.Errorf("check = %v", got)
	}
	if p := d.mustPlan(t, table(str("issuer")), db.RandomIDs); len(p.Problems) > 0 {
		t.Errorf("a configured column is reported: %q", p.Problems)
	}
}

// drift warns about differences that the migration leaves alone.
func (m migrations) drift(t *testing.T) {
	d := m.open(t)
	table := func(cols ...*db.Column) db.Schema {
		return db.Schema{{Key: "item", Name: "item", Columns: append([]*db.Column{id()}, cols...)}}
	}
	d.tables(t, table(str("seats", null)))
	p := d.mustPlan(t, table(kind("seats", db.KindInt)), db.RandomIDs)
	if len(p.warnings) != 2 ||
		!contains(p.warnings, `Column "seats" on table "item" stays nullable`) ||
		!contains(p.warnings, "Field seats in table item has a different type in the database. Expected number but got") {
		t.Errorf("warnings %q", p.warnings)
	}
	if len(p.Statements) > 0 {
		t.Errorf("statements %q", p.Statements)
	}
}

func directory(name string, uniqueIndex bool) db.Schema {
	return db.Schema{{
		Key: "directoryUser", Name: "directory_user",
		Columns: []*db.Column{id(), str("connectionId", named("connection_id")), str("externalId", named("external_id"))},
		Indexes: []db.Index{{Name: name, Columns: []string{"connectionId", "externalId"}, Unique: uniqueIndex}},
	}}
}

func (m migrations) compoundIndex(t *testing.T) {
	d := m.open(t)
	s := directory("", true)
	p := d.mustPlan(t, s, db.RandomIDs)
	want := m.sql(`create unique index "directory_user_connection_id_external_id_uidx" on "directory_user" ("connection_id", "external_id")`)
	if !slices.Contains(p.Statements, want) {
		t.Errorf("statements %q", p.Statements)
	}
	p.apply(t)
	d.settled(t, s, db.RandomIDs)
	insert := func(id, connection string) error {
		return d.Exec(t.Context(), m.sql(`INSERT INTO "directory_user" ("id", "connection_id", "external_id") VALUES ('`+id+`', '`+connection+`', 'employee-1')`))
	}
	if err := errors.Join(insert("1", "okta"), insert("2", "entra")); err != nil {
		t.Fatal(err)
	}
	if insert("3", "okta") == nil {
		t.Error("duplicate pair was accepted")
	}

	// Another definition under the same name is not silently accepted.
	if _, err := d.plan(t, directory("directory_user_connection_id_external_id_uidx", false), db.RandomIDs); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("changed uniqueness: %v", err)
	}

	// Indexes are added to existing tables, whatever the case of their names.
	named := directory("directory_identity", false)
	d.mustPlan(t, named, db.RandomIDs).apply(t)
	d.settled(t, directory("Directory_IDENTITY", false), db.RandomIDs)
}

func (m migrations) indexConflicts(t *testing.T) {
	const name = "directory_identity_uidx"
	varchar := "varchar(100)"
	create := []string{m.sql(`CREATE TABLE "directory_user" ("id" ` + varchar + ` PRIMARY KEY NOT NULL, "connection_id" ` + varchar + ` NOT NULL, "external_id" ` + varchar + ` NOT NULL)`)}
	mismatch := `database index "` + name + `" on table "directory_user" does not match`
	for what, tt := range map[string]struct {
		index string
		want  string // error, or "" if the index is accepted
		skip  []string
	}{
		"equal":       {index: `CREATE UNIQUE INDEX "Directory_Identity_UIDX" ON "directory_user" ("connection_id", "external_id")`},
		"columns":     {index: `CREATE UNIQUE INDEX "directory_identity_uidx" ON "directory_user" ("external_id")`, want: mismatch},
		"order":       {index: `CREATE UNIQUE INDEX "directory_identity_uidx" ON "directory_user" ("external_id", "connection_id")`, want: mismatch},
		"not unique":  {index: `CREATE INDEX "directory_identity_uidx" ON "directory_user" ("connection_id", "external_id")`, want: mismatch},
		"partial":     {index: `CREATE UNIQUE INDEX "directory_identity_uidx" ON "directory_user" ("connection_id", "external_id") WHERE "external_id" IS NOT NULL`, want: mismatch, skip: []string{"mysql"}},
		"prefix":      {index: `CREATE UNIQUE INDEX "directory_identity_uidx" ON "directory_user" ("connection_id", "external_id"(10))`, want: mismatch, skip: []string{"postgres", "sqlite", "mssql"}},
		"expression":  {index: `CREATE UNIQUE INDEX "directory_identity_uidx" ON "directory_user" ("connection_id", LOWER("external_id"))`, want: mismatch, skip: []string{"mysql", "mssql"}},
		"other table": {index: `CREATE INDEX "directory_identity_uidx" ON "reserved" ("subject")`, want: `already used by table "reserved"`, skip: []string{"mysql", "mssql"}},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			if slices.Contains(tt.skip, m.dialect) {
				t.Skip("not possible with " + m.dialect)
			}
			d := m.open(t)
			d.exec(t, create...)
			d.exec(t, m.sql(`CREATE TABLE "reserved" ("id" `+varchar+` PRIMARY KEY NOT NULL, "subject" `+varchar+` NOT NULL)`), m.sql(tt.index))
			p, err := d.plan(t, directory(name, true), db.RandomIDs)
			if tt.want == "" {
				if err != nil || len(p.Statements) > 0 {
					t.Errorf("got %v, %v", p.Migration, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) || errors.Is(err, db.ErrUnsafeMigration) {
				t.Errorf("got %v, want %q", err, tt.want)
			}
		})
	}
}

// unboundedIndex refuses an index whose keys would not fit later on.
func (m migrations) unboundedIndex(t *testing.T) {
	d := m.open(t)
	s := directory("", true)
	s[0].Indexes = nil
	d.tables(t, s)
	_, err := d.plan(t, directory("", true), db.RandomIDs)
	switch m.dialect {
	case "mysql", "mssql":
		if err == nil || !strings.Contains(err.Error(), "index key limit") {
			t.Errorf("got %v", err)
		}
	default:
		if err != nil {
			t.Error(err)
		}
	}
	if m.dialect != "mssql" {
		return
	}
	d.exec(t, `ALTER TABLE "directory_user" ALTER COLUMN "external_id" varchar(max) NOT NULL`)
	if _, err := d.plan(t, directory("", true), db.RandomIDs); err == nil || !strings.Contains(err.Error(), `column "external_id" is not bounded for SQL Server`) {
		if err == nil || !strings.Contains(err.Error(), "index key limit") {
			t.Errorf("got %v", err)
		}
	}
}

// advisoryIndex has an index that only makes queries faster. It is created where
// that needs no other column type, and never keeps a migration from running.
func (m migrations) advisoryIndex(t *testing.T) {
	plain := directory("", false)
	plain[0].Indexes = nil
	s := directory("directory_lookup", false)
	s[0].Indexes[0].Columns, s[0].Indexes[0].Advisory = []string{"externalId"}, true
	want := []string{m.sql(`create index "directory_lookup" on "directory_user" ("external_id")`)}
	bounded := m.dialect == "mysql" || m.dialect == "mssql"
	if bounded {
		want = nil
	}
	d := m.open(t)
	d.tables(t, plain)
	p := d.mustPlan(t, s, db.RandomIDs)
	if !slices.Equal(p.Statements, want) {
		t.Errorf("statements %q, want %q", p.Statements, want)
	}
	p.apply(t)
	d.settled(t, s, db.RandomIDs)

	// The columns of a new table keep their types.
	statements := func(s db.Schema) []string { return m.open(t).mustPlan(t, s, db.RandomIDs).Statements }
	if got := statements(s); !slices.Equal(got, append(statements(plain), want...)) {
		t.Errorf("a new table: %q", got)
	}
	if bounded {
		return
	}
	for what, index := range map[string]string{
		"another name":       `CREATE INDEX "mine" ON "directory_user" ("external_id", "connection_id")`,
		"another definition": `CREATE INDEX "directory_lookup" ON "directory_user" ("connection_id")`,
	} {
		d := m.open(t)
		d.tables(t, plain)
		d.exec(t, index)
		if p := d.mustPlan(t, s, db.RandomIDs); len(p.Statements) > 0 {
			t.Errorf("an index with %s: %q", what, p.Statements)
		}
	}
	partial := m.open(t)
	partial.tables(t, plain)
	partial.exec(t, `CREATE INDEX "mine" ON "directory_user" ("external_id") WHERE "external_id" = 'x'`)
	if p := partial.mustPlan(t, s, db.RandomIDs); !slices.Equal(p.Statements, want) {
		t.Errorf("a partial index: %q", p.Statements)
	}
}

// references resolves foreign keys by schema key, not by table name.
func (m migrations) references(t *testing.T) {
	schema := func(more ...*db.Column) db.Schema {
		return db.Schema{
			{Key: "user", Name: "account", Order: 1, Columns: []*db.Column{id(), str("email", named("email_address"), unique)}},
			{Key: "account", Name: "identity", Order: 3, Columns: append([]*db.Column{id(), str("userId", ref("user", "id", db.Cascade))}, more...)},
			{Key: "audit", Name: "audit", Columns: []*db.Column{id(), str("email", ref("user", "email", db.Cascade))}},
			{Key: "external", Name: "external", Columns: []*db.Column{id(), str("externalId", ref("external_user", "id", db.Restrict))}},
		}
	}
	d := m.open(t)
	p := d.mustPlan(t, schema(), db.RandomIDs)
	restrict := "restrict"
	if m.dialect == "mssql" {
		restrict = "no action"
	}
	for _, want := range [][]string{
		{`create table "identity"`, `references "account" ("id") on delete cascade`},
		{`create table "audit"`, `references "account" ("email_address") on delete cascade`},
		{`create table "external"`, `references "external_user" ("id") on delete ` + restrict},
	} {
		if !contains(p.Statements, m.sql(want[0]), m.sql(want[1])) {
			t.Errorf("no statement with %q in %q", want, p.Statements)
		}
	}
	idType := "varchar(36)"
	if m.dialect == "postgres" {
		idType = "text"
	}
	d.exec(t, m.sql(`CREATE TABLE "external_user" ("id" `+idType+` PRIMARY KEY NOT NULL)`))
	p.apply(t)

	p = d.mustPlan(t, schema(str("inviterId", null, ref("user", "id", db.NoAction))), db.RandomIDs)
	if len(p.Statements) != 1 || !contains(p.Statements, m.sql(`"inviterId"`), m.sql(`references "account" ("id") on delete no action`)) {
		t.Errorf("statements %q", p.Statements)
	}
	p.apply(t)
}

// sharedTable merges models with the same physical name.
func (m migrations) sharedTable(t *testing.T) {
	s := db.Schema{
		{Key: "first", Name: "shared", Columns: []*db.Column{id(), str("name")}},
		{Key: "second", Name: "shared", Columns: []*db.Column{id(), str("code", named("shared_code"), unique)}},
		{Key: "audit", Name: "audit", Columns: []*db.Column{id(), str("sharedCode", ref("second", "code", db.Cascade))}},
	}
	d := m.open(t)
	p := d.mustPlan(t, s, db.RandomIDs)
	if len(p.Statements) != 2 || !contains(p.Statements, m.sql(`create table "shared"`), m.sql(`"name"`), m.sql(`"shared_code"`)) ||
		!contains(p.Statements, m.sql(`references "shared" ("shared_code")`)) {
		t.Errorf("statements %q", p.Statements)
	}
	p.apply(t)
	d.settled(t, s, db.RandomIDs)
}

func (m migrations) unmanaged(t *testing.T) {
	d := m.open(t)
	s := db.Schema{{Key: "own", Name: "own_storage", Unmanaged: true, Columns: []*db.Column{id()}}}
	d.settled(t, s, db.RandomIDs)
}

// creationOrder creates referenced tables first.
func (m migrations) creationOrder(t *testing.T) {
	s := db.Schema{
		{Key: "c", Name: "c", Columns: []*db.Column{id(), str("bId", ref("b", "id", db.Cascade)), str("selfId", null, ref("c", "id", db.NoAction))}},
		{Key: "b", Name: "b", Columns: []*db.Column{id(), str("aId", ref("a", "id", db.Cascade))}},
		{Key: "z", Name: "z", Order: 2, Columns: []*db.Column{id()}},
		{Key: "a", Name: "a", Columns: []*db.Column{id()}},
		{Key: "y", Name: "y", Order: 1, Columns: []*db.Column{id()}},
	}
	d := m.open(t)
	p := d.mustPlan(t, s, db.RandomIDs)
	var got strings.Builder
	for _, s := range p.Statements {
		got.WriteByte(s[len("create table x")])
	}
	if got.String() != "yzabc" {
		t.Errorf("tables are created in the order %s", got.String())
	}
	p.apply(t)
	d.settled(t, s, db.RandomIDs)
}

// concurrentApply is several instances of an application that start at once.
func (m migrations) concurrentApply(t *testing.T) {
	d := m.open(t)
	var (
		wg   sync.WaitGroup
		errs = make([]error, 4)
	)
	for i := range errs {
		p := d.mustPlan(t, Schema(db.RandomIDs, false), db.RandomIDs)
		wg.Go(func() { errs[i] = p.Apply(t.Context()) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	d.settled(t, Schema(db.RandomIDs, false), db.RandomIDs)
}

// changedDatabase does not run statements that were planned for another state.
func (m migrations) changedDatabase(t *testing.T) {
	d := m.open(t)
	s := directory("", true)
	p := d.mustPlan(t, s, db.RandomIDs)
	s2 := directory("", true)
	s2[0].Indexes = nil
	if m.dialect != "postgres" && m.dialect != "sqlite" {
		s2[0].Columns[1].Sortable, s2[0].Columns[2].Sortable = true, true
	}
	d.tables(t, s2)
	if err := p.Apply(t.Context()); err == nil || !strings.Contains(err.Error(), "plan it again") {
		t.Errorf("got %v", err)
	}
	d.mustPlan(t, s, db.RandomIDs).apply(t)
	d.settled(t, s, db.RandomIDs)
}

func (m migrations) checkSchema(t *testing.T) {
	d := m.open(t)
	s := db.Schema{
		{Key: "user", Name: "users", Columns: []*db.Column{id(), str("name")}},
		{Key: "session", Name: "sessions", Columns: []*db.Column{id()}},
		{Key: "own", Name: "own_storage", Unmanaged: true, Columns: []*db.Column{id()}},
	}
	want := []db.SchemaFinding{{Problem: db.MissingTable, Table: "users"}, {Problem: db.MissingTable, Table: "sessions"}}
	if got := d.mustPlan(t, s, db.RandomIDs).check(t); !slices.Equal(got, want) {
		t.Errorf("empty database: %v", got)
	}
	d.exec(t, m.sql(`CREATE TABLE "users" ("legacy" varchar(20) NOT NULL, "extra" varchar(20), "since" varchar(20) DEFAULT 'x' NOT NULL)`))
	want = []db.SchemaFinding{
		{Problem: db.MissingColumn, Table: "users", Column: "id"},
		{Problem: db.MissingColumn, Table: "users", Column: "name"},
		{Problem: db.UnexpectedRequiredColumn, Table: "users", Column: "legacy"},
		{Problem: db.MissingTable, Table: "sessions"},
	}
	if got := d.mustPlan(t, s, db.RandomIDs).check(t); !slices.Equal(got, want) {
		t.Errorf("drifted database: %v", got)
	}
}

// TestAccepts checks which types, as the database reports them, count as equal
// to the declared ones.
func TestAccepts(t *testing.T, accepts func(db.Kind, string) bool, accepted, rejected map[db.Kind][]string) {
	t.Helper()
	for want, kinds := range map[bool]map[db.Kind][]string{true: accepted, false: rejected} {
		for kind, types := range kinds {
			for _, reported := range types {
				if got := accepts(kind, sqldb.NormalizeType(reported)); got != want {
					t.Errorf("%s for %s = %t", reported, sqldb.KindName(kind), got)
				}
			}
		}
	}
}
