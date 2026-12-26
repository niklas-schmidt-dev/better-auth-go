package sqldb

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// fakeDialect has the syntax of a database without needing one.
type fakeDialect struct {
	Dialect
	syntax   Syntax
	bind     func(any) any
	classify func(error) Class
}

func (d fakeDialect) Name() string             { return "fake" }
func (d fakeDialect) Syntax() Syntax           { return d.syntax }
func (d fakeDialect) Bind(v any) any           { return d.bind(v) }
func (d fakeDialect) Classify(err error) Class { return d.classify(err) }

func numbered(prefix string) func([]byte, int) []byte {
	return func(b []byte, n int) []byte { return strconv.AppendInt(append(b, prefix...), int64(n), 10) }
}

var (
	postgresLike = fakeDialect{bind: BindNative, syntax: Syntax{
		Quote: '"', Param: numbered("$"), ArrayIn: true, ILike: true, ForUpdate: " FOR UPDATE", EmptyInsert: " DEFAULT VALUES",
	}}
	mysqlLike = fakeDialect{bind: BindBits, syntax: Syntax{
		Quote: '`', Param: func(b []byte, _ int) []byte { return append(b, '?') }, Returning: ReturningNone,
		NoLimit: " LIMIT 18446744073709551615", ForUpdate: " FOR UPDATE", EmptyInsert: " () VALUES ()",
		IndexKeyBytes: 3072, IndexCharBytes: 4, IndexTextLength: 191,
	}}
	mssqlLike = fakeDialect{bind: BindISO, syntax: Syntax{
		Quote: '"', Param: numbered("@p"), Returning: OutputClause, Top: true, LikeClass: true, CastASCII: true,
		EmptyInsert: " DEFAULT VALUES", IndexKeyBytes: 1700, IndexCharBytes: 1, IndexTextLength: 255,
	}}
)

func testConfig(d fakeDialect, ids db.IDs, opts Options) *config {
	return New(d, nil, db.OpenOptions{IDs: ids}, opts).config
}

var (
	colID     = &db.Column{Name: "id", Kind: db.KindString}
	colName   = &db.Column{Name: "name", DBName: "full_name", Kind: db.KindString}
	colNote   = &db.Column{Name: "note", Kind: db.KindString, Nullable: true}
	colCount  = &db.Column{Name: "count", Kind: db.KindInt}
	colActive = &db.Column{Name: "active", Kind: db.KindBool}
	colSeen   = &db.Column{Name: "seenAt", Kind: db.KindTime}
	colMeta   = &db.Column{Name: "meta", Kind: db.KindJSON}
	colTags   = &db.Column{Name: "tags", Kind: db.KindStrings}
	colOwner  = &db.Column{Name: "ownerId", Kind: db.KindString, Ref: &db.Reference{Table: "owner", Column: "id"}}
	items     = &db.Table{Key: "item", Name: "item", Columns: []*db.Column{colID, colName, colNote, colCount, colActive, colSeen, colMeta, colTags, colOwner}}
	owners    = &db.Table{Key: "owner", Name: "auth.owner", Columns: []*db.Column{colID, colName}}
)

func eq(c *db.Column, v any) db.Cond { return db.Cond{Column: c, Op: db.OpEq, Value: v} }

func TestStatements(t *testing.T) {
	t.Parallel()
	seen := time.Date(2024, 2, 29, 23, 59, 58, 123_456_789, time.FixedZone("", 3600))
	utc := time.Date(2024, 2, 29, 22, 59, 58, 123_000_000, time.UTC)
	page := &db.Select{Table: items, Columns: []*db.Column{colID}, Limit: 5, Offset: 10}
	join := &db.Select{
		Table: items, Columns: []*db.Column{colID, colName}, Where: []db.Cond{eq(colID, "x")}, Limit: 1,
		Join:    &db.Join{Table: owners, Left: colOwner, Right: colID, Columns: []*db.Column{colName}, Where: []db.Cond{eq(colName, "y")}},
		OrderBy: []db.Order{{Column: colCount, Desc: true}, {Column: colID}},
	}
	insert := &db.Insert{Table: items, Values: []db.Assign{
		{Column: colName, Value: "n"}, {Column: colNote}, {Column: colActive, Value: true}, {Column: colSeen, Value: seen},
		{Column: colMeta, Value: map[string]any{"a": "<&>"}}, {Column: colTags, Value: []string{}},
	}}
	set := []db.Assign{{Column: colCount, Value: int64(-1), Add: true}, {Column: colNote, Value: "x"}}
	guard := []db.Cond{eq(colName, "n"), {Column: colCount, Op: db.OpGt, Value: int64(0)}}
	returning := []*db.Column{colID, colCount}

	for _, tt := range []struct {
		name    string
		dialect fakeDialect
		opts    Options
		build   func(*config) *builder
		sql     string
		args    []any
	}{
		{"join", postgresLike, Options{}, func(c *config) *builder { return c.statement(items).selectRows(join) },
			`SELECT t."id", t."full_name", j."full_name" FROM "item" AS t INNER JOIN "auth"."owner" AS j ON j."id" = t."ownerId" AND j."full_name" = $1 WHERE t."id" = $2 ORDER BY t."count" DESC, t."id" LIMIT 1`,
			[]any{"y", "x"}},
		{"schema", postgresLike, Options{Schema: "my.schema"}, func(c *config) *builder { return c.statement(items).selectRows(page) },
			`SELECT "id" FROM "my.schema"."item" LIMIT 5 OFFSET $1`, []any{int64(10)}},
		{"offset", mysqlLike, Options{}, func(c *config) *builder {
			return c.statement(items).selectRows(&db.Select{Table: items, Columns: []*db.Column{colID}, Offset: 2})
		}, "SELECT `id` FROM `item` LIMIT 18446744073709551615 OFFSET ?", []any{int64(2)}},
		{"mssql page", mssqlLike, Options{}, func(c *config) *builder { return c.statement(items).selectRows(page) },
			`SELECT "id" FROM "item" ORDER BY "id" OFFSET @p1 ROWS FETCH NEXT 5 ROWS ONLY`, []any{int64(10)}},
		{"mssql limit", mssqlLike, Options{}, func(c *config) *builder {
			return c.statement(items).selectRows(&db.Select{Table: items, Columns: []*db.Column{colID}, Limit: 5, Where: []db.Cond{eq(colName, "a"), eq(colNote, "é")}})
		}, `SELECT TOP (5) "id" FROM "item" WHERE "full_name" = CAST(@p1 AS varchar(8000)) AND "note" = @p2`, []any{"a", "é"}},
		{"insert", postgresLike, Options{}, func(c *config) *builder { return c.statement(items).insert(insert, returning) },
			`INSERT INTO "item" ("full_name", "note", "active", "seenAt", "meta", "tags") VALUES ($1, $2, $3, $4, $5, $6) RETURNING "id", "count"`,
			[]any{"n", nil, true, utc, `{"a":"<&>"}`, "[]"}},
		{"mssql insert", mssqlLike, Options{}, func(c *config) *builder { return c.statement(items).insert(insert, returning) },
			`INSERT INTO "item" ("full_name", "note", "active", "seenAt", "meta", "tags") OUTPUT inserted."id", inserted."count" VALUES (@p1, @p2, @p3, @p4, @p5, @p6)`,
			[]any{"n", nil, int64(1), "2024-02-29T22:59:58.123Z", `{"a":"<&>"}`, "[]"}},
		{"insert nothing", postgresLike, Options{}, func(c *config) *builder { return c.statement(items).insert(&db.Insert{Table: items}, returning[:1]) },
			`INSERT INTO "item" DEFAULT VALUES RETURNING "id"`, nil},
		{"mssql insert nothing", mssqlLike, Options{}, func(c *config) *builder { return c.statement(items).insert(&db.Insert{Table: items}, returning[:1]) },
			`INSERT INTO "item" OUTPUT inserted."id" DEFAULT VALUES`, nil},
		{"update one", postgresLike, Options{}, func(c *config) *builder { return c.statement(items).update(items, set, guard, true, returning) },
			`UPDATE "item" SET "count" = COALESCE("count", 0) + $1, "note" = $2 WHERE "id" = (SELECT "id" FROM "item" WHERE "full_name" = $3 AND "count" > $4 LIMIT 1 FOR UPDATE) RETURNING "id", "count"`,
			[]any{int64(-1), "x", "n", int64(0)}},
		{"update by id", postgresLike, Options{}, func(c *config) *builder {
			return c.statement(items).update(items, set[1:], append(guard, eq(colID, "i")), true, returning)
		}, `UPDATE "item" SET "note" = $1 WHERE "full_name" = $2 AND "count" > $3 AND "id" = $4 RETURNING "id", "count"`, []any{"x", "n", int64(0), "i"}},
		{"mssql update one", mssqlLike, Options{}, func(c *config) *builder { return c.statement(items).update(items, set, guard[1:], true, returning) },
			`UPDATE TOP (1) "item" SET "count" = COALESCE("count", 0) + @p1, "note" = @p2 OUTPUT inserted."id", inserted."count" WHERE "count" > @p3`,
			[]any{int64(-1), "x", int64(0)}},
		{"delete one", postgresLike, Options{}, func(c *config) *builder { return c.statement(items).delete(items, guard, true, returning) },
			`DELETE FROM "item" WHERE "id" = (SELECT "id" FROM "item" WHERE "full_name" = $1 AND "count" > $2 LIMIT 1 FOR UPDATE) RETURNING "id", "count"`,
			[]any{"n", int64(0)}},
		{"mssql delete one", mssqlLike, Options{}, func(c *config) *builder { return c.statement(items).delete(items, guard[1:], true, returning) },
			`DELETE TOP (1) FROM "item" OUTPUT deleted."id", deleted."count" WHERE "count" > @p1`, []any{int64(0)}},
		{"identity insert", mssqlLike, Options{}, func(c *config) *builder {
			return c.statement(items).insert(&db.Insert{Table: items, Values: []db.Assign{{Column: colID, Value: int64(7)}}}, nil).identityInsert(items)
		}, `SET IDENTITY_INSERT "item" ON; INSERT INTO "item" ("id") VALUES (@p1); SET IDENTITY_INSERT "item" OFF`, []any{int64(7)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := tt.build(testConfig(tt.dialect, db.RandomIDs, tt.opts))
			if b.err != nil {
				t.Fatal(b.err)
			}
			if got := string(b.b); got != tt.sql {
				t.Errorf("sql\n got %s\nwant %s", got, tt.sql)
			}
			if !reflect.DeepEqual(b.args, tt.args) {
				t.Errorf("args = %#v, want %#v", b.args, tt.args)
			}
		})
	}
}

func TestConditions(t *testing.T) {
	t.Parallel()
	fold := func(c db.Cond) db.Cond { c.Fold = true; return c }
	op := func(c *db.Column, o db.Op, v any) db.Cond { return db.Cond{Column: c, Op: o, Value: v} }
	at := time.Date(2024, 1, 2, 3, 4, 5, 6_000_000, time.UTC)
	for _, tt := range []struct {
		name    string
		dialect fakeDialect
		cond    db.Cond
		sql     string
		args    []any
	}{
		{"eq null", postgresLike, eq(colNote, nil), `"note" IS NULL`, nil},
		{"ne null", postgresLike, op(colNote, db.OpNe, nil), `"note" IS NOT NULL`, nil},
		{"lt null", postgresLike, op(colNote, db.OpLt, nil), `1 = 0`, nil},
		{"like null", postgresLike, op(colNote, db.OpContains, nil), `1 = 0`, nil},
		{"bool", mysqlLike, eq(colActive, false), "`active` = ?", []any{int64(0)}},
		{"in", postgresLike, op(colName, db.OpIn, []any{`a"b\c`, "d,e}"}), `"full_name" = ANY($1)`, []any{`{"a\"b\\c","d,e}"}`}},
		{"not in", postgresLike, op(colCount, db.OpNotIn, []any{int64(1), int64(-2)}), `"count" <> ALL($1)`, []any{"{1,-2}"}},
		{"in times", postgresLike, op(colSeen, db.OpIn, []any{at}), `"seenAt" = ANY($1)`, []any{`{"2024-01-02T03:04:05.006Z"}`}},
		{"in documents", postgresLike, op(colMeta, db.OpIn, []any{1, "a"}), `"meta" = ANY($1)`, []any{`{"1","\"a\""}`}},
		{"in list", mysqlLike, op(colName, db.OpIn, []any{"a", "b"}), "`full_name` IN (?, ?)", []any{"a", "b"}},
		{"in documents list", mysqlLike, op(colMeta, db.OpNotIn, []any{"a"}), "`meta` NOT IN (?)", []any{`"a"`}},
		{"in nothing", mysqlLike, op(colName, db.OpIn, []any{}), "1 = 0", nil},
		{"not in nothing", postgresLike, op(colName, db.OpNotIn, []any{}), "1 = 1", nil},
		{"fold", postgresLike, fold(eq(colName, "Ab")), `LOWER("full_name") = LOWER($1)`, []any{"Ab"}},
		{"fold null", postgresLike, fold(eq(colName, nil)), `"full_name" IS NULL`, nil},
		{"fold in", postgresLike, fold(op(colName, db.OpNotIn, []any{"A", "B"})), `LOWER("full_name") NOT IN (LOWER($1), LOWER($2))`, []any{"A", "B"}},
		{"contains", postgresLike, op(colName, db.OpContains, `50%_!\[`), `"full_name" LIKE $1 ESCAPE '!'`, []any{`%50!%!_!!\[%`}},
		{"prefix", mssqlLike, op(colName, db.OpHasPrefix, `[a`), `"full_name" LIKE @p1 ESCAPE '!'`, []any{`![a%`}},
		{"suffix fold", postgresLike, fold(op(colName, db.OpHasSuffix, "a")), `"full_name" ILIKE $1 ESCAPE '!'`, []any{"%a"}},
		{"contains fold", mysqlLike, fold(op(colName, db.OpContains, "A")), "LOWER(`full_name`) LIKE LOWER(?) ESCAPE '!'", []any{"%A%"}},
		{"groups", postgresLike, db.Cond{Or: true, Group: []db.Cond{eq(colName, "a"), {Group: []db.Cond{eq(colCount, int64(1)), eq(colNote, nil)}}}},
			`("full_name" = $1 OR ("count" = $2 AND "note" IS NULL))`, []any{"a", int64(1)}},
		{"empty or", postgresLike, db.Cond{Or: true}, "1 = 0", nil},
		{"empty and", postgresLike, db.Cond{}, "1 = 1", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := testConfig(tt.dialect, db.RandomIDs, Options{}).statement(items)
			b.cond(&tt.cond)
			if b.err != nil {
				t.Fatal(b.err)
			}
			if got := string(b.b); got != tt.sql {
				t.Errorf("sql\n got %s\nwant %s", got, tt.sql)
			}
			if !reflect.DeepEqual(b.args, tt.args) {
				t.Errorf("args = %#v, want %#v", b.args, tt.args)
			}
		})
	}
}

// TestJSONLists has room for two values besides the spare arguments.
func TestJSONLists(t *testing.T) {
	t.Parallel()
	small := func(d fakeDialect) fakeDialect {
		d.syntax.MaxArgs = spareArgs + 2
		d.syntax.JSONRows = func(param string, list []any) string { return fmt.Sprintf("rows(%s, %T)", param, list[0]) }
		return d
	}
	at := time.Date(2024, 1, 2, 3, 4, 5, 6_000_000, time.UTC)
	in := func(c *db.Column, list ...any) db.Cond { return db.Cond{Column: c, Op: db.OpIn, Value: list} }
	notIn := func(c *db.Column, list ...any) db.Cond { return db.Cond{Column: c, Op: db.OpNotIn, Value: list} }
	fold := func(c db.Cond) db.Cond { c.Fold = true; return c }
	for _, tt := range []struct {
		name    string
		dialect fakeDialect
		conds   []db.Cond
		sql     string
		args    []any
	}{
		{"short", mssqlLike, []db.Cond{in(colCount, int64(1), int64(2))}, `"count" IN (@p1, @p2)`, []any{int64(1), int64(2)}},
		{"long", mssqlLike, []db.Cond{notIn(colName, `a"`, "é", "\xff")}, `"full_name" NOT IN (SELECT value FROM rows(@p1, string) WHERE value IS NOT NULL)`, []any{"[\"a\\\"\",\"é\",\"\ufffd\"]"}},
		{"after other arguments", mssqlLike, []db.Cond{eq(colCount, int64(1)), in(colCount, int64(1), int64(2))}, `"count" = @p1 AND "count" IN (SELECT value FROM rows(@p2, int64) WHERE value IS NOT NULL)`, []any{int64(1), "[1,2]"}},
		{"stored form", mssqlLike, []db.Cond{in(colSeen, at, at, at), in(colActive, true, false, true)}, `"seenAt" IN (SELECT value FROM rows(@p1, string) WHERE value IS NOT NULL) AND "active" IN (SELECT value FROM rows(@p2, int64) WHERE value IS NOT NULL)`,
			[]any{`["2024-01-02T03:04:05.006Z","2024-01-02T03:04:05.006Z","2024-01-02T03:04:05.006Z"]`, "[1,0,1]"}},
		{"documents", mssqlLike, []db.Cond{in(colMeta, 1, "a", "b")}, `"meta" IN (SELECT value FROM rows(@p1, string) WHERE value IS NOT NULL)`, []any{`["1","\"a\"","\"b\""]`}},
		{"folded", postgresLike, []db.Cond{fold(in(colName, "A", "B", "C"))}, `LOWER("full_name") IN (SELECT LOWER(value) FROM rows($1, string) WHERE value IS NOT NULL)`, []any{`["A","B","C"]`}},
		{"array", postgresLike, []db.Cond{in(colName, "A", "B", "C")}, `"full_name" = ANY($1)`, []any{`{"A","B","C"}`}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := testConfig(small(tt.dialect), db.RandomIDs, Options{}).statement(items).join(tt.conds, " AND ")
			if b.err != nil {
				t.Fatal(b.err)
			}
			if got := string(b.b); got != tt.sql {
				t.Errorf("sql\n got %s\nwant %s", got, tt.sql)
			}
			if !reflect.DeepEqual(b.args, tt.args) {
				t.Errorf("args = %#v, want %#v", b.args, tt.args)
			}
		})
	}
}

// TestNativeUUID keeps text that is no UUID away from uuid columns only.
func TestNativeUUID(t *testing.T) {
	t.Parallel()
	c := testConfig(postgresLike, db.UUIDs, Options{NativeUUID: true})
	c.uuids.Store(&uuidColumns{columns: map[columnKey]bool{{"item", "id"}: true}, complete: true})
	const valid = "0190a0b0-0000-7000-8000-000000000000"
	for _, tt := range []struct {
		cond db.Cond
		sql  string
	}{
		{eq(colID, valid), `"id" = $1`},
		{eq(colID, "x"), `1 = 0`},
		{db.Cond{Column: colID, Op: db.OpNe, Value: "x"}, `"id" IS NOT NULL`},
		{db.Cond{Column: colID, Op: db.OpIn, Value: []any{"x", valid}}, `"id" = ANY($1)`},
		{db.Cond{Column: colID, Op: db.OpIn, Value: []any{"x"}}, `1 = 0`},
		{db.Cond{Column: colID, Op: db.OpNotIn, Value: []any{"x"}}, `"id" IS NOT NULL`},
		{db.Cond{Column: colID, Op: db.OpContains, Value: "x"}, `CAST("id" AS text) LIKE $1 ESCAPE '!'`},
		{eq(colOwner, "x"), `"ownerId" = $1`}, // created as text
	} {
		b := c.statement(items)
		b.cond(&tt.cond)
		if got := string(b.b); got != tt.sql {
			t.Errorf("got %s, want %s", got, tt.sql)
		}
	}
}

func TestIdentifiersAreQuoted(t *testing.T) {
	t.Parallel()
	evil := &db.Table{Name: `a"b`, Columns: []*db.Column{{Name: "x", DBName: "`c\" --", Kind: db.KindString}}}
	q := &db.Select{Table: evil, Columns: evil.Columns}
	for _, tt := range []struct {
		dialect fakeDialect
		want    string
	}{
		{postgresLike, "SELECT \"`c\"\" --\" FROM \"a\"\"b\""},
		{mysqlLike, "SELECT ```c\" --` FROM `a\"b`"},
	} {
		if got := string(testConfig(tt.dialect, db.RandomIDs, Options{}).statement(evil).selectRows(q).b); got != tt.want {
			t.Errorf("got %s, want %s", got, tt.want)
		}
	}
}

func TestIndexLength(t *testing.T) {
	t.Parallel()
	wide := &physicalTable{id: defaultID}
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		wide.columns = append(wide.columns, &db.Column{Name: name, Kind: db.KindString})
	}
	wide.columns = append(wide.columns, &db.Column{Name: "n", Kind: db.KindInt}, &db.Column{Name: "free", Kind: db.KindString})
	wide.indexes = []resolvedIndex{{columns: []string{"a", "b", "c", "d", "e"}}, {columns: []string{"b", "n"}}}
	for _, tt := range []struct {
		column       string
		mysql, mssql int
	}{
		{"a", 153, 255}, // 3072 bytes / 4 per character / 5 columns
		{"b", 153, 255},
		{"n", 191, 255},
		{"free", 0, 0},
	} {
		if got := testConfig(mysqlLike, db.RandomIDs, Options{}).indexLength(wide, tt.column); got != tt.mysql {
			t.Errorf("mysql %s = %d, want %d", tt.column, got, tt.mysql)
		}
		if got := testConfig(mssqlLike, db.RandomIDs, Options{}).indexLength(wide, tt.column); got != tt.mssql {
			t.Errorf("mssql %s = %d, want %d", tt.column, got, tt.mssql)
		}
	}
	if got := testConfig(postgresLike, db.RandomIDs, Options{}).indexLength(wide, "a"); got != 0 {
		t.Errorf("postgres = %d, want no limit", got)
	}
}

func TestUnknownOperator(t *testing.T) {
	t.Parallel()
	d := New(postgresLike, nil, db.OpenOptions{}, Options{})
	_, err := d.Select(context.Background(), &db.Select{Table: items, Columns: items.Columns, Where: []db.Cond{{Column: colID, Value: "x"}}})
	if err == nil || !strings.Contains(err.Error(), "operator") {
		t.Errorf("got %v", err)
	}
	if errors.Is(err, db.ErrUnique) {
		t.Error("classified")
	}
}
