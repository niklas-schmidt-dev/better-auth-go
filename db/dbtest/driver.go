// Package dbtest checks that a storage driver keeps the contract of package
// db. A driver runs both suites from its own tests:
//
//	func TestConformance(t *testing.T) {
//		dbtest.TestDriver(t, open)
//		dbtest.TestConn(t, open)
//	}
//
// open creates the tables of the schema in an empty, private database (or
// database schema), registers its removal with t.Cleanup and returns the
// driver. It is called several times and must not reuse storage.
package dbtest

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Open returns a driver for an empty database that holds the tables of the
// schema.
type Open func(t *testing.T, schema db.Schema, ids db.IDs) db.Driver

// Schema returns the resolved schema TestDriver works on. The owner table and
// some columns have physical names that differ from their logical ones.
func Schema(ids db.IDs) db.Schema {
	idKind := db.KindString
	if ids.Serial() {
		idKind = db.KindInt
	}
	return db.Schema{
		{
			Key: "owner", Name: "app_owners", Order: 1,
			Columns: []*db.Column{
				{Name: "id", Kind: idKind},
				{Name: "scope", Kind: db.KindString, Index: true, Sortable: true},
				{Name: "name", DBName: "full_name", Kind: db.KindString, Sortable: true},
				{Name: "email", Kind: db.KindString, Unique: true, Sortable: true},
				{Name: "handle", DBName: "public_handle", Kind: db.KindString, Unique: true, Sortable: true, Nullable: true},
			},
		},
		{
			Key: "item", Name: "item", Order: 2,
			Columns: []*db.Column{
				{Name: "id", Kind: idKind},
				{Name: "scope", Kind: db.KindString, Index: true, Sortable: true},
				{Name: "ownerId", DBName: "owner_ref", Kind: idKind, Nullable: true, Index: true, Ref: &db.Reference{Table: "owner", Column: "id"}},
				{Name: "label", Kind: db.KindString, Sortable: true},
				{Name: "note", DBName: "side_note", Kind: db.KindString, Nullable: true},
				{Name: "count", Kind: db.KindInt},
				{Name: "uses", DBName: "use_count", Kind: db.KindInt, Nullable: true},
				{Name: "big", Kind: db.KindInt, BigInt: true, Nullable: true},
				{Name: "score", Kind: db.KindFloat, Nullable: true},
				{Name: "active", Kind: db.KindBool},
				{Name: "flag", Kind: db.KindBool, Nullable: true},
				{Name: "seenAt", DBName: "seen_at", Kind: db.KindTime},
				{Name: "expiresAt", Kind: db.KindTime, Nullable: true},
				{Name: "meta", Kind: db.KindJSON, Nullable: true},
				{Name: "tags", Kind: db.KindStrings, Nullable: true},
				{Name: "numbers", Kind: db.KindInts, Nullable: true},
			},
			Indexes: []db.Index{{Name: "item_scope_label_idx", Columns: []string{"scope", "label"}}},
		},
	}
}

// TestDriver exercises the raw [db.Driver] contract.
func TestDriver(t *testing.T, open func(t *testing.T, schema db.Schema, ids db.IDs) db.Driver) {
	t.Run("RandomIDs", func(t *testing.T) {
		t.Parallel()
		s := newSuite(t, open, db.RandomIDs)
		for _, tt := range []struct {
			name string
			run  func(*testing.T, *suite)
		}{
			{"Name", testName},
			{"InsertReturning", testInsertReturning},
			{"Kinds", testKinds},
			{"Times", testTimes},
			{"JSON", testJSON},
			{"Arrays", testArrays},
			{"Comparisons", testComparisons},
			{"Nulls", testNulls},
			{"Fold", testFold},
			{"LikeEscaping", testLikeEscaping},
			{"In", testIn},
			{"LongIn", testLongIn},
			{"LongIDs", testLongIDs},
			{"Groups", testGroups},
			{"OrderLimitOffset", testOrderLimitOffset},
			{"EarlyClose", testEarlyClose},
			{"Join", testJoin},
			{"Count", testCount},
			{"UpdateOne", testUpdateOne},
			{"UpdateAll", testUpdateAll},
			{"RelativeUpdate", testRelativeUpdate},
			{"DeleteOne", testDeleteOne},
			{"DeleteAll", testDeleteAll},
			{"DeleteOneSingleWinner", testDeleteSingleWinner},
			{"DeleteOneDistinctRows", testDeleteDistinctRows},
			{"GuardedUpdateConcurrent", testGuardedUpdateConcurrent},
			{"Unique", testUnique},
			{"UniqueConcurrent", testUniqueConcurrent},
			{"TxCommit", testTxCommit},
			{"TxRollback", testTxRollback},
			{"TxIsolation", testTxIsolation},
			{"TxAfterUniqueViolation", testTxAfterUniqueViolation},
			{"TxConcurrent", testTxConcurrent},
			{"Canceled", testCanceled},
			{"CanceledWait", testCanceledWait},
			{"TxCanceled", testTxCanceled},
		} {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				tt.run(t, s.scoped(t))
			})
		}
	})
	t.Run("WholeTable", func(t *testing.T) {
		t.Parallel()
		testWholeTable(t, newSuite(t, open, db.RandomIDs))
	})
	t.Run("SerialIDs", func(t *testing.T) {
		t.Parallel()
		testSerialIDs(t, newSuite(t, open, db.SerialIDs))
	})
	t.Run("UUIDs", func(t *testing.T) {
		t.Parallel()
		testUUIDs(t, newSuite(t, open, db.UUIDs))
	})
}

// suite is a driver plus a scope value that separates the rows of parallel
// tests in the shared tables.
type suite struct {
	d     db.Driver
	ids   db.IDs
	owner *db.Table
	item  *db.Table
	scope string
}

func newSuite(t *testing.T, open Open, ids db.IDs) *suite {
	t.Helper()
	schema := Schema(ids)
	return &suite{
		d: open(t, schema, ids), ids: ids,
		owner: schema.Table("owner"), item: schema.Table("item"),
		scope: t.Name(),
	}
}

func (s *suite) scoped(t *testing.T) *suite {
	c := *s
	c.scope = t.Name()
	return &c
}

type row = map[string]any

func newID() string { return strings.ReplaceAll(uuid.NewV4().String(), "-", "") }

// base is the time all test rows are relative to.
var base = time.Date(2024, 2, 29, 23, 59, 58, 123_000_000, time.UTC)

func (s *suite) in(t *table) *db.Table {
	if t == ownerTable {
		return s.owner
	}
	return s.item
}

type table struct{ name string }

var (
	ownerTable = &table{"owner"}
	itemTable  = &table{"item"}
)

// insert stores a row built from defaults and set, and returns its id.
func (s *suite) insert(t *testing.T, d db.Driver, which *table, set row) any {
	t.Helper()
	id, err := s.tryInsert(t.Context(), d, which, set)
	if err != nil {
		t.Fatalf("insert %s %v: %v", which.name, set, err)
	}
	return id
}

func (s *suite) tryInsert(ctx context.Context, d db.Driver, which *table, set row) (any, error) {
	tbl := s.in(which)
	values := row{"scope": s.scope}
	switch {
	case s.ids.UUID():
		values["id"] = uuid.NewV4().String()
	case !s.ids.Serial():
		values["id"] = newID()
	}
	if which == ownerTable {
		values["name"] = "owner"
		values["email"] = newID() + "@example.com"
	} else {
		values["label"] = "item"
		values["count"] = int64(0)
		values["active"] = true
		values["seenAt"] = base
	}
	maps.Copy(values, set)
	q := &db.Insert{Table: tbl, Values: assigns(tbl, values), Returning: cols(tbl, "id")}
	rows, err := d.Insert(ctx, q)
	got, err := collect(rows, err, q.Returning)
	if err != nil {
		return nil, err
	}
	if len(got) != 1 {
		return nil, fmt.Errorf("insert returned %d rows, want 1", len(got))
	}
	return got[0]["id"], nil
}

func assigns(tbl *db.Table, values row) []db.Assign {
	var out []db.Assign
	for _, c := range tbl.Columns { // keep the order of the table
		if v, ok := values[c.Name]; ok {
			out = append(out, db.Assign{Column: c, Value: v})
		}
	}
	return out
}

func cols(tbl *db.Table, names ...string) []*db.Column {
	out := make([]*db.Column, len(names))
	for i, n := range names {
		if out[i] = tbl.Column(n); out[i] == nil {
			panic("dbtest: no column " + n)
		}
	}
	return out
}

func cond(tbl *db.Table, name string, op db.Op, v any) db.Cond {
	return db.Cond{Column: cols(tbl, name)[0], Op: op, Value: v}
}

func fold(c db.Cond) db.Cond { c.Fold = true; return c }

func anyOf(c ...db.Cond) db.Cond { return db.Cond{Group: c, Or: true} }

func allOf(c ...db.Cond) db.Cond { return db.Cond{Group: c} }

func (s *suite) itemCond(name string, op db.Op, v any) db.Cond { return cond(s.item, name, op, v) }

// where restricts conds to the rows of the running test.
func (s *suite) where(tbl *db.Table, conds ...db.Cond) []db.Cond {
	return append([]db.Cond{cond(tbl, "scope", db.OpEq, s.scope)}, conds...)
}

// collect drains rows into maps by logical column name, with nil for NULL.
func collect(rows db.Rows, err error, columns []*db.Column) ([]row, error) {
	if err != nil {
		if rows != nil {
			rows.Close()
		}
		return nil, err
	}
	if rows == nil {
		if len(columns) > 0 {
			return nil, errors.New("driver returned nil Rows for a statement with returned columns")
		}
		return nil, nil
	}
	defer rows.Close()
	var out []row
	for rows.Next() {
		dest := destinations(columns)
		if err := rows.Scan(dest...); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		r := make(row, len(columns))
		for i, c := range columns {
			r[c.Name] = scanned(dest[i])
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, rows.Close()
}

func destinations(columns []*db.Column) []any {
	dest := make([]any, len(columns))
	for i, c := range columns {
		switch c.Kind {
		case db.KindString:
			dest[i] = scanDest[string](c.Nullable)
		case db.KindInt:
			dest[i] = scanDest[int64](c.Nullable)
		case db.KindFloat:
			dest[i] = scanDest[float64](c.Nullable)
		case db.KindBool:
			dest[i] = scanDest[bool](c.Nullable)
		case db.KindTime:
			dest[i] = scanDest[time.Time](c.Nullable)
		case db.KindJSON:
			dest[i] = new(any)
		case db.KindStrings:
			dest[i] = new([]string)
		case db.KindInts:
			dest[i] = new([]int64)
		}
	}
	return dest
}

func scanDest[T any](nullable bool) any {
	if nullable {
		return new(*T)
	}
	return new(T)
}

func scanned(dest any) any {
	v := reflect.ValueOf(dest).Elem()
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Slice:
		if v.IsNil() {
			return nil
		}
		if v.Kind() == reflect.Pointer {
			v = v.Elem()
		}
	}
	return v.Interface()
}

func selectRows(t *testing.T, d db.Driver, q *db.Select) []row {
	t.Helper()
	columns := q.Columns
	if q.Join != nil {
		columns = slices.Concat(q.Columns, q.Join.Columns)
	}
	rows, err := d.Select(t.Context(), q)
	got, err := collect(rows, err, columns)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	return got
}

// labels returns the sorted labels of the matching items.
func (s *suite) labels(t *testing.T, conds ...db.Cond) string {
	t.Helper()
	got := selectRows(t, s.d, &db.Select{Table: s.item, Columns: cols(s.item, "label"), Where: s.where(s.item, conds...)})
	out := make([]string, len(got))
	for i, r := range got {
		out[i] = r["label"].(string)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// get returns the row with the id, or nil.
func (s *suite) get(t *testing.T, d db.Driver, which *table, id any, names ...string) row {
	t.Helper()
	tbl := s.in(which)
	got := selectRows(t, d, &db.Select{Table: tbl, Columns: cols(tbl, names...), Where: []db.Cond{cond(tbl, "id", db.OpEq, id)}, Limit: 1})
	if len(got) == 0 {
		return nil
	}
	return got[0]
}

func (s *suite) count(t *testing.T, d db.Driver, which *table, conds ...db.Cond) int64 {
	t.Helper()
	tbl := s.in(which)
	n, err := d.Count(t.Context(), tbl, s.where(tbl, conds...))
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

func update(ctx context.Context, d db.Driver, q *db.Update) ([]row, int64, error) {
	rows, n, err := d.Update(ctx, q)
	got, err := collect(rows, err, q.Returning)
	return got, n, err
}

func remove(ctx context.Context, d db.Driver, q *db.Delete) ([]row, int64, error) {
	rows, n, err := d.Delete(ctx, q)
	got, err := collect(rows, err, q.Returning)
	return got, n, err
}

func equal(t *testing.T, what string, got, want any) {
	t.Helper()
	if gt, ok := got.(time.Time); ok {
		if wt, ok := want.(time.Time); ok && gt.Equal(wt) && gt.Location() == time.UTC {
			return
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %#v, want %#v", what, got, want)
	}
}

func testName(t *testing.T, s *suite) {
	if s.d.Name() == "" {
		t.Error("Name is empty")
	}
}

func testInsertReturning(t *testing.T, s *suite) {
	id := newID()
	q := &db.Insert{
		Table: s.owner,
		Values: assigns(s.owner, row{
			"id": id, "scope": s.scope, "name": "Zoë O'Neil \"Z\"", "email": id + "@example.com",
		}),
		Returning: cols(s.owner, "email", "name", "handle", "id"), // not the table's order
	}
	rows, err := s.d.Insert(t.Context(), q)
	got, err := collect(rows, err, q.Returning)
	if err != nil {
		t.Fatal(err)
	}
	want := []row{{"id": id, "name": "Zoë O'Neil \"Z\"", "email": id + "@example.com", "handle": nil}}
	equal(t, "returned", got, want)
	equal(t, "stored", s.get(t, s.d, ownerTable, id, "id", "name", "email", "handle"), want[0])

	// Nothing requested.
	q = &db.Insert{Table: s.owner, Values: assigns(s.owner, row{"id": newID(), "scope": s.scope, "name": "x", "email": newID()})}
	rows, err = s.d.Insert(t.Context(), q)
	if _, err := collect(rows, err, nil); err != nil {
		t.Fatalf("insert without returned columns: %v", err)
	}
	equal(t, "rows", s.count(t, s.d, ownerTable), int64(2))
}

func testKinds(t *testing.T, s *suite) {
	owner := s.insert(t, s.d, ownerTable, nil)
	full := row{
		"ownerId": owner, "label": "", "note": "line\nbreak 'quote' \\ \"q\" 日本 🎉",
		"count": int64(-7), "uses": int64(0), "big": int64(1_709_251_198_123), "score": 1.5,
		"active": false, "flag": false, "seenAt": base, "expiresAt": base.Add(time.Hour),
	}
	id := s.insert(t, s.d, itemTable, full)
	names := slices.Sorted(maps.Keys(full))
	got := s.get(t, s.d, itemTable, id, names...)
	for _, n := range names {
		equal(t, n, got[n], full[n])
	}

	nullable := []string{"ownerId", "note", "uses", "big", "score", "flag", "expiresAt", "meta", "tags", "numbers"}
	explicit := row{}
	for _, n := range nullable {
		explicit[n] = nil
	}
	for name, set := range map[string]row{"explicit": explicit, "omitted": nil} {
		got := s.get(t, s.d, itemTable, s.insert(t, s.d, itemTable, set), nullable...)
		for _, n := range nullable {
			equal(t, name+" null "+n, got[n], nil)
		}
	}

	// Non-null values clear to NULL and back.
	where := []db.Cond{s.itemCond("id", db.OpEq, id)}
	upd, _, err := update(t.Context(), s.d, &db.Update{Table: s.item, Set: assigns(s.item, row{"note": nil, "expiresAt": nil, "flag": true}), Where: where, One: true, Returning: cols(s.item, "note", "expiresAt", "flag")})
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "cleared", upd, []row{{"note": nil, "expiresAt": nil, "flag": true}})
}

func testTimes(t *testing.T, s *suite) {
	for _, at := range []time.Time{
		base,
		time.Date(1970, 1, 2, 0, 0, 0, 0, time.UTC),
		time.Date(2024, 1, 1, 12, 0, 0, 1_000_000, time.UTC),
		time.Date(2024, 7, 1, 12, 30, 15, 999_000_000, time.UTC),
		time.Date(2037, 12, 31, 23, 59, 59, 10_000_000, time.UTC),
	} {
		id := s.insert(t, s.d, itemTable, row{"seenAt": at, "expiresAt": at, "label": at.Format("2006")})
		got := s.get(t, s.d, itemTable, id, "seenAt", "expiresAt")
		equal(t, "seenAt", got["seenAt"], at)
		equal(t, "expiresAt", got["expiresAt"], at)
		equal(t, "lookup by time", s.count(t, s.d, itemTable, s.itemCond("id", db.OpEq, id), s.itemCond("seenAt", db.OpEq, at)), int64(1))
		equal(t, "one millisecond earlier", s.count(t, s.d, itemTable, s.itemCond("id", db.OpEq, id), s.itemCond("seenAt", db.OpGt, at.Add(-time.Millisecond))), int64(1))
		equal(t, "one millisecond later", s.count(t, s.d, itemTable, s.itemCond("id", db.OpEq, id), s.itemCond("seenAt", db.OpGte, at.Add(time.Millisecond))), int64(0))
	}
}

func testJSON(t *testing.T, s *suite) {
	for name, doc := range map[string]string{
		"object": `{"a":1.5,"b":[true,null,"x"],"c":{"d":"<&>\u2028 'q' \\"},"e":{}}`,
		"array":  `[1,"two",{"three":3}]`,
		"string": `"plain"`,
		"number": `42`,
		"bool":   `false`,
		"empty":  `{}`,
	} {
		var want any
		if err := json.Unmarshal([]byte(doc), &want); err != nil {
			t.Fatal(err)
		}
		id := s.insert(t, s.d, itemTable, row{"meta": want})
		equal(t, name, s.get(t, s.d, itemTable, id, "meta")["meta"], want)
	}

	type meta struct {
		Plan  string `json:"plan"`
		Seats int    `json:"seats"`
	}
	id := s.insert(t, s.d, itemTable, row{"meta": meta{Plan: "pro", Seats: 5}})
	columns := cols(s.item, "id", "meta")
	scan := func() (got meta) {
		t.Helper()
		rows, err := s.d.Select(t.Context(), &db.Select{Table: s.item, Columns: columns, Where: []db.Cond{s.itemCond("id", db.OpEq, id)}})
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		got.Plan = "stale"
		var gotID string
		if !rows.Next() {
			t.Fatalf("no row: %v", rows.Err())
		}
		if err := rows.Scan(&gotID, &got); err != nil {
			t.Fatalf("scan into a struct: %v", err)
		}
		return got
	}
	equal(t, "struct", scan(), meta{Plan: "pro", Seats: 5})
	if _, _, err := update(t.Context(), s.d, &db.Update{Table: s.item, Set: assigns(s.item, row{"meta": nil}), Where: s.where(s.item, s.itemCond("id", db.OpEq, id))}); err != nil {
		t.Fatal(err)
	}
	equal(t, "struct from NULL", scan(), meta{})

	list := []any{"a", map[string]any{"b": 2.0}}
	got, _, err := update(t.Context(), s.d, &db.Update{Table: s.item, Set: assigns(s.item, row{"meta": list}), Where: []db.Cond{s.itemCond("id", db.OpEq, id)}, One: true, Returning: cols(s.item, "meta")})
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "updated to an array", got, []row{{"meta": list}})
	equal(t, "stored array", s.get(t, s.d, itemTable, id, "meta"), row{"meta": list})
}

func testArrays(t *testing.T, s *suite) {
	for _, tt := range []struct {
		tags    []string
		numbers []int64
	}{
		{[]string{"one", "two"}, []int64{1, 2, 3}},
		{[]string{`comma, "quote" 'single' \ {brace}`, "", "日本", "null", "NULL"}, []int64{-1, 0, 1 << 40}},
		{[]string{}, []int64{}},
	} {
		id := s.insert(t, s.d, itemTable, row{"tags": tt.tags, "numbers": tt.numbers})
		got := s.get(t, s.d, itemTable, id, "numbers", "tags")
		equal(t, "tags", got["tags"], tt.tags)
		equal(t, "numbers", got["numbers"], tt.numbers)
	}
}

func testComparisons(t *testing.T, s *suite) {
	for i, label := range []string{"a", "b", "c", "d"} {
		n := int64(i + 1)
		s.insert(t, s.d, itemTable, row{
			"label": label, "count": n, "score": float64(n) + 0.5, "active": n%2 == 0,
			"seenAt": base.Add(time.Duration(n) * time.Second), "note": strings.Repeat(label, 3) + "-note",
		})
	}
	at := func(n int) time.Time { return base.Add(time.Duration(n) * time.Second) }
	for _, tt := range []struct {
		name string
		cond db.Cond
		want string
	}{
		{"eq string", s.itemCond("label", db.OpEq, "b"), "b"},
		{"eq int", s.itemCond("count", db.OpEq, int64(3)), "c"},
		{"eq float", s.itemCond("score", db.OpEq, 2.5), "b"},
		{"eq true", s.itemCond("active", db.OpEq, true), "b d"},
		{"eq false", s.itemCond("active", db.OpEq, false), "a c"},
		{"eq time", s.itemCond("seenAt", db.OpEq, at(4)), "d"},
		{"eq renamed column", s.itemCond("note", db.OpEq, "aaa-note"), "a"},
		{"ne string", s.itemCond("label", db.OpNe, "b"), "a c d"},
		{"ne int", s.itemCond("count", db.OpNe, int64(1)), "b c d"},
		{"ne bool", s.itemCond("active", db.OpNe, true), "a c"},
		{"lt int", s.itemCond("count", db.OpLt, int64(3)), "a b"},
		{"lte int", s.itemCond("count", db.OpLte, int64(3)), "a b c"},
		{"gt int", s.itemCond("count", db.OpGt, int64(3)), "d"},
		{"gte int", s.itemCond("count", db.OpGte, int64(3)), "c d"},
		{"lt float", s.itemCond("score", db.OpLt, 2.5), "a"},
		{"gte float", s.itemCond("score", db.OpGte, 2.5), "b c d"},
		{"lt time", s.itemCond("seenAt", db.OpLt, at(2)), "a"},
		{"lte time", s.itemCond("seenAt", db.OpLte, at(2)), "a b"},
		{"gt time", s.itemCond("seenAt", db.OpGt, at(2)), "c d"},
		{"gte time", s.itemCond("seenAt", db.OpGte, at(2)), "b c d"},
		{"gt string", s.itemCond("label", db.OpGt, "b"), "c d"},
		{"contains", s.itemCond("note", db.OpContains, "bb-"), "b"},
		{"contains all", s.itemCond("note", db.OpContains, "-"), "a b c d"},
		{"prefix", s.itemCond("note", db.OpHasPrefix, "cc"), "c"},
		{"prefix elsewhere", s.itemCond("note", db.OpHasPrefix, "note"), ""},
		{"suffix", s.itemCond("note", db.OpHasSuffix, "d-note"), "d"},
		{"suffix elsewhere", s.itemCond("note", db.OpHasSuffix, "ddd"), ""},
	} {
		if got := s.labels(t, tt.cond); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

func testNulls(t *testing.T, s *suite) {
	s.insert(t, s.d, itemTable, row{"label": "unset"})
	s.insert(t, s.d, itemTable, row{"label": "null", "note": nil, "uses": nil, "expiresAt": nil, "flag": nil, "ownerId": nil})
	s.insert(t, s.d, itemTable, row{"label": "x", "note": "x", "uses": int64(1), "expiresAt": base, "flag": true})
	s.insert(t, s.d, itemTable, row{"label": "y", "note": "y", "uses": int64(2), "expiresAt": base.Add(time.Hour), "flag": false})
	for _, tt := range []struct {
		name string
		cond db.Cond
		want string
	}{
		{"eq nil", s.itemCond("note", db.OpEq, nil), "null unset"},
		{"ne nil", s.itemCond("note", db.OpNe, nil), "x y"},
		{"eq nil folded", fold(s.itemCond("note", db.OpEq, nil)), "null unset"},
		{"eq nil int", s.itemCond("uses", db.OpEq, nil), "null unset"},
		{"ne nil time", s.itemCond("expiresAt", db.OpNe, nil), "x y"},
		{"eq nil id reference", s.itemCond("ownerId", db.OpEq, nil), "null unset x y"},
		{"ne value skips null", s.itemCond("note", db.OpNe, "x"), "y"},
		{"ne value folded skips null", fold(s.itemCond("note", db.OpNe, "X")), "y"},
		{"ne bool skips null", s.itemCond("flag", db.OpNe, true), "y"},
		{"not in skips null", s.itemCond("note", db.OpNotIn, []any{"x"}), "y"},
		{"in skips null", s.itemCond("note", db.OpIn, []any{"x", "z"}), "x"},
		{"not in empty keeps null", s.itemCond("note", db.OpNotIn, []any{}), "null unset x y"},
		{"lt skips null", s.itemCond("uses", db.OpLt, int64(5)), "x y"},
		{"gt nil", s.itemCond("uses", db.OpGt, nil), ""},
		{"gte nil", s.itemCond("uses", db.OpGte, nil), ""},
		{"lt nil", s.itemCond("expiresAt", db.OpLt, nil), ""},
		{"lte nil", s.itemCond("expiresAt", db.OpLte, nil), ""},
		{"contains skips null", s.itemCond("note", db.OpContains, ""), "x y"},
		{"nil in or group", anyOf(s.itemCond("note", db.OpEq, nil), s.itemCond("label", db.OpEq, "x")), "null unset x"},
		{"ne nil in or group", anyOf(s.itemCond("note", db.OpNe, nil), s.itemCond("label", db.OpEq, "null")), "null x y"},
	} {
		if got := s.labels(t, tt.cond); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
	// A null guard on an update sees NULL as well.
	got, _, err := update(t.Context(), s.d, &db.Update{
		Table: s.item, Set: assigns(s.item, row{"note": "claimed"}), One: true, Returning: cols(s.item, "note"),
		Where: s.where(s.item, s.itemCond("label", db.OpEq, "null"), s.itemCond("note", db.OpEq, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "update with null guard", got, []row{{"note": "claimed"}})
}

func testFold(t *testing.T, s *suite) {
	s.insert(t, s.d, itemTable, row{"label": "a", "note": "Test.User@Example.COM"})
	s.insert(t, s.d, itemTable, row{"label": "b", "note": "other@example.com"})
	for _, tt := range []struct {
		name string
		cond db.Cond
		want string
	}{
		{"eq", s.itemCond("note", db.OpEq, "test.user@EXAMPLE.com"), "a"},
		{"ne", s.itemCond("note", db.OpNe, "test.user@example.com"), "b"},
		{"in", s.itemCond("note", db.OpIn, []any{"x", "TEST.USER@example.com"}), "a"},
		{"in empty", s.itemCond("note", db.OpIn, []any{}), ""},
		{"not in", s.itemCond("note", db.OpNotIn, []any{"test.user@example.com"}), "b"},
		{"contains", s.itemCond("note", db.OpContains, "USER@EX"), "a"},
		{"prefix", s.itemCond("note", db.OpHasPrefix, "OTHER"), "b"},
		{"suffix", s.itemCond("note", db.OpHasSuffix, "example.com"), "a b"},
	} {
		if got := s.labels(t, fold(tt.cond)); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
	defer func() { // counts and writes fold as well; they come last
		byNote := s.where(s.item, fold(s.itemCond("note", db.OpEq, "TEST.USER@example.com")))
		equal(t, "count", s.count(t, s.d, itemTable, byNote[1]), int64(1))
		got, _, err := update(t.Context(), s.d, &db.Update{Table: s.item, Set: assigns(s.item, row{"label": "c"}), Where: byNote, One: true, Returning: cols(s.item, "label", "note")})
		if err != nil {
			t.Fatal(err)
		}
		equal(t, "updated", got, []row{{"label": "c", "note": "Test.User@Example.COM"}})
		if _, n, err := remove(t.Context(), s.d, &db.Delete{Table: s.item, Where: byNote}); err != nil || n != 1 {
			t.Errorf("delete = %d, %v, want 1 row", n, err)
		}
		equal(t, "left", s.labels(t), "b")
	}()
	if name := s.d.Name(); name != "mysql" && name != "mssql" { // case-insensitive default collations
		if got := s.labels(t, s.itemCond("note", db.OpEq, "test.user@example.com")); got != "" {
			t.Errorf("eq without fold matched %q", got)
		}
		if got := s.labels(t, s.itemCond("note", db.OpIn, []any{"test.user@example.com"})); got != "" {
			t.Errorf("in without fold matched %q", got)
		}
	}
}

func testLikeEscaping(t *testing.T, s *suite) {
	for _, note := range []string{`lk_a%b[c]\d*e.f`, `lkXaYb[c]\d*e.f`, `lk_aYYbcd*e.f`, `lk_a%bXcXdZeZf`, `lk_a%bc\d*e.f`} {
		s.insert(t, s.d, itemTable, row{"label": note[:min(len(note), 20)], "note": note})
	}
	want := `lk_a%b[c]\d*e.f`
	for _, tt := range []struct {
		op    db.Op
		value string
	}{
		{db.OpContains, `k_a%b[c]\d*e.`},
		{db.OpHasPrefix, `lk_a%b[c]`},
		{db.OpHasSuffix, `_a%b[c]\d*e.f`},
	} {
		for _, folded := range []bool{false, true} {
			c := s.itemCond("note", tt.op, tt.value)
			c.Fold = folded
			if folded {
				c.Value = strings.ToUpper(tt.value)
			}
			got := selectRows(t, s.d, &db.Select{Table: s.item, Columns: cols(s.item, "note"), Where: s.where(s.item, c)})
			equal(t, fmt.Sprintf("op %d fold %t", tt.op, folded), got, []row{{"note": want}})
		}
	}
	for _, v := range []string{"%", "_", "[", `\`, ".", "*"} {
		n := s.count(t, s.d, itemTable, s.itemCond("note", db.OpHasPrefix, v))
		equal(t, "prefix "+v, n, int64(0))
	}

	// A delete takes the pattern literally, too.
	for _, note := range []string{".*danger", "danger.*", "in .* between"} {
		s.insert(t, s.d, itemTable, row{"note": note})
	}
	for _, op := range []db.Op{db.OpHasPrefix, db.OpHasSuffix, db.OpContains} {
		_, n, err := remove(t.Context(), s.d, &db.Delete{Table: s.item, Where: s.where(s.item, s.itemCond("note", op, ".*"))})
		if err != nil || n != 1 {
			t.Errorf("delete with op %d = %d, %v, want 1 row", op, n, err)
		}
	}
	equal(t, "rows left", s.count(t, s.d, itemTable), int64(5))
}

func testIn(t *testing.T, s *suite) {
	for i, l := range []string{"a", "b", "c"} {
		s.insert(t, s.d, itemTable, row{"label": l, "count": int64(i), "seenAt": base.Add(time.Duration(i) * time.Minute)})
	}
	for _, tt := range []struct {
		name string
		cond db.Cond
		want string
	}{
		{"strings", s.itemCond("label", db.OpIn, []any{"a", "c", "nope"}), "a c"},
		{"single", s.itemCond("label", db.OpIn, []any{"b"}), "b"},
		{"ints", s.itemCond("count", db.OpIn, []any{int64(0), int64(1)}), "a b"},
		{"times", s.itemCond("seenAt", db.OpIn, []any{base, base.Add(2 * time.Minute)}), "a c"},
		{"empty", s.itemCond("label", db.OpIn, []any{}), ""},
		{"not in", s.itemCond("label", db.OpNotIn, []any{"a", "c"}), "b"},
		{"not in ints", s.itemCond("count", db.OpNotIn, []any{int64(2)}), "a b"},
		{"not in empty", s.itemCond("label", db.OpNotIn, []any{}), "a b c"},
		{"empty in or group", anyOf(s.itemCond("label", db.OpIn, []any{}), s.itemCond("label", db.OpEq, "b")), "b"},
	} {
		if got := s.labels(t, tt.cond); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

// longList returns a list with more values than SQL Server accepts arguments. It
// ends with last.
func longList(filler func(i int) any, last ...any) []any {
	const n = 2500
	list := make([]any, n, n+len(last))
	for i := range list {
		list[i] = filler(i)
	}
	return append(list, last...)
}

func testLongIn(t *testing.T, s *suite) {
	s.insert(t, s.d, itemTable, row{"label": "a", "note": "Wanted", "count": int64(-1), "score": 0.5, "seenAt": base})
	s.insert(t, s.d, itemTable, row{"label": "b", "note": "Größe", "count": int64(-2), "score": 1.5, "seenAt": base.Add(time.Minute)})
	text := func(i int) any { return fmt.Sprintf("filler \"%d\" \\ '", i) }
	number := func(i int) any { return int64(i) }
	fraction := func(i int) any { return float64(i) + 0.25 }
	moment := func(i int) any { return base.Add(-time.Duration(i+1) * time.Hour) }
	notes := s.itemCond("note", db.OpIn, longList(text, "Wanted"))
	counts := s.itemCond("count", db.OpIn, longList(number, int64(-2)))
	for _, tt := range []struct {
		name string
		cond db.Cond
		want string
	}{
		{"strings", notes, "a"},
		{"other characters", s.itemCond("note", db.OpIn, longList(text, "Größe")), "b"},
		{"folded", fold(s.itemCond("note", db.OpIn, longList(text, "WANTED"))), "a"},
		{"not in", s.itemCond("note", db.OpNotIn, longList(text, "Wanted")), "b"},
		{"ints", counts, "b"},
		{"floats", s.itemCond("score", db.OpIn, longList(fraction, 0.5)), "a"},
		{"times", s.itemCond("seenAt", db.OpIn, longList(moment, base.Add(time.Minute))), "b"},
		{"nothing", s.itemCond("note", db.OpIn, longList(text)), ""},
		{"two lists", anyOf(notes, counts), "a b"},
	} {
		if got := s.labels(t, tt.cond); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
	if _, n, err := remove(t.Context(), s.d, &db.Delete{Table: s.item, Where: s.where(s.item, notes)}); err != nil || n != 1 {
		t.Errorf("delete = %d, %v, want 1 row", n, err)
	}
}

func testLongIDs(t *testing.T, s *suite) {
	wanted := s.insert(t, s.d, itemTable, row{"label": "a"})
	s.insert(t, s.d, itemTable, row{"label": "b"})
	missing := func(i int) any {
		switch {
		case s.ids.Serial():
			return int64(1<<30 + i)
		case s.ids.UUID():
			return uuid.NewV4().String()
		}
		return newID()
	}
	for op, want := range map[db.Op]string{db.OpIn: "a", db.OpNotIn: "b"} {
		if got := s.labels(t, s.itemCond("id", op, longList(missing, wanted))); got != want {
			t.Errorf("op %d: got %q, want %q", op, got, want)
		}
	}
}

func testGroups(t *testing.T, s *suite) {
	for _, r := range []row{
		{"label": "a", "note": "keep", "count": int64(1)},
		{"label": "b", "note": "keep", "count": int64(2)},
		{"label": "c", "note": "keep", "count": int64(3)},
		{"label": "d", "note": "drop", "count": int64(1)},
	} {
		s.insert(t, s.d, itemTable, r)
	}
	label := func(v string) db.Cond { return s.itemCond("label", db.OpEq, v) }
	count := func(v int64) db.Cond { return s.itemCond("count", db.OpEq, v) }
	keep := s.itemCond("note", db.OpEq, "keep")
	for _, tt := range []struct {
		name  string
		conds []db.Cond
		want  string
	}{
		{"top level is and", []db.Cond{keep, label("a")}, "a"},
		{"or group", []db.Cond{anyOf(label("a"), label("d"))}, "a d"},
		{"and with or group", []db.Cond{keep, anyOf(label("a"), label("b"), label("d"))}, "a b"},
		{"or group first", []db.Cond{anyOf(label("a"), label("d")), keep}, "a"},
		{"or group misses", []db.Cond{keep, anyOf(label("x"))}, ""},
		{"two or groups", []db.Cond{anyOf(label("a"), label("b")), anyOf(count(2), count(3))}, "b"},
		{"and inside or", []db.Cond{anyOf(allOf(keep, count(1)), allOf(label("d"), count(1)), allOf(label("c"), count(1)))}, "a d"},
		{"or inside and inside or", []db.Cond{anyOf(allOf(keep, anyOf(count(1), count(3))), label("d"))}, "a c d"},
	} {
		if got := s.labels(t, tt.conds...); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}

	// Writes use the same conditions.
	mixed := s.where(s.item, keep, anyOf(label("a"), label("b"), label("d")))
	if _, n, err := update(t.Context(), s.d, &db.Update{Table: s.item, Set: assigns(s.item, row{"uses": int64(1)}), Where: mixed}); err != nil || n != 2 {
		t.Errorf("update = %d, %v, want 2 rows", n, err)
	}
	if got := s.labels(t, s.itemCond("uses", db.OpEq, int64(1))); got != "a b" {
		t.Errorf("updated rows: %q", got)
	}
	if _, n, err := remove(t.Context(), s.d, &db.Delete{Table: s.item, Where: mixed}); err != nil || n != 2 {
		t.Errorf("delete = %d, %v, want 2 rows", n, err)
	}
	if got := s.labels(t); got != "c d" {
		t.Errorf("left after delete: %q", got)
	}
}

func testOrderLimitOffset(t *testing.T, s *suite) {
	for _, r := range []row{
		{"label": "c", "count": int64(1), "seenAt": base.Add(3 * time.Second)},
		{"label": "a", "count": int64(2), "seenAt": base.Add(1 * time.Second)},
		{"label": "e", "count": int64(2), "seenAt": base.Add(5 * time.Second)},
		{"label": "b", "count": int64(1), "seenAt": base.Add(4 * time.Second)},
		{"label": "d", "count": int64(3), "seenAt": base.Add(2 * time.Second)},
	} {
		s.insert(t, s.d, itemTable, r)
	}
	col := func(n string) *db.Column { return s.item.Column(n) }
	for _, tt := range []struct {
		name          string
		order         []db.Order
		limit, offset int
		want          string
	}{
		{"asc", []db.Order{{Column: col("label")}}, 0, 0, "abcde"},
		{"desc", []db.Order{{Column: col("label"), Desc: true}}, 0, 0, "edcba"},
		{"time", []db.Order{{Column: col("seenAt")}}, 0, 0, "adcbe"},
		{"two keys", []db.Order{{Column: col("count"), Desc: true}, {Column: col("label")}}, 0, 0, "daebc"},
		{"limit", []db.Order{{Column: col("label")}}, 2, 0, "ab"},
		{"offset", []db.Order{{Column: col("label")}}, 0, 3, "de"},
		{"limit and offset", []db.Order{{Column: col("label")}}, 2, 1, "bc"},
		{"offset past the end", []db.Order{{Column: col("label")}}, 2, 9, ""},
		{"limit past the end", []db.Order{{Column: col("label")}}, 50, 4, "e"},
	} {
		var got strings.Builder
		for _, r := range selectRows(t, s.d, &db.Select{
			Table: s.item, Columns: cols(s.item, "label"), Where: s.where(s.item),
			OrderBy: tt.order, Limit: tt.limit, Offset: tt.offset,
		}) {
			got.WriteString(r["label"].(string))
		}
		if got.String() != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got.String(), tt.want)
		}
	}
	for _, tt := range []struct{ limit, offset, want int }{{3, 0, 3}, {0, 2, 3}, {2, 4, 1}} {
		got := selectRows(t, s.d, &db.Select{Table: s.item, Columns: cols(s.item, "id"), Where: s.where(s.item), Limit: tt.limit, Offset: tt.offset})
		equal(t, fmt.Sprintf("unordered limit %d offset %d", tt.limit, tt.offset), len(got), tt.want)
	}
}

// testEarlyClose fails, usually with a timeout, when Close leaks connections.
func testEarlyClose(t *testing.T, s *suite) {
	for range 3 {
		s.insert(t, s.d, itemTable, nil)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for i := range 100 {
		rows, err := s.d.Select(ctx, &db.Select{Table: s.item, Columns: cols(s.item, "id"), Where: s.where(s.item)})
		if err != nil {
			t.Fatalf("select %d: %v", i, err)
		}
		if i%2 == 0 && !rows.Next() {
			t.Fatalf("select %d returned nothing: %v", i, rows.Err())
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close %d: %v", i, err)
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("second close %d: %v", i, err)
		}
	}
}

func testJoin(t *testing.T, s *suite) {
	ada := s.insert(t, s.d, ownerTable, row{"name": "ada"})
	bob := s.insert(t, s.d, ownerTable, row{"name": "bob"})
	s.insert(t, s.d, itemTable, row{"label": "1", "ownerId": ada, "expiresAt": base})
	s.insert(t, s.d, itemTable, row{"label": "2", "ownerId": bob, "note": "n"})
	s.insert(t, s.d, itemTable, row{"label": "3", "ownerId": ada})
	s.insert(t, s.d, itemTable, row{"label": "orphan"})

	// Both tables have id and scope columns, so names must be qualified.
	itemCols, ownerCols := cols(s.item, "id", "label", "ownerId", "note", "expiresAt"), cols(s.owner, "id", "name", "handle", "scope")
	join := func(where, joined []db.Cond, limit, offset int) string {
		t.Helper()
		q := &db.Select{
			Table: s.item, Columns: itemCols, Where: s.where(s.item, where...),
			Join: &db.Join{
				Table: s.owner, Left: s.item.Column("ownerId"), Right: s.owner.Column("id"),
				Columns: ownerCols, Where: joined,
			},
			OrderBy: []db.Order{{Column: s.item.Column("label")}}, Limit: limit, Offset: offset,
		}
		rows, err := s.d.Select(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var (
				id, label, ownerID2, name, scope string
				ownerID, note, handle            *string
				expires                          *time.Time
			)
			if err := rows.Scan(&id, &label, &ownerID, &note, &expires, &ownerID2, &name, &handle, &scope); err != nil {
				t.Fatal(err)
			}
			if ownerID == nil || *ownerID != ownerID2 || id == ownerID2 || scope != s.scope {
				t.Errorf("mixed up columns: item %s of owner %v joined with owner %s in %s", id, ownerID, ownerID2, scope)
			}
			if (expires != nil) != (label == "1") || (note != nil) != (label == "2") || handle != nil {
				t.Errorf("item %s: note %v, expires %v, handle %v", label, note, expires, handle)
			}
			out = append(out, label+name)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return strings.Join(out, " ")
	}
	name := func(v string) []db.Cond { return []db.Cond{cond(s.owner, "name", db.OpEq, v)} }
	for _, tt := range []struct {
		name          string
		where, joined []db.Cond
		limit, offset int
		want          string
	}{
		{"all", nil, nil, 0, 0, "1ada 2bob 3ada"},
		{"base predicate", []db.Cond{s.itemCond("label", db.OpEq, "2")}, nil, 1, 0, "2bob"},
		{"joined predicate", nil, name("ada"), 0, 0, "1ada 3ada"},
		{"both", []db.Cond{s.itemCond("label", db.OpGt, "1")}, name("ada"), 0, 0, "3ada"},
		{"or group on the base", []db.Cond{anyOf(s.itemCond("label", db.OpEq, "1"), s.itemCond("label", db.OpEq, "2"))}, name("bob"), 0, 0, "2bob"},
		{"limit and offset", nil, nil, 1, 1, "2bob"},
		{"no match", nil, name("eve"), 0, 0, ""},
	} {
		if got := join(tt.where, tt.joined, tt.limit, tt.offset); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}

	// Every pair is returned, also without the ids that tell them apart.
	got := selectRows(t, s.d, &db.Select{
		Table: s.item, Columns: cols(s.item, "active"), Where: s.where(s.item),
		Join: &db.Join{Table: s.owner, Left: s.item.Column("ownerId"), Right: s.owner.Column("id"), Columns: cols(s.owner, "scope")},
	})
	equal(t, "pairs without ids", got, slices.Repeat([]row{{"active": true, "scope": s.scope}}, 3))
}

func testCount(t *testing.T, s *suite) {
	equal(t, "empty", s.count(t, s.d, itemTable), int64(0))
	for _, l := range []string{"a", "b", "b"} {
		s.insert(t, s.d, itemTable, row{"label": l})
	}
	equal(t, "all", s.count(t, s.d, itemTable), int64(3))
	equal(t, "matching", s.count(t, s.d, itemTable, s.itemCond("label", db.OpEq, "b")), int64(2))
	equal(t, "none", s.count(t, s.d, itemTable, s.itemCond("label", db.OpEq, "c")), int64(0))
}

func testUpdateOne(t *testing.T, s *suite) {
	a := s.insert(t, s.d, itemTable, row{"label": "same", "note": "a"})
	s.insert(t, s.d, itemTable, row{"label": "same", "note": "b"})
	one := func(set row, conds ...db.Cond) []row {
		t.Helper()
		got, _, err := update(t.Context(), s.d, &db.Update{
			Table: s.item, Set: assigns(s.item, set), Where: s.where(s.item, conds...),
			One: true, Returning: cols(s.item, "id", "label", "note", "count"),
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	byID := s.itemCond("id", db.OpEq, a)
	equal(t, "returned", one(row{"note": "a2", "count": int64(4)}, byID),
		[]row{{"id": a, "label": "same", "note": "a2", "count": int64(4)}})
	// The returned row reflects the update even when it no longer matches.
	equal(t, "predicate column", one(row{"note": "a3"}, byID, s.itemCond("note", db.OpEq, "a2"))[0]["note"], "a3")
	if got := one(row{"note": "lost"}, byID, s.itemCond("note", db.OpEq, "a2")); got != nil {
		t.Errorf("failed guard returned %v", got)
	}
	equal(t, "unchanged values", len(one(row{"note": "a3"}, byID)), 1)

	if got := one(row{"count": int64(9)}, s.itemCond("label", db.OpEq, "same")); len(got) != 1 {
		t.Errorf("ambiguous predicate returned %d rows", len(got))
	}
	equal(t, "rows changed by an ambiguous predicate", s.count(t, s.d, itemTable, s.itemCond("count", db.OpEq, int64(9))), int64(1))
}

func testUpdateAll(t *testing.T, s *suite) {
	for _, l := range []string{"a", "a", "b"} {
		s.insert(t, s.d, itemTable, row{"label": l})
	}
	all := func(set row, conds ...db.Cond) int64 {
		t.Helper()
		_, n, err := update(t.Context(), s.d, &db.Update{Table: s.item, Set: assigns(s.item, set), Where: s.where(s.item, conds...)})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	equal(t, "matched", all(row{"note": "x"}, s.itemCond("label", db.OpEq, "a")), int64(2))
	equal(t, "matched without change", all(row{"note": "x"}, s.itemCond("label", db.OpEq, "a")), int64(2))
	equal(t, "matched none", all(row{"note": "x"}, s.itemCond("label", db.OpEq, "c")), int64(0))
	equal(t, "changed", s.labels(t, s.itemCond("note", db.OpEq, "x")), "a a")
}

func add(tbl *db.Table, name string, v any) db.Assign {
	return db.Assign{Column: cols(tbl, name)[0], Value: v, Add: true}
}

func testRelativeUpdate(t *testing.T, s *suite) {
	id := s.insert(t, s.d, itemTable, row{"count": int64(5), "score": 1.5})
	run := func(set []db.Assign, conds ...db.Cond) []row {
		t.Helper()
		got, _, err := update(t.Context(), s.d, &db.Update{
			Table: s.item, Set: set, Where: append(conds, s.itemCond("id", db.OpEq, id)),
			One: true, Returning: cols(s.item, "count", "uses", "score", "note"),
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	set := []db.Assign{add(s.item, "count", int64(-2)), add(s.item, "score", 0.25), {Column: s.item.Column("note"), Value: "n"}}
	equal(t, "add", run(set), []row{{"count": int64(3), "uses": nil, "score": 1.75, "note": "n"}})
	equal(t, "add to null", run([]db.Assign{add(s.item, "uses", int64(4))}), []row{{"count": int64(3), "uses": int64(4), "score": 1.75, "note": "n"}})
	if got := run([]db.Assign{add(s.item, "count", int64(-1))}, s.itemCond("count", db.OpGt, int64(3))); got != nil {
		t.Errorf("failed guard returned %v", got)
	}
	// UpdateAll applies the delta to each row's own value.
	other := s.insert(t, s.d, itemTable, row{"count": int64(10)})
	if _, n, err := update(t.Context(), s.d, &db.Update{Table: s.item, Set: []db.Assign{add(s.item, "count", int64(1))}, Where: s.where(s.item)}); err != nil || n != 2 {
		t.Fatalf("update all = %d, %v", n, err)
	}
	equal(t, "first", s.get(t, s.d, itemTable, id, "count"), row{"count": int64(4)})
	equal(t, "second", s.get(t, s.d, itemTable, other, "count"), row{"count": int64(11)})
}

func testDeleteOne(t *testing.T, s *suite) {
	id := s.insert(t, s.d, itemTable, row{"label": "a", "tags": []string{"x"}, "note": "n"})
	s.insert(t, s.d, itemTable, row{"label": "b"})
	s.insert(t, s.d, itemTable, row{"label": "b"})
	one := func(conds ...db.Cond) []row {
		t.Helper()
		got, _, err := remove(t.Context(), s.d, &db.Delete{Table: s.item, Where: s.where(s.item, conds...), One: true, Returning: cols(s.item, "note", "id", "tags")})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := one(s.itemCond("id", db.OpEq, id), s.itemCond("label", db.OpEq, "b")); got != nil {
		t.Errorf("failed guard returned %v", got)
	}
	equal(t, "deleted", one(s.itemCond("id", db.OpEq, id)), []row{{"note": "n", "id": id, "tags": []string{"x"}}})
	if got := one(s.itemCond("id", db.OpEq, id)); got != nil {
		t.Errorf("second delete returned %v", got)
	}
	equal(t, "ambiguous", len(one(s.itemCond("label", db.OpEq, "b"))), 1)
	equal(t, "left", s.labels(t), "b")
	s.insert(t, s.d, itemTable, row{"label": "c"})
	equal(t, "alternatives", len(one(anyOf(s.itemCond("label", db.OpEq, "b"), s.itemCond("label", db.OpEq, "c")))), 1)
	equal(t, "left after alternatives", s.count(t, s.d, itemTable), int64(1))
}

func testDeleteAll(t *testing.T, s *suite) {
	for _, l := range []string{"a", "a", "b"} {
		s.insert(t, s.d, itemTable, row{"label": l})
	}
	for _, want := range []int64{2, 0} {
		_, n, err := remove(t.Context(), s.d, &db.Delete{Table: s.item, Where: s.where(s.item, s.itemCond("label", db.OpEq, "a"))})
		if err != nil {
			t.Fatal(err)
		}
		equal(t, "deleted", n, want)
	}
	equal(t, "left", s.labels(t), "b")

	s.insert(t, s.d, itemTable, row{"label": "c", "count": int64(2), "active": false})
	s.insert(t, s.d, itemTable, row{"label": "d", "count": int64(3)})
	for _, tt := range []struct {
		cond db.Cond
		want string
	}{{s.itemCond("count", db.OpGt, int64(2)), "b c"}, {s.itemCond("active", db.OpEq, true), "c"}} {
		if _, n, err := remove(t.Context(), s.d, &db.Delete{Table: s.item, Where: s.where(s.item, tt.cond)}); err != nil || n != 1 {
			t.Errorf("delete by %s = %d, %v, want 1 row", tt.cond.Column.Name, n, err)
		}
		equal(t, "left after "+tt.cond.Column.Name, s.labels(t), tt.want)
	}
}

// race runs fn n times at once and returns the results.
func race[T any](t *testing.T, n int, fn func(i int) (T, error)) []T {
	t.Helper()
	var (
		wg    sync.WaitGroup
		start = make(chan struct{})
		out   = make([]T, n)
		errs  = make([]error, n)
	)
	for i := range n {
		wg.Go(func() {
			<-start
			out[i], errs[i] = fn(i)
		})
	}
	close(start)
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	return out
}

func testDeleteSingleWinner(t *testing.T, s *suite) {
	for range 5 {
		id := s.insert(t, s.d, itemTable, row{"label": "token"})
		won := race(t, 12, func(int) (int, error) {
			got, _, err := remove(t.Context(), s.d, &db.Delete{
				Table: s.item, One: true, Returning: cols(s.item, "id", "label"),
				Where: s.where(s.item, s.itemCond("id", db.OpEq, id), s.itemCond("label", db.OpEq, "token")),
			})
			return len(got), err
		})
		total := 0
		for _, n := range won {
			total += n
		}
		equal(t, "winners", total, 1)
	}
}

func testDeleteDistinctRows(t *testing.T, s *suite) {
	const stored = 6
	for range stored {
		s.insert(t, s.d, itemTable, row{"label": "job"})
	}
	seen := map[any]int{}
	for _, got := range race(t, 12, func(int) ([]row, error) {
		got, _, err := remove(t.Context(), s.d, &db.Delete{
			Table: s.item, One: true, Returning: cols(s.item, "id"), Where: s.where(s.item, s.itemCond("label", db.OpEq, "job")),
		})
		return got, err
	}) {
		for _, r := range got {
			seen[r["id"]]++
		}
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("row %v was handed out %d times", id, n)
		}
	}
	// A loser may give up although other rows are left, but none may vanish.
	equal(t, "left", s.count(t, s.d, itemTable), int64(stored-len(seen)))
}

func testGuardedUpdateConcurrent(t *testing.T, s *suite) {
	const budget = 4
	id := s.insert(t, s.d, itemTable, row{"count": int64(budget)}) // uses starts as NULL
	won := race(t, 12, func(int) (int, error) {
		got, _, err := update(t.Context(), s.d, &db.Update{
			Table: s.item, One: true, Returning: cols(s.item, "count"),
			Set:   []db.Assign{add(s.item, "count", int64(-1)), add(s.item, "uses", int64(1))},
			Where: s.where(s.item, s.itemCond("id", db.OpEq, id), s.itemCond("count", db.OpGt, int64(0))),
		})
		return len(got), err
	})
	total := 0
	for _, n := range won {
		total += n
	}
	equal(t, "winners", total, budget)
	equal(t, "row", s.get(t, s.d, itemTable, id, "count", "uses"), row{"count": int64(0), "uses": int64(budget)})
}

func testUnique(t *testing.T, s *suite) {
	email := newID() + "@example.com"
	id := s.insert(t, s.d, ownerTable, row{"email": email, "handle": newID()})
	other := s.insert(t, s.d, ownerTable, nil)
	if s.d.Name() != "mssql" { // SQL Server allows one NULL per unique constraint
		s.insert(t, s.d, ownerTable, nil)
	}
	for name, set := range map[string]row{
		"unique column": {"email": email},
		"primary key":   {"id": id},
	} {
		if _, err := s.tryInsert(t.Context(), s.d, ownerTable, set); !errors.Is(err, db.ErrUnique) {
			t.Errorf("%s: got %v, want ErrUnique", name, err)
		}
	}
	for _, one := range []bool{true, false} {
		q := &db.Update{Table: s.owner, Set: assigns(s.owner, row{"email": email}), Where: []db.Cond{cond(s.owner, "id", db.OpEq, other)}, One: one}
		if one {
			q.Returning = cols(s.owner, "id")
		}
		if _, _, err := update(t.Context(), s.d, q); !errors.Is(err, db.ErrUnique) {
			t.Errorf("update (one %t): got %v, want ErrUnique", one, err)
		}
	}
	// Writing the own value back is no violation.
	q := &db.Update{Table: s.owner, Set: assigns(s.owner, row{"email": email}), Where: []db.Cond{cond(s.owner, "id", db.OpEq, id)}}
	if _, n, err := update(t.Context(), s.d, q); err != nil || n != 1 {
		t.Errorf("update with the own value = %d, %v", n, err)
	}
	// Other failures do not look like one.
	if _, err := s.tryInsert(t.Context(), s.d, ownerTable, row{"name": nil}); errors.Is(err, db.ErrUnique) {
		t.Errorf("NULL in a required column: %v", err)
	}
}

func testUniqueConcurrent(t *testing.T, s *suite) {
	email := newID() + "@example.com"
	won := race(t, 10, func(int) (int, error) {
		_, err := s.tryInsert(t.Context(), s.d, ownerTable, row{"email": email})
		if errors.Is(err, db.ErrUnique) {
			return 0, nil
		}
		return 1, err
	})
	total := 0
	for _, n := range won {
		total += n
	}
	equal(t, "winners", total, 1)
}

// begin starts a transaction, or skips the test for drivers without them.
func (s *suite) begin(t *testing.T) db.Tx {
	t.Helper()
	tx, err := s.d.Begin(t.Context())
	if errors.Is(err, db.ErrNoTransactions) {
		t.Skip("driver has no transactions")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback(context.WithoutCancel(t.Context())) })
	return tx
}

func testTxCommit(t *testing.T, s *suite) {
	keep := s.insert(t, s.d, itemTable, row{"label": "keep", "count": int64(1)})
	drop := s.insert(t, s.d, itemTable, row{"label": "drop"})
	tx := s.begin(t)
	owner := s.insert(t, tx, ownerTable, row{"name": "tx"})
	added := s.insert(t, tx, itemTable, row{"label": "added", "ownerId": owner})
	if got, _, err := update(t.Context(), tx, &db.Update{
		Table: s.item, Set: []db.Assign{add(s.item, "count", int64(1))}, One: true, Returning: cols(s.item, "count"),
		Where: []db.Cond{s.itemCond("id", db.OpEq, keep)},
	}); err != nil || len(got) != 1 || got[0]["count"] != int64(2) {
		t.Fatalf("update in transaction = %v, %v", got, err)
	}
	if got, _, err := remove(t.Context(), tx, &db.Delete{Table: s.item, One: true, Returning: cols(s.item, "id"), Where: []db.Cond{s.itemCond("id", db.OpEq, drop)}}); err != nil || len(got) != 1 {
		t.Fatalf("delete in transaction = %v, %v", got, err)
	}
	// The transaction reads its own writes.
	equal(t, "count inside", s.count(t, tx, itemTable), int64(2))
	equal(t, "row inside", s.get(t, tx, itemTable, added, "label"), row{"label": "added"})
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Errorf("rollback after commit: %v", err)
	}
	equal(t, "after commit", s.labels(t), "added keep")
	equal(t, "count", s.get(t, s.d, itemTable, keep, "count"), row{"count": int64(2)})
}

func testTxRollback(t *testing.T, s *suite) {
	keep := s.insert(t, s.d, itemTable, row{"label": "keep", "count": int64(1)})
	tx := s.begin(t)
	s.insert(t, tx, itemTable, row{"label": "added"})
	where := []db.Cond{s.itemCond("id", db.OpEq, keep)}
	if _, n, err := update(t.Context(), tx, &db.Update{Table: s.item, Set: assigns(s.item, row{"count": int64(50)}), Where: where}); err != nil || n != 1 {
		t.Fatalf("update in transaction = %d, %v", n, err)
	}
	if _, n, err := remove(t.Context(), tx, &db.Delete{Table: s.item, Where: where}); err != nil || n != 1 {
		t.Fatalf("delete in transaction = %d, %v", n, err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Errorf("second rollback: %v", err)
	}
	equal(t, "after rollback", s.labels(t), "keep")
	equal(t, "count", s.get(t, s.d, itemTable, keep, "count"), row{"count": int64(1)})
}

func testTxIsolation(t *testing.T, s *suite) {
	tx := s.begin(t)
	s.insert(t, tx, itemTable, row{"label": "uncommitted"})
	// A backend may also make the reader wait for the transaction.
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	n, err := s.d.Count(ctx, s.item, s.where(s.item))
	if err == nil && n != 0 {
		t.Errorf("uncommitted row is visible outside the transaction")
	}
	if err != nil && ctx.Err() == nil {
		t.Errorf("count next to a transaction: %v", err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	equal(t, "after commit", s.count(t, s.d, itemTable), int64(1))
}

func testTxAfterUniqueViolation(t *testing.T, s *suite) {
	email := newID() + "@example.com"
	s.insert(t, s.d, ownerTable, row{"email": email})
	tx := s.begin(t)
	s.insert(t, tx, ownerTable, nil)
	if _, err := s.tryInsert(t.Context(), tx, ownerTable, row{"email": email}); !errors.Is(err, db.ErrUnique) {
		t.Fatalf("got %v, want ErrUnique", err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	equal(t, "rows", s.count(t, s.d, ownerTable), int64(1))
}

func testTxConcurrent(t *testing.T, s *suite) {
	s.begin(t).Rollback(t.Context())
	const n = 6
	race(t, n, func(i int) (struct{}, error) {
		tx, err := s.d.Begin(t.Context())
		if err != nil {
			return struct{}{}, err
		}
		defer tx.Rollback(t.Context())
		if _, err := s.tryInsert(t.Context(), tx, itemTable, row{"count": int64(i)}); err != nil {
			return struct{}{}, err
		}
		if i%2 == 1 {
			return struct{}{}, tx.Rollback(t.Context())
		}
		return struct{}{}, tx.Commit(t.Context())
	})
	equal(t, "committed", s.count(t, s.d, itemTable), int64(n/2))
}

func testCanceled(t *testing.T, s *suite) {
	id := s.insert(t, s.d, itemTable, row{"label": "a"})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	where := []db.Cond{s.itemCond("id", db.OpEq, id)}
	for name, run := range map[string]func() error{
		"insert": func() error {
			_, err := s.tryInsert(ctx, s.d, itemTable, row{"label": "b"})
			return err
		},
		"select": func() error {
			q := &db.Select{Table: s.item, Columns: cols(s.item, "id"), Where: where}
			rows, err := s.d.Select(ctx, q)
			_, err = collect(rows, err, q.Columns)
			return err
		},
		"count": func() error {
			_, err := s.d.Count(ctx, s.item, where)
			return err
		},
		"update": func() error {
			_, _, err := update(ctx, s.d, &db.Update{Table: s.item, Set: assigns(s.item, row{"label": "b"}), Where: where, One: true, Returning: cols(s.item, "id")})
			return err
		},
		"delete": func() error {
			_, _, err := remove(ctx, s.d, &db.Delete{Table: s.item, Where: where})
			return err
		},
	} {
		if err := run(); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: got %v, want context.Canceled", name, err)
		}
	}
	if tx, err := s.d.Begin(ctx); !errors.Is(err, db.ErrNoTransactions) && !errors.Is(err, context.Canceled) {
		if err == nil {
			tx.Rollback(t.Context())
		}
		t.Errorf("begin: got %v, want context.Canceled", err)
	}
	equal(t, "rows", s.labels(t), "a")
}

// testCanceledWait gives up on a row that a transaction has changed.
func testCanceledWait(t *testing.T, s *suite) {
	id := s.insert(t, s.d, itemTable, row{"label": "a"})
	rename := func(ctx context.Context, d db.Driver, label string) error {
		_, _, err := update(ctx, d, &db.Update{Table: s.item, Set: assigns(s.item, row{"label": label}), One: true, Returning: cols(s.item, "id"),
			Where: []db.Cond{s.itemCond("id", db.OpEq, id)}})
		return err
	}
	tx := s.begin(t)
	if err := rename(t.Context(), tx, "b"); err != nil {
		t.Fatal(err)
	}
	waited := func(what string, err error, start time.Time) {
		t.Helper()
		if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, db.ErrTxConflict) {
			t.Errorf("%s: got %v, want context.DeadlineExceeded or ErrTxConflict", what, err)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s: gave up after %v", what, took)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	// A backend may also let the first writer win when the other one commits.
	overtaken := rename(ctx, s.d, "c")
	if overtaken != nil {
		waited("update", overtaken, start)
	}
	ctx, cancel = context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start = time.Now()
	if other, err := s.d.Begin(ctx); err != nil {
		waited("begin", err, start)
	} else {
		err := rename(ctx, other, "d")
		if err != nil {
			waited("update in a transaction", err, start)
		}
		if err := other.Rollback(ctx); err != nil {
			t.Errorf("rollback: %v", err)
		}
	}
	switch err := tx.Commit(t.Context()); {
	case overtaken == nil && !errors.Is(err, db.ErrTxConflict):
		t.Errorf("both writers succeeded, %v", err)
	case overtaken != nil && err != nil:
		t.Errorf("commit: %v", err)
	}
	// The server may still have run the update "c" after the caller gave up. The
	// other one belonged to a transaction that was not committed.
	if got := s.labels(t); got != "c" && (got != "b" || overtaken == nil) {
		t.Errorf("label = %q", got)
	}
	if err := rename(t.Context(), s.d, "e"); err != nil {
		t.Errorf("update afterwards: %v", err)
	}
}

// testTxCanceled cancels the request in the middle of a transaction. Nothing may
// be stored, and no lock may stay behind.
func testTxCanceled(t *testing.T, s *suite) {
	s.begin(t).Rollback(t.Context())
	for name, end := range map[string]func(ctx context.Context, tx db.Tx) error{
		"rollback": func(ctx context.Context, tx db.Tx) error { return tx.Rollback(ctx) },
		"commit": func(ctx context.Context, tx db.Tx) error {
			if err := tx.Commit(ctx); !errors.Is(err, context.Canceled) {
				return fmt.Errorf("got %v, want context.Canceled", err)
			}
			return tx.Rollback(ctx)
		},
		"failed statement": func(ctx context.Context, tx db.Tx) error {
			if _, err := s.tryInsert(ctx, tx, itemTable, nil); !errors.Is(err, context.Canceled) {
				return fmt.Errorf("insert: got %v, want context.Canceled", err)
			}
			return tx.Rollback(ctx)
		},
	} {
		email := newID() + "@example.com"
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		tx, err := s.d.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.tryInsert(ctx, tx, ownerTable, row{"email": email}); err != nil {
			t.Fatal(err)
		}
		cancel()
		if err := end(ctx, tx); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		// The address is free again.
		ctx, cancel = context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		if _, err := s.tryInsert(ctx, s.d, ownerTable, row{"email": email}); err != nil {
			t.Errorf("insert after the %s: %v", name, err)
		}
	}
	equal(t, "rows", s.count(t, s.d, ownerTable), int64(3))
}

// testWholeTable covers statements without any predicate.
func testWholeTable(t *testing.T, s *suite) {
	for range 3 {
		s.insert(t, s.d, itemTable, nil)
	}
	equal(t, "select", len(selectRows(t, s.d, &db.Select{Table: s.item, Columns: cols(s.item, "id")})), 3)
	n, err := s.d.Count(t.Context(), s.item, nil)
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "count", n, int64(3))
	_, n, err = update(t.Context(), s.d, &db.Update{Table: s.item, Set: assigns(s.item, row{"label": "x"})})
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "updated", n, int64(3))
	_, n, err = remove(t.Context(), s.d, &db.Delete{Table: s.item})
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "deleted", n, int64(3))
	equal(t, "left", s.count(t, s.d, itemTable), int64(0))
}

func testSerialIDs(t *testing.T, s *suite) {
	t.Run("LongIDs", func(t *testing.T) { testLongIDs(t, s.scoped(t)) })
	first := s.insert(t, s.d, ownerTable, row{"name": "first"}).(int64)
	second := s.insert(t, s.d, ownerTable, row{"name": "second"}).(int64)
	if first <= 0 || second <= first {
		t.Errorf("ids %d and %d do not increase from one", first, second)
	}
	equal(t, "lookup", s.get(t, s.d, ownerTable, second, "id", "name"), row{"id": second, "name": "second"})

	// A deleted id is not handed out again.
	if _, n, err := remove(t.Context(), s.d, &db.Delete{Table: s.owner, Where: []db.Cond{cond(s.owner, "id", db.OpEq, second)}}); err != nil || n != 1 {
		t.Fatalf("delete = %d, %v", n, err)
	}
	if third := s.insert(t, s.d, ownerTable, nil).(int64); third <= second {
		t.Errorf("id %d follows deleted id %d", third, second)
	}

	const forced = int64(900_001)
	equal(t, "forced id", s.insert(t, s.d, ownerTable, row{"id": forced, "name": "forced"}), forced)
	item := s.insert(t, s.d, itemTable, row{"ownerId": forced})
	equal(t, "reference", s.get(t, s.d, itemTable, item, "ownerId"), row{"ownerId": forced})
	got := selectRows(t, s.d, &db.Select{
		Table: s.item, Columns: cols(s.item, "ownerId"),
		Join: &db.Join{Table: s.owner, Left: s.item.Column("ownerId"), Right: s.owner.Column("id"), Columns: cols(s.owner, "name")},
	})
	equal(t, "join", got, []row{{"ownerId": forced, "name": "forced"}})

	ids := map[any]bool{}
	for _, id := range race(t, 10, func(int) (any, error) { return s.tryInsert(t.Context(), s.d, itemTable, nil) }) {
		ids[id] = true
	}
	equal(t, "distinct concurrent ids", len(ids), 10)
}

func testUUIDs(t *testing.T, s *suite) {
	t.Run("LongIDs", func(t *testing.T) { testLongIDs(t, s.scoped(t)) })
	owner := s.insert(t, s.d, ownerTable, row{"name": "ada"}).(string)
	if _, err := uuid.Parse(owner); err != nil || len(owner) != 36 || owner != strings.ToLower(owner) {
		t.Errorf("returned id %q is not a canonical UUID", owner)
	}
	item := s.insert(t, s.d, itemTable, row{"ownerId": owner})
	s.insert(t, s.d, itemTable, row{"label": "orphan"})
	equal(t, "reference", s.get(t, s.d, itemTable, item, "id", "ownerId"), row{"id": item, "ownerId": owner})
	in := func(c db.Cond) int { t.Helper(); return int(s.count(t, s.d, itemTable, c)) }
	equal(t, "in", in(s.itemCond("id", db.OpIn, []any{item, uuid.NewV4().String()})), 1)
	equal(t, "ne", in(s.itemCond("id", db.OpNe, item)), 1)
	equal(t, "null reference", in(s.itemCond("ownerId", db.OpEq, nil)), 1)

	// Ids come from requests, so a malformed one is a miss rather than an error.
	for _, bad := range []string{"", "not-a-uuid", owner[:35], strings.Repeat("x", 36)} {
		equal(t, "eq "+bad, in(s.itemCond("id", db.OpEq, bad)), 0)
		equal(t, "in "+bad, in(s.itemCond("id", db.OpIn, []any{bad, item})), 1)
		equal(t, "ne "+bad, in(s.itemCond("id", db.OpNe, bad)), 2)
		equal(t, "not in "+bad, in(s.itemCond("id", db.OpNotIn, []any{bad, item})), 1)
		equal(t, "reference "+bad, in(s.itemCond("ownerId", db.OpEq, bad)), 0)
		got, _, err := remove(t.Context(), s.d, &db.Delete{Table: s.item, One: true, Returning: cols(s.item, "id"), Where: []db.Cond{s.itemCond("id", db.OpEq, bad)}})
		if err != nil || got != nil {
			t.Errorf("delete with id %q = %v, %v", bad, got, err)
		}
	}
}
