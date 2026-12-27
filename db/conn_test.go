package db_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func extra(columns ...*db.Column) map[string]db.TableOptions {
	return map[string]db.TableOptions{"user": {Extra: columns}}
}

// TestConditionValues checks what the driver receives for the values that
// query strings and Go code pass.
func TestConditionValues(t *testing.T) {
	t.Parallel()
	at := time.Date(2024, 1, 2, 3, 4, 5, 678_999_999, time.FixedZone("", 3600))
	stored := time.Date(2024, 1, 2, 2, 4, 5, 678_000_000, time.UTC)
	columns := extra(
		&db.Column{Name: "age", Kind: db.KindInt, Nullable: true},
		&db.Column{Name: "score", Kind: db.KindFloat, Nullable: true},
		&db.Column{Name: "tags", Kind: db.KindStrings, Nullable: true},
		&db.Column{Name: "meta", Kind: db.KindJSON, Nullable: true},
	)
	for _, tt := range []struct {
		name string
		q    db.Query
		want any
	}{
		{"text for bool", db.Eq("emailVerified", "false"), false},
		{"text for int", db.Eq("age", "25"), int64(25)},
		{"text list for int", db.In("age", []string{"25", "30"}), []any{int64(25), int64(30)}},
		{"mixed list", db.In("age", []any{"25", 30, 35.0}), []any{int64(25), int64(30), int64(35)}},
		{"int", db.Eq("age", 25), int64(25)},
		{"uint8", db.Eq("age", uint8(25)), int64(25)},
		{"JSON number", db.Eq("age", 25.0), int64(25)},
		{"text for float", db.Eq("score", "1.5"), 1.5},
		{"int for float", db.Eq("score", 2), 2.0},
		{"time", db.Eq("createdAt", at), stored},
		{"time pointer", db.Eq("createdAt", &at), stored},
		{"text for time", db.Eq("createdAt", "2024-01-02T02:04:05.678Z"), stored},
		{"nil", db.Eq("age", nil), nil},
		{"ne nil list column", db.Ne("tags", nil), nil},
	} {
		e := connect(t, db.SchemaOptions{Tables: columns}, db.ConnOptions{})
		if _, err := e.Find[user](t.Context(), tt.q); err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if got := e.driver.selects[0].Where[0].Value; !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: driver got %#v, want %#v", tt.name, got, tt.want)
		}
	}
	e := connect(t, db.SchemaOptions{Tables: columns}, db.ConnOptions{})
	for name, q := range map[string]db.Query{
		"text that is no number": db.Eq("age", "secret-value"),
		"fraction for int":       db.Eq("age", 1.5),
		"number for string":      db.Eq("name", 5),
		"text that is no bool":   db.Eq("emailVerified", "yes"),
		"text that is no time":   db.Gt("createdAt", "secret-value"),
		"nil in a list":          db.In("age", []any{1, nil}),
		"list column":            db.Eq("tags", []string{"secret-value"}),
		"order on JSON":          db.OrderBy("meta"),
		"text search on int":     db.Contains("age", "secret-value"),
	} {
		_, err := e.Find[user](t.Context(), q)
		if ce, ok := errors.AsType[*db.ColumnError](err); !ok || !errors.Is(err, db.ErrInvalidValue) || ce.Table != "user" || ce.Column == "" {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(err.Error(), "secret-value") {
			t.Errorf("%s: the error shows the value: %v", name, err)
		}
	}
	if len(e.driver.selects) != 0 {
		t.Errorf("%d invalid queries reached the driver", len(e.driver.selects))
	}
}

func TestSerialIDValues(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		q    db.Query
		op   db.Op
		want any
	}{
		{db.Ne("userId", nil), db.OpNe, nil},
		{db.Eq("userId", "2"), db.OpEq, int64(2)},
		{db.Ne("id", nil), db.OpNe, nil},
		{db.Eq("id", "3"), db.OpEq, int64(3)},
		{db.Eq("id", 3), db.OpEq, int64(3)},
		{db.In("id", []string{"3", "x", "4"}), db.OpIn, []any{int64(3), int64(4)}},
		{db.Eq("id", "x"), db.OpIn, []any{}},
		{db.Ne("id", "x"), db.OpNe, nil},
	} {
		e := connect(t, db.SchemaOptions{IDs: db.SerialIDs}, db.ConnOptions{})
		if _, err := e.Find[session](t.Context(), tt.q); err != nil {
			t.Fatal(err)
		}
		got := e.driver.selects[0].Where[0]
		if got.Op != tt.op || !reflect.DeepEqual(got.Value, tt.want) {
			t.Errorf("%+v: driver got op %d, %#v", tt.q, got.Op, got.Value)
		}
	}
}

func TestQueryOptions(t *testing.T) {
	t.Parallel()
	e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
	ctx := t.Context()
	count := func(q ...db.Query) error { _, err := e.Count[user](ctx, q...); return err }
	find := func(q ...db.Query) error { _, err := e.Find[user](ctx, q...); return err }
	for name, err := range map[string]error{
		"order in Count":     count(db.OrderBy("name")),
		"limit in Count":     count(db.Limit(1)),
		"zero Query":         count(db.Query{}),
		"order inside And":   count(db.And(db.OrderBy("name"))),
		"negative limit":     find(db.Limit(-5)),
		"negative offset":    find(db.Offset(-1)),
		"Joined in Find":     find(db.Joined(db.Eq("id", "1"))),
		"Everything in Find": find(db.Everything()),
		"unknown operator":   find(db.Compare(99, "name", "x")),
		"join of mixed kinds": func() error {
			_, _, err := e.FirstJoin[session, user](ctx, db.On{Left: "expiresAt", Right: "id"})
			return err
		}(),
		"join on a non-unique": func() error {
			_, _, err := e.FirstJoin[session, user](ctx, db.On{Left: "userId", Right: "name"})
			return err
		}(),
		"limit of FirstJoin": func() error {
			_, _, err := e.FirstJoin[session, user](ctx, db.On{Left: "userId", Right: "id"}, db.Limit(2))
			return err
		}(),
	} {
		if !errors.Is(err, db.ErrInvalidQuery) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := count(db.Or(db.Eq("nope", 1))); !errors.Is(err, db.ErrUnknownColumn) || err.Error() != "db: user.nope: unknown column" {
		t.Errorf("unknown column: %v", err)
	}
}

// contact has only some columns of a user.
type contact struct {
	_     struct{} `db:",partial"`
	ID    string   `db:"id"`
	Email string   `db:"email"`
}

func (contact) TableKey() string { return "user" }

// The other columns are not even read, so Decode does not run for them.
func TestPartialModel(t *testing.T) {
	t.Parallel()
	decoded := 0
	secret := &db.Column{Name: "secret", Kind: db.KindString, Nullable: true, Decode: func(v any) (any, error) { decoded++; return v, nil }}
	e := connect(t, db.SchemaOptions{Tables: extra(secret)}, db.ConnOptions{Models: []db.Model{contact{}}})
	u := e.addUser(t, "ada")
	decoded = 0
	want := contact{ID: u.ID, Email: u.Email}
	list, err := e.Find[contact](t.Context())
	if err != nil || len(list) != 1 || list[0] != want {
		t.Errorf("found %+v, %v", list, err)
	}
	got, err := e.Update[contact](t.Context(), db.Patch{"name": "eve", "secret": "x"}, db.Eq("id", u.ID))
	if err != nil || *got != want {
		t.Errorf("updated %+v, %v", got, err)
	}
	var set []string
	for _, a := range e.driver.updates[0].Set {
		set = append(set, a.Column.Name)
	}
	if !slices.Equal(set, []string{"name", "updatedAt", "secret"}) {
		t.Errorf("the update sets %v", set)
	}
	for name, columns := range map[string][]*db.Column{"select": e.driver.selects[0].Columns, "update": e.driver.updates[0].Returning} {
		if len(columns) != 2 || columns[0].Name != "id" || columns[1].Name != "email" {
			t.Errorf("%s: %d columns", name, len(columns))
		}
	}
	if decoded != 0 {
		t.Errorf("Decode ran %d times", decoded)
	}
	if err := e.Insert(t.Context(), &contact{Email: "x"}); !errors.Is(err, db.ErrInvalidQuery) {
		t.Errorf("insert: %v", err)
	}
	if u, err := e.First[user](t.Context()); err != nil || u.Name != "eve" || u.Extra["secret"] != "x" {
		t.Errorf("user %+v, %v", u, err)
	}
}

func TestDefaultLimit(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		option int
		q      []db.Query
		want   int
	}{
		{0, nil, 100},
		{7, nil, 7},
		{7, []db.Query{db.Limit(3)}, 3},
		{7, []db.Query{db.NoLimit()}, 0},
	} {
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{DefaultLimit: tt.option})
		if _, err := e.Find[user](t.Context(), tt.q...); err != nil {
			t.Fatal(err)
		}
		if _, _, err := e.FindJoin[session, user](t.Context(), db.On{Left: "userId", Right: "id"}, tt.q...); err != nil {
			t.Fatal(err)
		}
		for i, q := range e.driver.selects {
			if q.Limit != tt.want {
				t.Errorf("option %d, query %v, statement %d: limit %d, want %d", tt.option, tt.q, i, q.Limit, tt.want)
			}
		}
	}
}

// TestEmptyWhere checks that a write without a condition reaches the driver
// only when that is stated.
func TestEmptyWhere(t *testing.T) {
	t.Parallel()
	e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
	ctx := t.Context()
	e.addUser(t, "a")
	e.addUser(t, "b")
	set := db.Patch{"name": "x"}
	_, err1 := e.Update[user](ctx, set)
	_, err2 := e.UpdateAll[user](ctx, set)
	_, err3 := e.Delete[user](ctx)
	_, err4 := e.Take[user](ctx, db.And())
	for i, err := range []error{err1, err2, err3, err4} {
		if !errors.Is(err, db.ErrEmptyWhere) {
			t.Errorf("call %d: %v", i, err)
		}
	}
	if len(e.driver.updates)+len(e.driver.deletes) != 0 {
		t.Error("a write without a condition reached the driver")
	}
	if u, err := e.Update[user](ctx, set, db.Everything()); err != nil || u.Name != "x" {
		t.Errorf("update one of all: %v, %v", u, err)
	}
	if n, _ := e.Count[user](ctx, db.Eq("name", "x")); n != 1 {
		t.Errorf("Update changed %d rows, want 1", n)
	}
	if n, err := e.UpdateAll[user](ctx, set, db.Everything()); n != 2 || err != nil {
		t.Errorf("update all = %d, %v", n, err)
	}
	if _, err := e.Take[user](ctx, db.Everything()); err != nil {
		t.Errorf("take one of all: %v", err)
	}
	if n, err := e.Delete[user](ctx, db.Everything()); n != 1 || err != nil {
		t.Errorf("delete all = %d, %v", n, err)
	}
}

func TestPhysicalNamesReachTheDriver(t *testing.T) {
	t.Parallel()
	e := connect(t, db.SchemaOptions{Plural: true, Tables: map[string]db.TableOptions{
		"user":    {Name: "account", Columns: map[string]string{"email": "email_address"}, Extra: []*db.Column{{Name: "attempts", DBName: "attempt_count", Kind: db.KindInt, Nullable: true}}},
		"session": {Name: "user"},
	}}, db.ConnOptions{})
	ctx := t.Context()
	u := e.addUser(t, "ada")
	if err := e.Insert(ctx, &session{Token: "t", UserID: u.ID, ExpiresAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	// Custom names that equal another schema key do not confuse the models.
	_, got, err := e.FirstJoin[session, user](ctx, db.On{Left: "userId", Right: "id"}, db.Eq("token", "t"))
	if err != nil || got.Email != "ada@example.com" {
		t.Fatalf("join = %+v, %v", got, err)
	}
	if q := e.driver.selects[0]; q.Table.Name != "users" || q.Join.Table.Name != "accounts" {
		t.Errorf("tables %s and %s", q.Table.Name, q.Join.Table.Name)
	}
	got, err = e.Update[user](ctx, db.Patch{"attempts": db.Add(1), "name": "next"}, db.Eq("email", u.Email))
	if err != nil || got.Extra["attempts"] != int64(1) || got.Name != "next" {
		t.Fatalf("update = %+v, %v", got, err)
	}
	q := e.driver.updates[0]
	var set []string
	for _, a := range q.Set {
		set = append(set, fmt.Sprintf("%s %t", a.Column.Physical(), a.Add))
	}
	if want := []string{"name false", "updatedAt false", "attempt_count true"}; !slices.Equal(set, want) || q.Where[0].Column.Physical() != "email_address" {
		t.Errorf("set %v where %s", set, q.Where[0].Column.Physical())
	}
	if rows := e.store.Rows("accounts"); len(rows) != 1 || rows[0]["email_address"] != "ada@example.com" || rows[0]["attempt_count"] != int64(1) {
		t.Errorf("stored rows = %v", rows)
	}
}

func TestEncodeDecode(t *testing.T) {
	t.Parallel()
	var decoded []any
	secret := &db.Column{
		Name: "secret", Kind: db.KindString, Nullable: true,
		Encode: func(v any) (any, error) {
			switch v := v.(type) {
			case nil:
				return "enc:empty", nil
			case string:
				if v == "bad" {
					return nil, errors.New("cannot encode")
				}
				return "enc:" + v, nil
			}
			return v, nil
		},
		Decode: func(v any) (any, error) {
			decoded = append(decoded, v)
			s, _ := v.(string)
			return strings.TrimPrefix(s, "enc:"), nil
		},
	}
	// The stored type of a column may differ from the application's.
	settings := &db.Column{
		Name: "settings", Kind: db.KindString, Nullable: true,
		Encode: func(v any) (any, error) {
			if v == nil {
				return nil, nil
			}
			b, err := json.Marshal(v)
			return string(b), err
		},
		Decode: func(v any) (out any, err error) {
			if s, ok := v.(string); ok {
				err = json.Unmarshal([]byte(s), &out)
			}
			return out, err
		},
	}
	e := connect(t, db.SchemaOptions{Tables: extra(secret, settings)}, db.ConnOptions{})
	ctx := t.Context()
	u := &user{Name: "a", Email: "a", Extra: db.Values{"secret": "x", "settings": map[string]any{"a": 1.0}}}
	if err := e.Insert(ctx, u); err != nil {
		t.Fatal(err)
	}
	row := e.store.Rows("user")[0]
	if row["secret"] != "enc:x" || row["settings"] != `{"a":1}` {
		t.Errorf("stored %v", row)
	}
	if want := (db.Values{"secret": "x", "settings": map[string]any{"a": 1.0}}); !reflect.DeepEqual(u.Extra, want) {
		t.Errorf("after insert: %v", u.Extra)
	}
	got, err := e.First[user](ctx, db.Eq("id", u.ID))
	if err != nil || !reflect.DeepEqual(got, u) {
		t.Errorf("loaded %+v, %v, want %+v", got, err, u)
	}
	got, err = e.Update[user](ctx, db.Patch{"secret": "y", "settings": nil}, db.Eq("id", u.ID))
	if err != nil || got.Extra["secret"] != "y" || got.Extra["settings"] != nil {
		t.Errorf("updated %+v, %v", got, err)
	}
	// Encode also sees a missing value of an insert, but not of an update.
	v := &user{Name: "b", Email: "b"}
	if err := e.Insert(ctx, v); err != nil || v.Extra["secret"] != "empty" {
		t.Errorf("insert without a value: %v, %v", v.Extra, err)
	}
	if got, err := e.Update[user](ctx, db.Patch{"name": "c"}, db.Eq("id", u.ID)); err != nil || got.Extra["secret"] != "y" {
		t.Errorf("update of another column: %v, %v", got, err)
	}
	err = e.Insert(ctx, &user{Name: "c", Email: "c", Extra: db.Values{"secret": "bad"}})
	if ce, ok := errors.AsType[*db.ColumnError](err); !ok || ce.Column != "secret" {
		t.Errorf("failing Encode: %v", err)
	}
}

func TestDefaults(t *testing.T) {
	t.Parallel()
	free := func() any { return "free" }
	e := connect(t, db.SchemaOptions{Tables: extra(
		&db.Column{Name: "plan", Kind: db.KindString, Default: free},
		&db.Column{Name: "hint", Kind: db.KindString, Nullable: true, Default: free},
		&db.Column{Name: "level", Kind: db.KindString, Default: free, Enum: []string{"free", "pro"}},
	)}, db.ConnOptions{})
	ctx := t.Context()
	for _, tt := range []struct {
		name  string
		given db.Values
		want  db.Values
	}{
		{"absent", nil, db.Values{"plan": "free", "hint": "free", "level": "free"}},
		{"null replaces only where null is allowed", db.Values{"plan": nil, "hint": nil}, db.Values{"plan": "free", "hint": nil, "level": "free"}},
		{"empty is a value", db.Values{"plan": "", "hint": "", "level": "pro"}, db.Values{"plan": "", "hint": "", "level": "pro"}},
	} {
		u := &user{Name: "a", Email: tt.name, Extra: tt.given}
		if err := e.Insert(ctx, u); err != nil || !reflect.DeepEqual(u.Extra, tt.want) {
			t.Errorf("%s: %v, %v, want %v", tt.name, u.Extra, err, tt.want)
		}
	}
	// Loading a row does not apply defaults to NULL.
	got, err := e.First[user](ctx, db.Eq("hint", nil))
	if err != nil || got.Extra["hint"] != nil {
		t.Errorf("loaded %v, %v", got, err)
	}
	err = e.Insert(ctx, &user{Name: "a", Email: "x", Extra: db.Values{"level": "gold"}})
	if !errors.Is(err, db.ErrInvalidValue) || strings.Contains(err.Error(), "gold") {
		t.Errorf("value outside the enum: %v", err)
	}
	if _, err := e.Update[user](ctx, db.Patch{"level": "gold"}, db.Everything()); !errors.Is(err, db.ErrInvalidValue) {
		t.Errorf("update to a value outside the enum: %v", err)
	}
	if err := e.Insert(ctx, &user{Extra: db.Values{"name": "x"}}); !errors.Is(err, db.ErrInvalidValue) {
		t.Errorf("extra value for a struct field: %v", err)
	}
}

func TestMissingReference(t *testing.T) {
	t.Parallel()
	e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
	err := e.Insert(t.Context(), &session{Token: "t", ExpiresAt: time.Now()})
	if ce, ok := errors.AsType[*db.ColumnError](err); !ok || !errors.Is(err, db.ErrNull) || ce.Column != "userId" {
		t.Errorf("session without a user: %v", err)
	}
	if _, err := e.Update[session](t.Context(), db.Patch{"userId": ""}, db.Everything()); !errors.Is(err, db.ErrNull) {
		t.Errorf("update to no user: %v", err)
	}
}

func TestUpdateSets(t *testing.T) {
	t.Parallel()
	e := connect(t, db.SchemaOptions{Tables: extra(&db.Column{Name: "attempts", Kind: db.KindInt, Nullable: true})}, db.ConnOptions{})
	ctx := t.Context()
	u := e.addUser(t, "a")
	if _, err := e.Update[user](ctx, db.Patch{"id": "x"}, db.Eq("id", u.ID)); !errors.Is(err, db.ErrInvalidValue) {
		t.Errorf("change of the id: %v", err)
	}
	for _, d := range []any{db.Add(0.5), db.Add(math.NaN()), db.Add(math.Inf(1)), db.Delta{}} {
		if _, err := e.Update[user](ctx, db.Patch{"attempts": d}, db.Eq("id", u.ID)); err == nil {
			t.Errorf("relative change by %v was accepted", d)
		}
	}
	// An empty patch only touches OnUpdate columns.
	time.Sleep(2 * time.Millisecond)
	got, err := e.Update[user](ctx, nil, db.Eq("id", u.ID))
	if err != nil || !got.UpdatedAt.After(u.UpdatedAt) || got.Name != "a" {
		t.Errorf("touch: %+v, %v", got, err)
	}
	if q := e.driver.updates[0]; len(q.Set) != 1 || q.Set[0].Column.Name != "updatedAt" {
		t.Errorf("set = %v", q.Set)
	}
}

func TestDriverErrors(t *testing.T) {
	t.Parallel()
	boom := errors.New("backend unavailable")
	e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
	conn, err := db.NewConn(failing{e.driver.Driver, boom}, e.Schema(), db.ConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	u := &user{Name: "a", Email: "a"}
	_, err1 := conn.First[user](ctx)
	_, err2 := conn.Find[user](ctx)
	_, err3 := conn.Count[user](ctx)
	_, err4 := conn.Update[user](ctx, db.Patch{"name": "x"}, db.Eq("id", "1"))
	_, err5 := conn.UpdateAll[user](ctx, db.Patch{"name": "x"}, db.Eq("id", "1"))
	_, err6 := conn.Take[user](ctx, db.Eq("id", "1"))
	_, err7 := conn.Delete[user](ctx, db.Eq("id", "1"))
	_, _, err8 := conn.FirstJoin[session, user](ctx, db.On{Left: "userId", Right: "id"})
	var err9 error
	for _, err := range conn.All[user](ctx) {
		err9 = err
	}
	for i, err := range []error{conn.Insert(ctx, u), err1, err2, err3, err4, err5, err6, err7, err8, err9} {
		if !errors.Is(err, boom) || errors.Is(err, db.ErrNotFound) || !strings.Contains(err.Error(), "db: ") {
			t.Errorf("call %d: %v", i, err)
		}
	}
	if u.ID != "" {
		t.Error("a failed insert set the id")
	}
}

type failing struct {
	db.Driver
	err error
}

func (f failing) Insert(context.Context, *db.Insert) (db.Rows, error) { return nil, f.err }
func (f failing) Select(context.Context, *db.Select) (db.Rows, error) { return failingRows{f.err}, nil }
func (f failing) Count(context.Context, *db.Table, []db.Cond) (int64, error) {
	return 0, f.err
}
func (f failing) Update(_ context.Context, q *db.Update) (db.Rows, int64, error) {
	if q.One {
		return failingRows{f.err}, 0, nil
	}
	return nil, 0, f.err
}
func (f failing) Delete(context.Context, *db.Delete) (db.Rows, int64, error) { return nil, 0, f.err }

// failingRows reports the error after the statement, like streaming drivers.
type failingRows struct{ err error }

func (failingRows) Next() bool        { return false }
func (failingRows) Scan(...any) error { return nil }
func (r failingRows) Err() error      { return r.err }
func (failingRows) Close() error      { return nil }

func TestTrace(t *testing.T) {
	t.Parallel()
	type key struct{}
	var ops []string
	e := connect(t, db.SchemaOptions{Plural: true}, db.ConnOptions{Trace: func(ctx context.Context, op db.Operation) (context.Context, func(error)) {
		return context.WithValue(ctx, key{}, true), func(err error) {
			ops = append(ops, fmt.Sprintf("%s %s %t", op.Name, op.Table, err == nil))
		}
	}})
	ctx := t.Context()
	u := e.addUser(t, "a")
	e.Insert(ctx, &user{Name: "dup", Email: u.Email})
	e.First[user](ctx, db.Eq("id", u.ID))
	e.Find[user](ctx)
	e.Count[user](ctx)
	e.Update[user](ctx, db.Patch{"name": "b"}, db.Eq("id", u.ID))
	e.UpdateAll[user](ctx, db.Patch{"name": "b"}, db.Eq("id", u.ID))
	e.Take[user](ctx, db.Eq("id", u.ID))
	e.Delete[user](ctx, db.Eq("id", u.ID))
	e.Delete[user](ctx, db.Eq("name", "b"))
	want := []string{
		"create users true", "create users false", "findOne users true", "findMany users true", "count users true",
		"update users true", "updateMany users true", "consumeOne users true", "delete users true",
		"deleteMany users true",
	}
	if !slices.Equal(ops, want) {
		t.Errorf("operations = %q", ops)
	}
}

func TestNewConnChecksModels(t *testing.T) {
	t.Parallel()
	good := resolve(t, db.SchemaOptions{})
	d, err := memory.New().Open(t.Context(), db.OpenOptions{Schema: good})
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		schema db.Schema
		opts   db.ConnOptions
		want   string
	}{
		"ok":                        {good, db.ConnOptions{Models: []db.Model{user{}, &session{}}}, ""},
		"model without a table":     {good[:1], db.ConnOptions{Models: []db.Model{session{}}}, `unknown table "session"`},
		"field without a column":    {resolve(t, db.SchemaOptions{}, db.TableOf[user](), &db.Table{Key: "session"}), db.ConnOptions{Models: []db.Model{session{}}}, "session.token: unknown column"},
		"column without a field":    {resolve(t, db.SchemaOptions{Tables: map[string]db.TableOptions{"session": {Extra: []*db.Column{{Name: "note", Kind: db.KindString}}}}}), db.ConnOptions{Models: []db.Model{session{}}}, "session.note: no field"},
		"column of another kind":    {resolve(t, db.SchemaOptions{Tables: extra(&db.Column{Name: "name", Kind: db.KindInt})}), db.ConnOptions{Models: []db.Model{user{}}}, "user.name: column is a number"},
		"schema of other ids":       {good, db.ConnOptions{IDs: db.SerialIDs}, "id strategy"},
		"unresolved schema":         {db.Schema{{Key: "x", Name: "x"}}, db.ConnOptions{}, "ResolveSchema"},
		"custom ids without a func": {good, db.ConnOptions{IDs: db.CustomIDs(nil)}, "generator"},
	} {
		_, err := db.NewConn(d, tt.schema, tt.opts)
		if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
	// Without Models the check happens on use.
	conn, err := db.NewConn(d, good[:1], db.ConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Find[session](t.Context()); !errors.Is(err, db.ErrUnknownTable) {
		t.Errorf("use of an unknown model: %v", err)
	}
	columns, err := conn.ExtraColumns[user]()
	if err != nil || len(columns) != 0 {
		t.Errorf("extra columns = %v, %v", columns, err)
	}
}

func TestNewID(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		ids  db.IDs
		want string
	}{
		"random": {db.RandomIDs, `^[a-zA-Z0-9]{32}$`},
		"uuid":   {db.UUIDs, `^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`},
		"serial": {db.SerialIDs, `^[a-zA-Z0-9]{32}$`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := connect(t, db.SchemaOptions{IDs: tt.ids}, db.ConnOptions{})
			id, err := e.NewID[user]()
			if err != nil || !regexp.MustCompile(tt.want).MatchString(id) {
				t.Errorf("id %q, %v", id, err)
			}
		})
	}
}
