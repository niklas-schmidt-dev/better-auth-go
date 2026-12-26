package db_test

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

type base struct {
	ID string `db:"id"`
}

type level int8

type sample struct {
	base
	Ignored string
	Skipped string         `db:"-"`
	Level   level          `db:"level,unique,bigint"`
	Limit   *level         `db:"limit,default=5"`
	Ratio   float32        `db:"ratio,default=0.5"`
	Count   uint16         `db:"count"`
	Status  string         `db:"status,enum=on|off,default=on,hidden,optional"`
	Owner   *string        `db:"ownerId,ref=user.id,ondelete=setnull,index"`
	Note    string         `db:"note,null"`
	Scopes  scopes         `db:"scopes,null"`
	Steps   []int          `db:"steps"`
	Raw     jsontext.Value `db:"raw,json,null"`
	Any     any            `db:"any,json,null"`
	Config  config         `db:"config,json"`
	Ptr     *config        `db:"ptr,json"`
	Expires time.Time      `db:"expires,null"`
}

type (
	scopes []string
	config struct {
		Name string `json:"name"`
	}
)

func (sample) TableKey() string { return "sample" }

func TestTableOf(t *testing.T) {
	t.Parallel()
	got := db.TableOf[sample]()
	if got.Key != "sample" || got.Name != "sample" {
		t.Errorf("table %q %q", got.Key, got.Name)
	}
	want := []db.Column{
		{Name: "id", Kind: db.KindString},
		{Name: "level", Kind: db.KindInt, Unique: true, BigInt: true},
		{Name: "limit", Kind: db.KindInt, Nullable: true, DefaultConst: true},
		{Name: "ratio", Kind: db.KindFloat, DefaultConst: true},
		{Name: "count", Kind: db.KindInt},
		{Name: "status", Kind: db.KindString, Enum: []string{"on", "off"}, Hidden: true, Optional: true, DefaultConst: true},
		{Name: "ownerId", Kind: db.KindString, Nullable: true, Index: true, Ref: &db.Reference{Table: "user", Column: "id", OnDelete: db.SetNull}},
		{Name: "note", Kind: db.KindString, Nullable: true},
		{Name: "scopes", Kind: db.KindStrings, Nullable: true},
		{Name: "steps", Kind: db.KindInts},
		{Name: "raw", Kind: db.KindJSON, Nullable: true},
		{Name: "any", Kind: db.KindJSON, Nullable: true},
		{Name: "config", Kind: db.KindJSON},
		{Name: "ptr", Kind: db.KindJSON, Nullable: true},
		{Name: "expires", Kind: db.KindTime, Nullable: true},
	}
	defaults := map[string]any{"limit": int64(5), "ratio": 0.5, "status": "on"}
	if len(got.Columns) != len(want) {
		t.Fatalf("%d columns, want %d", len(got.Columns), len(want))
	}
	for i, c := range got.Columns {
		if want, ok := defaults[c.Name]; ok != (c.Default != nil) || ok && c.Default() != want {
			t.Errorf("%s: wrong default", c.Name)
		}
		cp := *c
		cp.Default = nil
		if !reflect.DeepEqual(cp, want[i]) {
			t.Errorf("column %d = %+v, want %+v", i, cp, want[i])
		}
	}
	// Every call returns its own copy.
	got.Columns[0].Name = "changed"
	if db.TableOf[sample]().Columns[0].Name != "id" {
		t.Error("tables share columns")
	}
}

func TestTableOfPanics(t *testing.T) {
	t.Parallel()
	for want, call := range map[string]func(){
		"unknown option":    func() { db.TableOf[bad1]() },
		"needs the json":    func() { db.TableOf[bad2]() },
		"mapped twice":      func() { db.TableOf[bad3]() },
		"not table.column":  func() { db.TableOf[bad4]() },
		"has no column":     func() { db.TableOf[bad5]() },
		"not exported":      func() { db.TableOf[bad6]() },
		"invalid ondelete":  func() { db.TableOf[bad7]() },
		"default":           func() { db.TableOf[bad8]() },
		"needs a time":      func() { db.TableOf[bad9]() },
		"of type db.Values": func() { db.TableOf[bad10]() },
		"no extra columns":  func() { db.TableOf[bad11]() },
		"is partial":        func() { db.TableOf[contact]() },
	} {
		func() {
			defer func() {
				err, _ := recover().(error)
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("panic %v, want %q", err, want)
				}
			}()
			call()
		}()
	}
}

type (
	bad11 struct {
		_     struct{}  `db:",partial"`
		Extra db.Values `db:",extra"`
	}
	bad1 struct {
		A string `db:"a,uniq"`
	}
	bad2 struct {
		A map[string]any `db:"a"`
	}
	bad3 struct {
		A string `db:"a"`
		B string `db:"a"`
	}
	bad4 struct {
		A string `db:"a,ref=user"`
	}
	bad5 struct {
		A string `db:",index"`
	}
	bad6 struct {
		a string `db:"a"`
	}
	bad7 struct {
		A string `db:"a,ondelete=cascade"`
	}
	bad8 struct {
		A int `db:"a,default=x"`
	}
	bad9 struct {
		A string `db:"a,onupdate=now"`
	}
	bad10 struct {
		A map[string]any `db:",extra"`
	}
)

func (bad1) TableKey() string   { return "bad" }
func (bad2) TableKey() string   { return "bad" }
func (bad3) TableKey() string   { return "bad" }
func (bad4) TableKey() string   { return "bad" }
func (bad5) TableKey() string   { return "bad" }
func (b bad6) TableKey() string { return "bad" + b.a }
func (bad7) TableKey() string   { return "bad" }
func (bad8) TableKey() string   { return "bad" }
func (bad9) TableKey() string   { return "bad" }
func (bad10) TableKey() string  { return "bad" }
func (bad11) TableKey() string  { return "bad" }

func TestFieldTypes(t *testing.T) {
	t.Parallel()
	e := connect(t, db.SchemaOptions{}, db.ConnOptions{}, db.TableOf[sample]())
	ctx := t.Context()
	limit, owner := level(9), "o"
	full := &sample{
		Level: -3, Limit: &limit, Ratio: 0.25, Count: 65535, Status: "off", Owner: &owner, Note: "n",
		Scopes: scopes{"a", "b"}, Steps: []int{3, 1}, Raw: jsontext.Value(`{"b":1}`), Any: []any{"x", 1.0},
		Config: config{"c"}, Ptr: &config{"p"}, Expires: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	empty := &sample{Level: 1, Config: config{}}
	for _, v := range []*sample{full, empty} {
		if err := e.Insert(ctx, v); err != nil {
			t.Fatal(err)
		}
		got, err := e.First[sample](ctx, db.Eq("id", v.ID))
		if err != nil {
			t.Fatal(err)
		}
		if v == empty {
			// A required list is never NULL.
			if v.Steps = []int{}; *got.Limit != 5 || got.Ratio != 0.5 || got.Status != "on" {
				t.Errorf("defaults: %+v", got)
			}
		}
		if !reflect.DeepEqual(got, v) {
			t.Errorf("loaded %+v\nwant   %+v", got, v)
		}
	}
	for _, row := range e.store.Rows("sample")[1:] {
		for _, c := range []string{"note", "scopes", "raw", "any", "ptr", "expires", "ownerId"} {
			if v, ok := row[c]; ok {
				t.Errorf("%s is stored as %v, want NULL", c, v)
			}
		}
	}

	// A stored number that the field cannot hold is an error.
	if _, err := e.Update[sample](ctx, db.Patch{"level": 300}, db.Eq("id", full.ID)); !errors.Is(err, db.ErrInvalidValue) {
		t.Errorf("overflow: %v", err)
	}
	if err := e.Insert(ctx, &sample{Status: "maybe"}); !errors.Is(err, db.ErrInvalidValue) {
		t.Errorf("enum: %v", err)
	}
}

// TestNullForRequiredField covers configuration that makes a column of a core
// model nullable.
func TestNullForRequiredField(t *testing.T) {
	t.Parallel()
	e := connect(t, db.SchemaOptions{Tables: extra(&db.Column{Name: "email", Kind: db.KindString, Nullable: true})}, db.ConnOptions{})
	u := &user{Name: "a"}
	if err := e.Insert(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	got, err := e.First[user](t.Context(), db.Eq("email", nil))
	if err != nil || got.Email != "" || got.ID != u.ID {
		t.Errorf("loaded %+v, %v", got, err)
	}
}

func TestValuesInJSON(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(user{ID: "1", Extra: db.Values{"role": "admin"}}, json.Deterministic(true))
	if err != nil || !strings.HasSuffix(string(b), `,"role":"admin"}`) {
		t.Errorf("%s, %v", b, err)
	}
}
