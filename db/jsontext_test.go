package db_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

type policy struct {
	ID     string              `db:"id"`
	Grants map[string][]string `db:"grants,jsontext"`
	Tags   []string            `db:"tags,null,jsontext"`
}

func (policy) TableKey() string { return "policy" }

func TestJSONText(t *testing.T) {
	t.Parallel()
	schema := resolve(t, db.SchemaOptions{}, db.TableOf[policy]())
	driver, err := memory.New().Open(t.Context(), db.OpenOptions{Schema: schema})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.NewConn(driver, schema, db.ConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p := &policy{Grants: map[string][]string{"project": {"read"}}}
	if err := conn.Insert(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	text, err := driver.Select(t.Context(), &db.Select{Table: schema[0], Columns: schema[0].Columns, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	var id, grants string
	var tags *string
	if !text.Next() || text.Scan(&id, &grants, &tags) != nil || grants != `{"project":["read"]}` || tags != nil {
		t.Errorf("stored %q and %v", grants, tags)
	}
	text.Close()

	got, err := conn.Update[policy](t.Context(), db.Patch{"grants": map[string][]string{"a": {}}, "tags": []string{"x"}}, db.Eq("id", p.ID))
	if err != nil || !reflect.DeepEqual(got, &policy{ID: p.ID, Grants: map[string][]string{"a": {}}, Tags: []string{"x"}}) {
		t.Errorf("got %+v, %v", got, err)
	}
	table := schema[0]
	if _, err := driver.Insert(t.Context(), &db.Insert{Table: table, Values: []db.Assign{
		{Column: table.Column("id"), Value: "bad"}, {Column: table.Column("grants"), Value: `["not a map"]`},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.First[policy](t.Context(), db.Eq("id", "bad")); !errors.Is(err, db.ErrInvalidValue) {
		t.Errorf("a column with other content: %v", err)
	}
}
