package sqldb

import (
	"slices"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func TestExtraCascades(t *testing.T) {
	t.Parallel()
	ref := func(name, table string, action db.OnDelete) *db.Column {
		return &db.Column{Name: name, Kind: db.KindString, Ref: &db.Reference{Table: table, Column: "id", OnDelete: action}}
	}
	schema, err := db.ResolveSchema(db.SchemaOptions{},
		&db.Table{Key: "user"},
		&db.Table{Key: "team", Columns: []*db.Column{ref("parentId", "team", db.Cascade)}},
		&db.Table{Key: "member", Columns: []*db.Column{ref("userId", "user", db.Cascade), ref("teamId", "team", db.Cascade), ref("invitedBy", "user", db.SetNull)}},
		&db.Table{Key: "grant", Columns: []*db.Column{ref("memberId", "member", db.Cascade), ref("userId", "user", db.Cascade), ref("byId", "user", db.NoAction)}},
		&db.Table{Key: "session", Columns: []*db.Column{ref("userId", "user", db.Cascade), ref("teamId", "team", db.Cascade)}},
	)
	if err != nil {
		t.Fatal(err)
	}
	extra := extraCascades(schema)
	var got []string
	for _, table := range schema {
		for _, c := range table.Columns {
			if extra[c] {
				got = append(got, table.Key+"."+c.Name)
			}
		}
	}
	slices.Sort(got)
	if want := []string{"grant.userId", "member.invitedBy", "team.parentId"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
