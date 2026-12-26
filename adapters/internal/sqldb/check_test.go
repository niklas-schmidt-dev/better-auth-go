package sqldb

import (
	"context"
	"slices"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// catalogDialect describes a database that consists of tables only.
type catalogDialect struct {
	fakeDialect
	path   []string
	tables []TableInfo
}

func (d catalogDialect) SearchPath(context.Context, Conn) ([]string, error) { return d.path, nil }

func (d catalogDialect) Tables(_ context.Context, _ Conn, schemas []string) ([]TableInfo, error) {
	return slices.DeleteFunc(slices.Clone(d.tables), func(t TableInfo) bool { return !slices.Contains(schemas, t.Schema) }), nil
}

func TestCheckSchema(t *testing.T) {
	t.Parallel()
	required := func(name string) ColumnInfo { return ColumnInfo{Name: name, Type: "text"} }
	account := func(name string) *db.Table {
		return &db.Table{Key: "account", Name: name, Columns: []*db.Column{colID, {Name: "accountId"}, {Name: "providerId"}}}
	}
	live := func(schema, name string, cols ...string) TableInfo {
		out := TableInfo{Schema: schema, Name: name}
		for _, c := range cols {
			out.Columns = append(out.Columns, required(c))
		}
		return out
	}
	complete := live("public", "account", "id", "accountId", "providerId")
	with := func(c ColumnInfo) TableInfo {
		t := complete
		t.Columns = append(slices.Clone(t.Columns), c)
		return t
	}
	missing := db.SchemaFinding{Problem: db.MissingTable, Table: "account"}
	column := func(table, name string) db.SchemaFinding {
		return db.SchemaFinding{Problem: db.MissingColumn, Table: table, Column: name}
	}
	unmanaged := account("account")
	unmanaged.Unmanaged = true

	for _, tt := range []struct {
		name   string
		opts   Options
		schema db.Schema
		live   []TableInfo
		want   []db.SchemaFinding
	}{
		{"complete", Options{}, db.Schema{account("account")}, []TableInfo{complete}, nil},
		{"missing table", Options{}, db.Schema{account("account")}, nil, []db.SchemaFinding{missing}},
		{"missing column and id", Options{}, db.Schema{account("account")}, []TableInfo{live("public", "account", "accountId")},
			[]db.SchemaFinding{column("account", "id"), column("account", "providerId")}},
		{"unexpected required column", Options{}, db.Schema{account("account")}, []TableInfo{with(required("issuer"))},
			[]db.SchemaFinding{{Problem: db.UnexpectedRequiredColumn, Table: "account", Column: "issuer"}}},
		{"extra nullable column", Options{}, db.Schema{account("account")}, []TableInfo{with(ColumnInfo{Name: "issuer", Nullable: true})}, nil},
		{"extra column with default", Options{}, db.Schema{account("account")}, []TableInfo{with(ColumnInfo{Name: "issuer", HasDefault: true})}, nil},
		{"configured schema", Options{Schema: "auth"}, db.Schema{account("account")}, []TableInfo{complete}, []db.SchemaFinding{missing}},
		{"schema in the table name", Options{}, db.Schema{account("auth.account")}, []TableInfo{complete, live("auth", "account", "id", "accountId")},
			[]db.SchemaFinding{column("auth.account", "providerId")}},
		{"search path order", Options{}, db.Schema{account("account")},
			[]TableInfo{live("fallback", "account", "id", "legacy"), complete}, nil},
		{"later in the search path", Options{}, db.Schema{account("account")}, []TableInfo{live("fallback", "account", "id", "accountId")},
			[]db.SchemaFinding{column("account", "providerId")}},
		{"outside the search path", Options{}, db.Schema{account("account")}, []TableInfo{live("other", "account", "id")}, []db.SchemaFinding{missing}},
		{"unmanaged table", Options{}, db.Schema{unmanaged}, nil, nil},
		{"shared table", Options{}, db.Schema{account("account"), {Key: "b", Name: "account", Columns: []*db.Column{colID, {Name: "extra"}}}},
			[]TableInfo{complete}, []db.SchemaFinding{column("account", "extra")}},
		{"shared table with one unmanaged model", Options{}, db.Schema{unmanaged, {Key: "b", Name: "account", Columns: []*db.Column{colID}}},
			nil, []db.SchemaFinding{missing}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dialect := catalogDialect{postgresLike, []string{"public", "fallback"}, tt.live}
			d := New(dialect, new(scripted), db.OpenOptions{Schema: tt.schema}, tt.opts)
			got, err := d.CheckSchema(t.Context())
			if err != nil || !slices.Equal(got, tt.want) {
				t.Errorf("got %v, %v, want %v", got, err, tt.want)
			}
		})
	}
}
