package postgres_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/db/dbtest"
)

// TestCreateStatements compares the statements that are written without a
// connection with the plan for an empty database.
func TestCreateStatements(t *testing.T) {
	t.Parallel()
	pool := newPool(t)
	for name, ids := range map[string]db.IDs{"random": db.RandomIDs, "uuid": db.UUIDs, "serial": db.SerialIDs} {
		for _, schema := range []string{"", "ba_create_" + name} {
			t.Run(name+" "+schema, func(t *testing.T) {
				t.Parallel()
				var opts []postgres.Option
				if schema != "" {
					opts = append(opts, postgres.WithSchema(schema))
				}
				o := db.OpenOptions{Schema: dbtest.Schema(ids), IDs: ids}
				driver, err := postgres.New(pool, opts...).Open(t.Context(), o)
				if err != nil {
					t.Fatal(err)
				}
				plan, err := driver.(db.Migrator).PlanMigration(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				got, err := postgres.New(nil, opts...).(db.SchemaWriter).CreateStatements(o)
				if err != nil {
					t.Fatal(err)
				}
				if len(got) == 0 || !slices.Equal(got, plan.Statements) {
					t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(plan.Statements, "\n"))
				}
			})
		}
	}
}
