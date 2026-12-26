package sqldbtest

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// TestQueries covers predicates and guarded writes beyond db/dbtest.
func TestQueries(t *testing.T, o db.Opener) {
	owner := &db.Table{Key: "owner", Name: "owner", Order: 1, Columns: []*db.Column{id(), str("name", sortable)}}
	job := &db.Table{Key: "job", Name: "job", Order: 2, Columns: []*db.Column{
		id(),
		str("suite", sortable),
		str("note"),
		str("status", sortable),
		kind("used", db.KindInt),
		str("ownerId", named("owner_id"), null, ref("owner", "id", db.Cascade)),
	}}
	d := Open(t, o, db.Schema{owner, job}, db.RandomIDs)
	insert := func(t *testing.T, table *db.Table, values map[string]any) {
		t.Helper()
		q := &db.Insert{Table: table}
		for _, c := range table.Columns {
			if v, ok := values[c.Name]; ok {
				q.Values = append(q.Values, db.Assign{Column: c, Value: v})
			}
		}
		if _, err := d.Insert(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	cond := func(column string, op db.Op, v any) db.Cond {
		return db.Cond{Column: job.Column(column), Op: op, Value: v}
	}
	fold := func(c db.Cond) db.Cond { c.Fold = true; return c }
	or := func(c ...db.Cond) db.Cond { return db.Cond{Or: true, Group: c} }
	scoped := func(t *testing.T, conds ...db.Cond) []db.Cond {
		return append([]db.Cond{cond("suite", db.OpEq, t.Name())}, conds...)
	}
	// ids returns the ids of the first column of a result.
	ids := func(t *testing.T, rows db.Rows, err error, more ...any) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var id string
			if err := rows.Scan(append([]any{&id}, more...)...); err != nil {
				t.Fatal(err)
			}
			out = append(out, id)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	insert(t, owner, map[string]any{"id": "o1", "name": "Ada"})

	t.Run("HugeList", func(t *testing.T) { // more than SQLite accepts arguments
		insert(t, job, map[string]any{"id": "h1", "suite": t.Name(), "note": "Wanted", "status": "open", "used": int64(0)})
		insert(t, job, map[string]any{"id": "h2", "suite": t.Name(), "note": "other", "status": "open", "used": int64(1)})
		notes := append(slices.Repeat([]any{"filler"}, 40_000), "Wanted")
		numbers := append(slices.Repeat([]any{int64(-1)}, 40_000), int64(1))
		for name, tt := range map[string]struct {
			cond db.Cond
			want string
		}{
			"in":      {cond("note", db.OpIn, notes), "h1"},
			"folded":  {fold(cond("note", db.OpIn, notes)), "h1"},
			"not in":  {cond("note", db.OpNotIn, notes), "h2"},
			"numbers": {cond("used", db.OpIn, numbers), "h2"},
		} {
			rows, err := d.Select(t.Context(), &db.Select{Table: job, Columns: job.Columns[:1], Where: scoped(t, tt.cond)})
			if got := ids(t, rows, err); got != tt.want {
				t.Errorf("%s: got %q, want %q", name, got, tt.want)
			}
		}
	})

	t.Run("Join", func(t *testing.T) {
		for id, note := range map[string]string{"j1": "a_b Report", "j2": "axb report", "j3": "a%c", "j4": "abc"} {
			insert(t, job, map[string]any{"id": id, "suite": t.Name(), "note": note, "status": "open", "used": int64(0), "ownerId": "o1"})
		}
		insert(t, job, map[string]any{"id": "j5", "suite": t.Name(), "note": "a_b", "status": "open", "used": int64(0)}) // without an owner
		for _, tt := range []struct {
			name  string
			where []db.Cond
			want  string
		}{
			{"wildcard", []db.Cond{cond("note", db.OpContains, "a_b")}, "j1"},
			{"wildcard and", []db.Cond{cond("note", db.OpContains, "a%c"), cond("status", db.OpEq, "open")}, "j3"},
			{"wildcard or", []db.Cond{or(cond("note", db.OpContains, "a_b"), cond("note", db.OpContains, "a%c"))}, "j1 j3"},
			{"fold eq", []db.Cond{fold(cond("note", db.OpEq, "ABC"))}, "j4"},
			{"fold contains", []db.Cond{fold(cond("note", db.OpContains, "REPORT"))}, "j1 j2"},
			{"and with or", []db.Cond{cond("status", db.OpEq, "open"), or(cond("id", db.OpEq, "j2"), cond("id", db.OpEq, "j5"))}, "j2"},
			{"or without a match", []db.Cond{cond("status", db.OpEq, "open"), or(cond("id", db.OpEq, "x"), cond("id", db.OpEq, "y"))}, ""},
			{"no condition", nil, "j1 j2 j3 j4"},
		} {
			var name string
			rows, err := d.Select(t.Context(), &db.Select{
				Table: job, Columns: job.Columns[:1], Where: scoped(t, tt.where...),
				Join: &db.Join{Table: owner, Left: job.Column("ownerId"), Right: owner.Column("id"), Columns: owner.Columns[1:]},
			})
			if got := ids(t, rows, err, &name); got != tt.want {
				t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
			}
		}
	})

	t.Run("ReturnsTheWrittenRow", func(t *testing.T) {
		// The predicate does not name the row by its id, and one part of it no
		// longer holds after the update.
		for _, id := range []string{"r1", "r2"} {
			insert(t, job, map[string]any{"id": id, "suite": t.Name(), "note": id, "status": "open", "used": int64(0)})
		}
		var status string
		rows, _, err := d.Update(t.Context(), &db.Update{
			Table: job, One: true, Returning: []*db.Column{job.Column("id"), job.Column("status")},
			Set:   []db.Assign{{Column: job.Column("status"), Value: "done"}},
			Where: scoped(t, cond("id", db.OpNe, "r1"), cond("status", db.OpEq, "open")),
		})
		if got := ids(t, rows, err, &status); got != "r2" || status != "done" {
			t.Errorf("got %q %q", got, status)
		}
		// The id itself can change.
		rows, _, err = d.Update(t.Context(), &db.Update{
			Table: job, One: true, Returning: job.Columns[:1],
			Set: []db.Assign{{Column: job.Column("id"), Value: "r3"}}, Where: scoped(t, cond("id", db.OpEq, "r1")),
		})
		if got := ids(t, rows, err); got != "r3" {
			t.Errorf("got %q", got)
		}
	})

	// race runs a guarded update from many callers and returns who won what.
	race := func(t *testing.T, set []db.Assign, where []db.Cond) []string {
		t.Helper()
		const callers = 12
		var (
			wg   sync.WaitGroup
			mu   sync.Mutex
			won  []string
			errs []error
		)
		for range callers {
			wg.Go(func() {
				rows, _, err := d.Update(t.Context(), &db.Update{Table: job, One: true, Set: set, Where: where, Returning: job.Columns[:1]})
				var id string
				if err == nil && rows.Next() {
					err = rows.Scan(&id)
				}
				mu.Lock()
				defer mu.Unlock()
				errs = append(errs, err)
				if id != "" {
					won = append(won, id)
				}
			})
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			t.Fatal(err)
		}
		return won
	}

	t.Run("OneWinnerPerTransition", func(t *testing.T) {
		insert(t, job, map[string]any{"id": "t1", "suite": t.Name(), "note": "", "status": "pending", "used": int64(0)})
		set := []db.Assign{{Column: job.Column("status"), Value: "accepted"}}
		if won := race(t, set, scoped(t, cond("id", db.OpEq, "t1"), cond("status", db.OpEq, "pending"))); len(won) != 1 {
			t.Errorf("%d callers won", len(won))
		}
	})

	t.Run("OneRowPerWin", func(t *testing.T) {
		const limit = 3
		names := []string{"a", "b", "c"}
		for _, id := range names {
			insert(t, job, map[string]any{"id": id, "suite": t.Name(), "note": "", "status": "open", "used": int64(0)})
		}
		set := []db.Assign{{Column: job.Column("used"), Value: int64(1), Add: true}}
		won := race(t, set, scoped(t, cond("used", db.OpLt, int64(limit))))
		sum := int64(0)
		for _, id := range names {
			rows, err := d.Select(t.Context(), &db.Select{Table: job, Columns: []*db.Column{job.Column("id"), job.Column("used")}, Where: scoped(t, cond("id", db.OpEq, id))})
			var used int64
			ids(t, rows, err, &used)
			if used > limit {
				t.Errorf("row %s was used %d times", id, used)
			}
			if wins := len(slices.DeleteFunc(slices.Clone(won), func(w string) bool { return w != id })); int64(wins) != used {
				t.Errorf("row %s was used %d times by %d winners", id, used, wins)
			}
			sum += used
		}
		if sum != int64(len(won)) {
			t.Errorf("%d winners changed %d rows", len(won), sum)
		}
	})
}
