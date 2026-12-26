package memory

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// TestRandomHistory applies random statements, in and out of transactions, and
// compares every answer with a plain map. Afterwards no old version and no
// stale index entry may be left.
func TestRandomHistory(t *testing.T) {
	t.Parallel()
	for seed := range uint64(30) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			randomHistory(t, rand.New(rand.NewPCG(seed, 1)))
		})
	}
}

type modelRow struct{ name, email string } // an empty email is NULL

func randomHistory(t *testing.T, r *rand.Rand) {
	tbl := &db.Table{Key: "t", Name: "t", Columns: []*db.Column{
		{Name: "id", Kind: db.KindString},
		{Name: "name", Kind: db.KindString, Index: true},
		{Name: "email", Kind: db.KindString, Unique: true, Nullable: true},
	}}
	id, name, email := tbl.Columns[0], tbl.Columns[1], tbl.Columns[2]
	store := New()
	live, err := store.Open(t.Context(), db.OpenOptions{Schema: db.Schema{tbl}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	committed := map[string]modelRow{}
	next := 0

	step := func(d db.Driver, m map[string]modelRow) {
		t.Helper()
		taken := func(self, email string) bool {
			for k, v := range m {
				if k != self && email != "" && v.email == email {
					return true
				}
			}
			return false
		}
		value := func(s string) any {
			if s == "" {
				return nil
			}
			return s
		}
		mail := []string{"", "x", "y", "z"}[r.IntN(4)]
		label := []string{"a", "b", "c"}[r.IntN(3)]
		switch op := r.IntN(10); {
		case op < 4:
			next++
			key := fmt.Sprint("r", next)
			_, err := d.Insert(ctx, &db.Insert{Table: tbl, Values: []db.Assign{{Column: id, Value: key}, {Column: name, Value: label}, {Column: email, Value: value(mail)}}})
			if want := taken(key, mail); errors.Is(err, db.ErrUnique) != want || err != nil && !want {
				t.Fatalf("insert %s %q: %v", key, mail, err)
			}
			if err == nil {
				m[key] = modelRow{label, mail}
			}
		case op < 7 && len(m) > 0:
			key := slices.Sorted(maps.Keys(m))[r.IntN(len(m))]
			_, n, err := d.Update(ctx, &db.Update{Table: tbl, Set: []db.Assign{{Column: name, Value: label}, {Column: email, Value: value(mail)}}, Where: []db.Cond{{Column: id, Op: db.OpEq, Value: key}}})
			if want := taken(key, mail); errors.Is(err, db.ErrUnique) != want || err == nil && n != 1 {
				t.Fatalf("update %s %q: %d, %v", key, mail, n, err)
			}
			if err == nil {
				m[key] = modelRow{label, mail}
			}
		case op < 8:
			_, n, err := d.Delete(ctx, &db.Delete{Table: tbl, Where: []db.Cond{{Column: name, Op: db.OpEq, Value: label}, {Column: email, Op: db.OpEq, Value: value(mail)}}})
			want := len(m)
			maps.DeleteFunc(m, func(_ string, v modelRow) bool { return v == modelRow{label, mail} })
			if want -= len(m); err != nil || n != int64(want) {
				t.Fatalf("delete = %d, %v, want %d", n, err, want)
			}
		}
		// The index on name and a scan must agree with the model.
		for _, conds := range [][]db.Cond{{{Column: name, Op: db.OpEq, Value: label}}, {{Column: name, Op: db.OpHasPrefix, Value: label}}, {{Column: name, Op: db.OpIn, Value: []any{label, label}}}} {
			n, err := d.Count(ctx, tbl, conds)
			want := 0
			for _, v := range m {
				if v.name == label {
					want++
				}
			}
			if err != nil || n != int64(want) {
				t.Fatalf("count by name with operator %d = %d, %v, want %d", conds[0].Op, n, err, want)
			}
		}
	}

	type open struct {
		tx    db.Tx
		rows  map[string]modelRow
		wrote bool
	}
	var txs []*open
	for range 400 {
		switch op := r.IntN(12); {
		case op == 0 && len(txs) < 4:
			tx, err := live.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			txs = append(txs, &open{tx: tx, rows: maps.Clone(committed)})
		case op == 1 && len(txs) > 0:
			i := r.IntN(len(txs))
			o := txs[i]
			txs = slices.Delete(txs, i, i+1)
			if r.IntN(3) == 0 {
				if err := o.tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				continue
			}
			before := dump(store)
			if err := o.tx.Commit(ctx); errors.Is(err, db.ErrTxConflict) {
				if after := dump(store); after != before {
					t.Fatalf("failed commit changed\n%s to\n%s", before, after)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			// Take over the merged state; its rules are tested elsewhere.
			committed = map[string]modelRow{}
			for _, row := range store.Rows("t") {
				mail, _ := row["email"].(string)
				committed[row["id"].(string)] = modelRow{row["name"].(string), mail}
			}
		case op < 7 && len(txs) > 0:
			o := txs[r.IntN(len(txs))]
			step(o.tx, o.rows)
		default:
			step(live, committed)
		}
	}
	for _, o := range txs {
		if err := o.tx.Rollback(context.WithoutCancel(ctx)); err != nil {
			t.Fatal(err)
		}
	}

	if len(store.dirty) != 0 || len(store.active) != 0 {
		t.Errorf("%d dirty records and %d snapshots are left", len(store.dirty), len(store.active))
	}
	mails := map[string]bool{}
	for _, tb := range store.tables {
		alive := 0
		for _, rec := range tb.records {
			if rec.head == nil {
				continue
			}
			alive++
			if rec.head.prev != nil || rec.head.vals == nil {
				t.Errorf("record %d keeps old versions", rec.seq)
			}
			if m, ok := value(rec.head.vals, 2).(string); ok && mails[m] {
				t.Errorf("unique value %s is stored twice", m)
			} else if ok {
				mails[m] = true
			}
		}
		for _, ix := range tb.indexes {
			entries := 0
			for k, recs := range ix.records {
				for _, rec := range recs {
					entries++
					if got, ok := ix.key(rec.committed()); !ok || got != k {
						t.Errorf("index %s has a stale entry for %v", ix.name, k)
					}
				}
			}
			if ix.name == "id" && entries != alive {
				t.Errorf("index %s has %d entries for %d rows", ix.name, entries, alive)
			}
		}
	}
	if alive := len(store.Rows("t")); alive != len(committed) {
		t.Errorf("%d rows, want %d", alive, len(committed))
	}
}

func dump(d *DB) string { return fmt.Sprint(d.Rows("t")) }
