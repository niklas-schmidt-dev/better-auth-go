package sqldbtest

import (
	"errors"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Benchmark measures the statements behind common requests, including the
// round trip to the database.
func Benchmark(b *testing.B, o db.Opener) {
	schema := Schema(db.RandomIDs, false)
	d := Open(b, o, schema, db.RandomIDs)
	user, session := schema.Table("user"), schema.Table("session")
	now := time.Now().UTC().Truncate(time.Millisecond)
	insert := func(t *db.Table, values map[string]any) {
		q := &db.Insert{Table: t}
		for _, c := range t.Columns {
			if v, ok := values[c.Name]; ok {
				q.Values = append(q.Values, db.Assign{Column: c, Value: v})
			}
		}
		if _, err := d.Insert(b.Context(), q); err != nil {
			b.Fatal(err)
		}
	}
	insert(user, map[string]any{"id": "u", "name": "Ada", "email": "ada@example.com", "emailVerified": true, "createdAt": now, "updatedAt": now, "role": "member"})
	insert(session, map[string]any{"id": "s", "token": "token", "userId": "u", "expiresAt": now.Add(time.Hour), "createdAt": now, "updatedAt": now, "userAgent": "bench"})

	eq := func(t *db.Table, column string, v any) []db.Cond {
		return []db.Cond{{Column: t.Column(column), Op: db.OpEq, Value: v}}
	}
	read := func(b *testing.B, dest []any) error {
		rows, err := d.Select(b.Context(), &db.Select{
			Table: session, Columns: session.Columns, Where: eq(session, "token", "token"), Limit: 1,
			Join: &db.Join{Table: user, Left: session.Column("userId"), Right: user.Column("id"), Columns: user.Columns},
		})
		if err != nil {
			return err
		}
		if !rows.Next() {
			return errors.New("no row")
		}
		return errors.Join(rows.Scan(dest...), rows.Close())
	}
	both := append(append([]*db.Column{}, session.Columns...), user.Columns...)
	b.Run("SessionWithUser", func(b *testing.B) {
		dest := destinations(both)
		b.ReportAllocs()
		for b.Loop() {
			if err := read(b, dest); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("SessionWithUserParallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			dest := destinations(both)
			for pb.Next() {
				if err := read(b, dest); err != nil {
					b.Error(err)
					return
				}
			}
		})
	})
	q := &db.Update{
		Table: session, One: true, Returning: session.Columns, Where: eq(session, "id", "s"),
		Set: []db.Assign{{Column: session.Column("updatedAt"), Value: now}},
	}
	dest := destinations(session.Columns)
	update := func(b *testing.B, d db.Driver) {
		rows, _, err := d.Update(b.Context(), q)
		if err != nil {
			b.Fatal(err)
		}
		if !rows.Next() {
			b.Fatal("no row")
		}
		if err := rows.Scan(dest...); err != nil {
			b.Fatal(err)
		}
	}
	b.Run("UpdateOne", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			update(b, d)
		}
	})
	// Two reads and a write, about what a sign-in does.
	b.Run("Transaction", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			tx, err := d.Begin(b.Context())
			if err != nil {
				b.Fatal(err)
			}
			for _, t := range []*db.Table{user, session} {
				if n, err := tx.Count(b.Context(), t, eq(t, "id", "s")); err != nil || n > 1 {
					b.Fatal(n, err)
				}
			}
			update(b, tx)
			if err := tx.Commit(b.Context()); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func destinations(cols []*db.Column) []any {
	out := make([]any, len(cols))
	for i, c := range cols {
		switch c.Kind {
		case db.KindTime:
			out[i] = new(*time.Time)
		case db.KindBool:
			out[i] = new(*bool)
		default:
			out[i] = new(*string)
		}
	}
	return out
}
