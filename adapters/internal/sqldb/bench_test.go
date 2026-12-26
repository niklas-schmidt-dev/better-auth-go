package sqldb

import (
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// sessionQuery is the statement that resolves a session and its user.
func sessionQuery() *db.Select {
	col := func(name string, k db.Kind) *db.Column { return &db.Column{Name: name, Kind: k} }
	user := &db.Table{Key: "user", Name: "user", Columns: []*db.Column{
		col("id", db.KindString), col("name", db.KindString), col("email", db.KindString), col("emailVerified", db.KindBool),
		col("image", db.KindString), col("createdAt", db.KindTime), col("updatedAt", db.KindTime),
	}}
	session := &db.Table{Key: "session", Name: "session", Columns: []*db.Column{
		col("id", db.KindString), col("expiresAt", db.KindTime), col("token", db.KindString), col("createdAt", db.KindTime),
		col("updatedAt", db.KindTime), col("ipAddress", db.KindString), col("userAgent", db.KindString), col("userId", db.KindString),
	}}
	return &db.Select{
		Table: session, Columns: session.Columns, Limit: 1,
		Where: []db.Cond{eq(session.Column("token"), "token")},
		Join:  &db.Join{Table: user, Left: session.Column("userId"), Right: user.Column("id"), Columns: user.Columns},
	}
}

func BenchmarkBuildSelect(b *testing.B) {
	c := testConfig(postgresLike, db.RandomIDs, Options{})
	q := sessionQuery()
	b.ReportAllocs()
	for b.Loop() {
		s := c.statement(q.Table).selectRows(q)
		if stmt := string(s.b); len(stmt) == 0 {
			b.Fatal("empty")
		}
	}
}

func BenchmarkBuildUpdate(b *testing.B) {
	c := testConfig(postgresLike, db.RandomIDs, Options{})
	set := []db.Assign{{Column: colCount, Value: int64(1), Add: true}, {Column: colSeen, Value: time.Now()}}
	where := []db.Cond{eq(colName, "n"), {Column: colCount, Op: db.OpGt, Value: int64(0)}}
	b.ReportAllocs()
	for b.Loop() {
		s := c.statement(items).update(items, set, where, true, items.Columns)
		if stmt := string(s.b); len(stmt) == 0 {
			b.Fatal("empty")
		}
	}
}
