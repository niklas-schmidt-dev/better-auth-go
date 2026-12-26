package db_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// benchData stores n users with one session each.
func benchData(b *testing.B, n int) *env {
	b.Helper()
	e := connect(b, db.SchemaOptions{}, db.ConnOptions{})
	conn, err := db.NewConn(e.driver.Driver, e.Schema(), db.ConnOptions{}) // without the recorder
	if err != nil {
		b.Fatal(err)
	}
	e.Conn = conn
	for i := range n {
		u := &user{Name: fmt.Sprint("user", i), Email: fmt.Sprint("user", i, "@example.com")}
		if err := e.Insert(b.Context(), u); err != nil {
			b.Fatal(err)
		}
		if err := e.Insert(b.Context(), &session{Token: fmt.Sprint("token", i), UserID: u.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			b.Fatal(err)
		}
	}
	return e
}

func BenchmarkFirst(b *testing.B) {
	e := benchData(b, 10_000)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := e.First[session](b.Context(), db.Eq("token", "token5000")); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

// BenchmarkFirstJoin is the query that resolves a session.
func BenchmarkFirstJoin(b *testing.B) {
	e := benchData(b, 10_000)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, u, err := e.FirstJoin[session, user](b.Context(), db.On{Left: "userId", Right: "id"}, db.Eq("token", "token5000"))
			if err != nil || u.Name != "user5000" {
				b.Error(u, err)
				return
			}
		}
	})
}

func BenchmarkFind100(b *testing.B) {
	e := benchData(b, 1000)
	b.ReportAllocs()
	for b.Loop() {
		if rows, err := e.Find[user](b.Context()); err != nil || len(rows) != 100 {
			b.Fatal(len(rows), err)
		}
	}
}

func BenchmarkInsert(b *testing.B) {
	e := benchData(b, 1)
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		if err := e.Insert(b.Context(), &session{Token: fmt.Sprint("t", i), UserID: "u", ExpiresAt: time.Now()}); err != nil {
			b.Fatal(err)
		}
	}
}
