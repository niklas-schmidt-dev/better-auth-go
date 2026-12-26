package sqlite_test

import (
	"database/sql"
	"log"

	_ "modernc.org/sqlite"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
)

func Example() {
	database, err := sql.Open("sqlite", "file:auth.db?_pragma=journal_mode(wal)&_pragma=foreign_keys(1)")
	if err != nil {
		log.Fatal(err)
	}
	_ = betterauth.Config{Database: sqlite.New(database, sqlite.Options{})}
}
