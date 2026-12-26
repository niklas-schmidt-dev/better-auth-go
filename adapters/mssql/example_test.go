package mssql_test

import (
	"database/sql"
	"log"

	_ "github.com/microsoft/go-mssqldb"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mssql"
)

func Example() {
	database, err := sql.Open("sqlserver", "sqlserver://user:password@localhost:1433?database=app")
	if err != nil {
		log.Fatal(err)
	}
	_ = betterauth.Config{Database: mssql.New(database, mssql.Options{})}
}
