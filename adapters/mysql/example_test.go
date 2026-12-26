package mysql_test

import (
	"database/sql"
	"log"

	_ "github.com/go-sql-driver/mysql"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mysql"
)

func Example() {
	database, err := sql.Open("mysql", "user:password@tcp(localhost:3306)/app?parseTime=true&interpolateParams=true")
	if err != nil {
		log.Fatal(err)
	}
	_ = betterauth.Config{Database: mysql.New(database, mysql.Options{})}
}
