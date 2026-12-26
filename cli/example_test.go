package cli_test

import (
	"context"
	"database/sql"
	"flag"
	"log"
	"os"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/cli"
)

// newAuth is the function that the server uses, too.
func newAuth(ctx context.Context, file string) (*betterauth.Auth, error) {
	pool, err := sql.Open("sqlite", "file:"+file+"?_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	return betterauth.New(ctx, betterauth.Config{Database: sqlite.New(pool, sqlite.Options{}), Secret: os.Getenv("AUTH_SECRET")})
}

// A program next to the server, for example cmd/auth/main.go.
func ExampleMain() {
	auth, err := newAuth(context.Background(), "app.db")
	if err != nil {
		log.Fatal(err)
	}
	cli.Main(auth)
}

// A subcommand of the server: app auth migrate --yes.
func ExampleRun() {
	ctx := context.Background()
	auth, err := newAuth(ctx, "app.db")
	if err != nil {
		log.Fatal(err)
	}
	if len(os.Args) > 1 && os.Args[1] == "auth" {
		os.Exit(cli.Run(ctx, auth, os.Args[2:]))
	}
}

// Open runs after the flags are read, and only for commands that need the server.
// The command "secret" works before there is any configuration.
func ExampleApp() {
	var file string
	app := cli.App{
		Flags: func(flags *flag.FlagSet) { flags.StringVar(&file, "file", "app.db", "the database `file`") },
		Open:  func(ctx context.Context) (*betterauth.Auth, error) { return newAuth(ctx, file) },
	}
	app.Main()
}
