package postgres_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
)

func Example() {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	auth, err := betterauth.New(ctx, betterauth.Config{
		BaseURL:       "https://example.com",
		Database:      postgres.New(pool, postgres.Options{}),
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx)

	http.Handle("/api/auth/", auth)
	log.Fatal(http.ListenAndServe(":8080", nil))
}

// WithSchema keeps the tables apart from those of the application.
func ExampleOptions() {
	pool, err := pgxpool.New(context.Background(), os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	_ = betterauth.Config{Database: postgres.New(pool, postgres.Options{Schema: "auth"})}
}

// Open creates the pool as well.
func ExampleOpen() {
	database, err := postgres.Open(os.Getenv("DATABASE_URL"), postgres.Options{})
	if err != nil {
		log.Fatal(err)
	}
	defer database.Close()
	_ = betterauth.Config{Database: database}
}

// A migration brings the tables up to date with the configuration. Every
// adapter except the one for memory supports it.
func Example_migration() {
	ctx := context.Background()
	database, err := postgres.Open(os.Getenv("DATABASE_URL"), postgres.Options{})
	if err != nil {
		log.Fatal(err)
	}
	defer database.Close()
	auth, err := betterauth.New(ctx, betterauth.Config{Database: database})
	if err != nil {
		log.Fatal(err)
	}

	m, err := auth.PlanMigration(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, statement := range m.Statements {
		fmt.Println(statement + ";")
	}
	for _, problem := range m.Problems {
		log.Println("needs attention:", problem)
	}
	// Apply changes nothing and returns db.ErrUnsafeMigration if existing rows
	// would be damaged. m.Unsafe says why.
	if err := m.Apply(ctx); err != nil {
		log.Fatal(err)
	}
}
