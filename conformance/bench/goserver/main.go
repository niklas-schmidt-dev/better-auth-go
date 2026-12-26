// Command goserver is the Go side of the benchmark, with the configuration of
// ../server.mjs.
package main

import (
	"context"
	"encoding/json/v2"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

func main() {
	ctx := context.Background()
	config, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	size, err := strconv.Atoi(os.Getenv("POOL"))
	if err != nil {
		log.Fatal(err)
	}
	config.MaxConns = int32(size)
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	for _, part := range []struct {
		path  string
		cache bool
	}{{"/api", false}, {"/cached", true}} {
		auth, err := betterauth.New(ctx, betterauth.Config{
			BaseURL:       "http://localhost:3000",
			BasePath:      part.path + "/auth",
			Secret:        os.Getenv("SECRET"),
			Database:      postgres.New(pool, postgres.Options{}),
			EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
			Session:       betterauth.SessionConfig{CookieCache: betterauth.CookieCacheConfig{Enabled: part.cache, ExpiresIn: time.Hour}},
			RateLimit:     betterauth.RateLimitConfig{Enabled: betterauth.Off}, // all requests come from one address
			Plugins:       []betterauth.Plugin{organization.New(organization.Config{})},
		})
		if err != nil {
			log.Fatal(err)
		}
		if os.Getenv("MIGRATE") != "" {
			migration, err := auth.PlanMigration(ctx)
			if err != nil {
				log.Fatal(err)
			}
			if err := migration.Apply(ctx); err != nil {
				log.Fatal(err)
			}
		}
		mux.Handle(part.path+"/auth/", auth)
		mux.Handle(part.path+"/hello", auth.RequireSession(http.HandlerFunc(hello)))
	}
	log.Fatal(http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), mux))
}

func hello(w http.ResponseWriter, r *http.Request) {
	s, _ := betterauth.SessionFrom(r.Context())
	w.Header().Set("Content-Type", "application/json")
	_ = json.MarshalWrite(w, map[string]string{"hello": s.User.Email})
}
