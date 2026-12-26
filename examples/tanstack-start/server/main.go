// Command server is the backend of the TanStack Start example: the auth
// endpoints and one endpoint of the application that needs a session.
package main

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		slog.Error("server failed", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()

	cfg := betterauth.Config{
		// The base URL and the secret come from BETTER_AUTH_URL and
		// BETTER_AUTH_SECRET.
		Database:      postgres.New(pool, postgres.Options{}),
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
	}
	if id := os.Getenv("GITHUB_CLIENT_ID"); id != "" {
		cfg.Social = append(cfg.Social, social.GitHub(social.Config{ClientID: id, ClientSecret: os.Getenv("GITHUB_CLIENT_SECRET")}))
	}
	// Only needed if the frontend calls this server from another origin.
	if origin := os.Getenv("WEB_ORIGIN"); origin != "" {
		cfg.TrustedOrigins = []string{origin}
	}
	if domain := os.Getenv("COOKIE_DOMAIN"); domain != "" {
		cfg.Advanced.Cookies.CrossSubDomain, cfg.Advanced.Cookies.Domain = true, domain
	}
	// X-Forwarded-For counts by default if the frontend connects from a loopback or
	// private address. Name the frontend here if it comes from a public one, and the
	// proxies in front of it, if any.
	if list := os.Getenv("TRUSTED_PROXIES"); list != "" {
		if cfg.Advanced.ClientIP.TrustedProxies, err = netx.ParseProxies(strings.Split(list, ",")...); err != nil {
			return err
		}
	}

	auth, err := betterauth.New(ctx, cfg)
	if err != nil {
		return err
	}
	defer auth.Close(context.WithoutCancel(ctx))

	// Convenient here. A deployment with several instances runs this once
	// beforehand, see docs/databases.md.
	migration, err := auth.PlanMigration(ctx)
	if err != nil {
		return err
	}
	if err := migration.Apply(ctx); err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", auth)
	mux.Handle("GET /api/greeting", auth.RequireSession(http.HandlerFunc(greeting)))

	server := &http.Server{
		Addr:              cmp.Or(os.Getenv("ADDR"), "localhost:8080"),
		Handler:           auth.CORS(mux), // answers preflight requests of WEB_ORIGIN
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		server.Shutdown(ctx)
	}()
	slog.Info("listening", "address", server.Addr)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func greeting(w http.ResponseWriter, r *http.Request) {
	s, _ := betterauth.SessionFrom(r.Context()) // set by RequireSession
	w.Header().Set("Content-Type", "application/json")
	json.MarshalWrite(w, map[string]string{"message": fmt.Sprintf("Hello %s, this is Go.", s.User.Name)})
}
