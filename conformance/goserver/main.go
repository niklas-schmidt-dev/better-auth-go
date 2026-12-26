// Command goserver is the Go server under test. ../README.md describes the
// contract with the runner.
package main

import (
	"context"
	"encoding/json/v2"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
)

func main() {
	list := flag.Bool("list", false, "print the supported configurations and exit")
	config := flag.String("config", "", "name of the configuration")
	port := flag.Int("port", 0, "port on 127.0.0.1")
	database := flag.String("database", "", "postgres:// URL, sqlite:/path, or empty")
	redis := flag.String("redis", "", "redis://host:port/db#prefix, or empty")
	baseURL := flag.String("base-url", "http://localhost:3000", "public origin")
	secret := flag.String("secret", "", "auth secret")
	egress := flag.String("egress", "", "where outgoing requests go")
	flag.Parse()

	if *list {
		b, _ := json.Marshal(slices.Sorted(maps.Keys(configs)))
		fmt.Println(string(b))
		return
	}
	// The standard library also logs here, for example panics of handlers.
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	err := run(*config, *port, options{
		database: *database, redis: *redis, baseURL: *baseURL, secret: *secret, egress: *egress,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "goserver:", err)
		os.Exit(1)
	}
}

type options struct{ database, redis, baseURL, secret, egress string }

func run(name string, port int, opts options) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	configure, ok := configs[name]
	if !ok {
		return fmt.Errorf("unknown configuration %q", name)
	}
	env, closeEnv, err := newEnvironment(ctx, opts)
	if err != nil {
		return err
	}
	defer closeEnv()
	s := &server{configure: configure, env: env}
	if err := s.build(ctx); err != nil {
		return err
	}
	if env.Database != nil {
		m, err := s.auth.Load().PlanMigration(ctx)
		if err != nil {
			return fmt.Errorf("plan migration: %w", err)
		}
		if err := m.Apply(ctx); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
		// The first instance may have looked at the tables before they existed.
		if err := s.build(ctx); err != nil {
			return err
		}
	}

	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	// Not a ServeMux, which would redirect unclean paths.
	hs := &http.Server{Handler: s, IdleTimeout: 2 * time.Minute, ReadHeaderTimeout: 30 * time.Second}
	served := make(chan error, 1)
	go func() { served <- hs.Serve(l) }()
	fmt.Printf("{\"ready\":true,\"port\":%d}\n", l.Addr().(*net.TCPAddr).Port)

	// The parent holds stdin open: its end means nobody is left to stop us.
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); stop() }()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	_ = hs.Close()
	return nil
}

// decodeJSON reads the body of a control request.
func decodeJSON(r *http.Request, v any) error {
	b, err := io.ReadAll(r.Body)
	if err != nil || strings.TrimSpace(string(b)) == "" {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"testError":"cannot encode the result"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func testError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"testError": err.Error()})
}
