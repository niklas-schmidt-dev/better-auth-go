package cli_test

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/cli"
)

const secret = "a-secret-that-is-long-enough-for-the-command-line"

// project is an application with a database file.
type project struct {
	db     *sql.DB
	config betterauth.Config
	// plugins returns those of one server.
	plugins func() []betterauth.Plugin

	// Without a terminal and variables by default.
	terminal []string // of stdin, stdout and stderr
	env      map[string]string
	input    io.Reader
}

func newProject(t *testing.T, change ...func(*betterauth.Config)) *project {
	t.Helper()
	pool, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "app.db")+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pool.Close(); err != nil {
			t.Error(err)
		}
	})
	p := &project{db: pool, env: map[string]string{}, config: betterauth.Config{
		BaseURL: "http://localhost:3000", Secret: secret, Database: sqlite.New(pool, sqlite.Options{}), Logger: slog.New(slog.DiscardHandler),
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
	}}
	for _, f := range change {
		f(&p.config)
	}
	if len(p.config.Plugins) > 0 { // a plugin value belongs to one server
		p.plugins = func() []betterauth.Plugin {
			c := p.config
			c.Plugins = nil
			for _, f := range change {
				f(&c)
			}
			return c.Plugins
		}
	}
	return p
}

func (p *project) open(ctx context.Context) (*betterauth.Auth, error) {
	c := p.config
	if p.plugins != nil {
		c.Plugins = p.plugins()
	}
	return betterauth.New(ctx, c)
}

func (p *project) auth(t *testing.T) *betterauth.Auth {
	t.Helper()
	auth, err := p.open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return auth
}

func (p *project) exec(t *testing.T, statements ...string) {
	t.Helper()
	for _, s := range statements {
		if _, err := p.db.ExecContext(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
}

// tables lists the tables of the database.
func (p *project) tables(t *testing.T) (names []string) {
	t.Helper()
	rows, err := p.db.QueryContext(t.Context(), "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	return names
}

func (p *project) migrate(t *testing.T) {
	t.Helper()
	p.run(t, "migrate", "--yes").want(t, 0)
}

// at answers questions from a terminal.
func (p *project) at(answers ...string) *project {
	c := *p
	c.terminal, c.input = []string{"stdin", "stdout", "stderr"}, strings.NewReader(strings.Join(answers, "\n")+"\n")
	return &c
}

// result is what a run printed.
type result struct {
	status         int
	stdout, stderr string
}

func (p *project) run(t *testing.T, args ...string) *result {
	t.Helper()
	return p.runContext(t.Context(), args...)
}

func (p *project) runContext(ctx context.Context, args ...string) *result {
	return run(ctx, &cli.App{Open: p.open}, p, args...)
}

func run(ctx context.Context, app *cli.App, p *project, args ...string) *result {
	var stdout, stderr bytes.Buffer
	input := p.input
	if input == nil {
		input = strings.NewReader("")
	}
	app.Name, app.Stdin, app.Stdout, app.Stderr = "auth", input, &stdout, &stderr
	app.Fake(func(stream any) bool {
		name := map[any]string{any(input): "stdin", any(&stdout): "stdout", any(&stderr): "stderr"}[stream]
		return slices.Contains(p.terminal, name)
	}, func(name string) string { return p.env[name] })
	status := app.Run(ctx, args)
	return &result{status, stdout.String(), stderr.String()}
}

// want checks the exit status and that the output contains all the texts.
func (r *result) want(t *testing.T, status int, texts ...string) *result {
	t.Helper()
	if r.status != status {
		t.Errorf("exit status %d, want %d\nstdout: %s\nstderr: %s", r.status, status, r.stdout, r.stderr)
	}
	for _, text := range texts {
		if !strings.Contains(r.stdout+r.stderr, text) {
			t.Errorf("output lacks %q\nstdout: %s\nstderr: %s", text, r.stdout, r.stderr)
		}
	}
	return r
}

func (r *result) lacks(t *testing.T, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if strings.Contains(r.stdout+r.stderr, text) {
			t.Errorf("output contains %q\nstdout: %s\nstderr: %s", text, r.stdout, r.stderr)
		}
	}
}
