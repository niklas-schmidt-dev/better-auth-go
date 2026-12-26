package cli_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// populated is a database from before accounts had the required column "plan".
func populated(t *testing.T) *project {
	t.Helper()
	p := newProject(t, func(c *betterauth.Config) {
		c.Account.Table.Extra = []*db.Column{{Name: "plan", Kind: db.KindString}}
	})
	p.exec(t,
		`CREATE TABLE "user" ("id" text primary key not null, "name" text not null, "email" text not null unique, "emailVerified" integer not null, "image" text, "createdAt" date not null, "updatedAt" date not null)`,
		`CREATE TABLE "account" ("id" text primary key not null, "accountId" text not null, "providerId" text not null, "userId" text not null references "user" ("id") on delete cascade, "createdAt" date not null, "updatedAt" date not null)`,
		`INSERT INTO "user" VALUES ('u1', 'Ada', 'ada@example.com', 1, NULL, '2020-01-01', '2020-01-01')`,
		`INSERT INTO "account" VALUES ('a1', 'g-1', 'google', 'u1', '2020-01-01', '2020-01-01')`,
	)
	return p
}

const refused = `Cannot add required column "plan" to populated table "account"`

// sqliteSchema is a snapshot of the TypeScript command line and the index that only
// this one creates.
func sqliteSchema(t *testing.T) string {
	return read(t, "testdata/sqlite.sql") + "\n" + `create index "account_accountId_idx" on "account" ("accountId");` + "\n"
}

func TestGenerate(t *testing.T) {
	t.Parallel()
	want := sqliteSchema(t)
	p := newProject(t)
	if r := p.run(t, "generate").want(t, 0); r.stdout != want || r.stderr != "" {
		t.Errorf("stdout = %s\nstderr = %s", r.stdout, r.stderr)
	}
	if tables := p.tables(t); len(tables) > 0 {
		t.Errorf("it created %q", tables)
	}
	p.exec(t, want)
	if r := p.run(t, "generate").want(t, 0, "The database is up to date."); r.stdout != "" {
		t.Errorf("stdout = %s", r.stdout)
	}
	if r := p.run(t, "generate", "--empty").want(t, 0); r.stdout != want {
		t.Errorf("for an empty database: %s", r.stdout)
	}
}

func TestGenerateFiles(t *testing.T) {
	t.Parallel()
	want := sqliteSchema(t)
	p, dir := newProject(t), t.TempDir()
	file := filepath.Join(dir, "sql", "auth.sql")
	if r := p.run(t, "generate", "--output", file).want(t, 0, "Wrote "+file); r.stdout != "" {
		t.Errorf("stdout = %s", r.stdout)
	}
	if got := read(t, file); got != want {
		t.Errorf("the file holds %s", got)
	}

	t.Run("directory", func(t *testing.T) {
		dir := t.TempDir()
		p.run(t, "generate", "-o", dir).want(t, 0)
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 {
			t.Fatalf("%v, %v", entries, err)
		}
		if name := entries[0].Name(); !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d\.\d{3}Z\.sql$`).MatchString(name) {
			t.Errorf("the file is called %s", name)
		}
	})
	t.Run("overwrite", func(t *testing.T) {
		reset := func() {
			if err := os.WriteFile(file, []byte("mine"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for name, c := range map[string]struct {
			p      *project
			args   []string
			status int
			want   string
		}{
			"asked":       {p.at("y"), nil, 0, want},
			"declined":    {p.at("n"), nil, 130, "mine"},
			"by default":  {p.at(""), nil, 130, "mine"},
			"no terminal": {p, nil, 2, "mine"},
			"--yes":       {p, []string{"--yes"}, 0, want},
		} {
			reset()
			r := c.p.run(t, append([]string{"generate", "--output", file}, c.args...)...).want(t, c.status)
			if got := read(t, file); got != c.want {
				t.Errorf("%s: the file holds %s", name, got)
			}
			if c.status == 130 && !strings.Contains(r.stderr, "Nothing was written.") {
				t.Errorf("%s: stderr = %s", name, r.stderr)
			}
		}
	})
	t.Run("not writable", func(t *testing.T) {
		p.run(t, "generate", "--output", filepath.Join(file, "x.sql")).want(t, 1, "Error: ")
	})
}

func TestGenerateUnsafe(t *testing.T) {
	t.Parallel()
	p := populated(t)
	file := filepath.Join(t.TempDir(), "migration.sql")
	p.run(t, "generate", "--output", file, "--yes").want(t, 0, "corrupts a database with rows in it", refused)
	script := read(t, file)
	if !strings.HasPrefix(script, "-- ---") || !strings.Contains(script, "DO NOT RUN THIS SCRIPT AS IT IS.") || !strings.Contains(script, "-- "+refused) {
		t.Errorf("the script lacks the warning: %s", script)
	}
	if !strings.Contains(strings.ToLower(script), `alter table "account" add column "plan" text not null`) {
		t.Errorf("the script lacks the statement: %s", script)
	}
	comment, _, _ := strings.Cut(script, "\n\ncreate") // the rest is SQL
	for line := range strings.Lines(comment) {
		if !strings.HasPrefix(line, "--") && !strings.HasPrefix(strings.ToLower(line), "alter") && !strings.HasPrefix(strings.ToLower(line), "create") && strings.TrimSpace(line) != "" {
			t.Errorf("a line of the warning is no comment: %q", line)
		}
	}
	p.exec(t, "DELETE FROM account", script) // is valid SQL, and safe without rows
}

// TestGenerateEmpty needs no connection, here for a pool that nobody created.
func TestGenerateEmpty(t *testing.T) {
	t.Parallel()
	p := newProject(t, func(c *betterauth.Config) { c.Database = writer{c.Database, postgres.New(nil, postgres.Options{})} })
	p.run(t, "generate", "--empty").want(t, 0, `"emailVerified" boolean not null`, `create table "account"`).lacks(t, "integer")
	p.config.Database = nil
	p.run(t, "generate", "--empty").want(t, 1, "a memory database has no statements for a schema")
}

type writer struct {
	db.Opener
	w db.SchemaWriter
}

func (w writer) CreateStatements(o db.OpenOptions) ([]string, error) { return w.w.CreateStatements(o) }

// TestUnsupportedColumn is about a column whose kind was forgotten. An unknown one
// does not compile.
func TestUnsupportedColumn(t *testing.T) {
	t.Parallel()
	p := newProject(t, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{{Name: "is_subscribed"}}
	})
	p.run(t, "generate").want(t, 1, "table user has a column without a name or kind").lacks(t, "create table")
}

func TestMigrate(t *testing.T) {
	t.Parallel()
	for name, plugins := range map[string]func() []betterauth.Plugin{
		"core": func() []betterauth.Plugin { return nil },
		"plugins": func() []betterauth.Plugin {
			return []betterauth.Plugin{twofactor.New(twofactor.Config{}), username.New(username.Config{})}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProject(t)
			p.plugins = plugins
			p.run(t, "migrate", "-y").want(t, 0, `create table "user"`, "The migration is complete.")
			auth := p.auth(t)
			signUp, err := auth.API.SignUpEmail.Call(t.Context(), betterauth.SignUpEmailInput{Name: "Ada", Email: "ada@example.com", Password: "a-good-password"})
			if err != nil {
				t.Fatal(err)
			}
			if signUp.User == nil || signUp.User.Email != "ada@example.com" {
				t.Errorf("signed up %+v", signUp.User)
			}
			if got := slices.Contains(p.tables(t), "twoFactor"); got != (name == "plugins") {
				t.Errorf("table of the plugin: %v", got)
			}
			p.run(t, "migrate").want(t, 0, "The database is up to date.").lacks(t, "statement")
		})
	}
}

// indexed adds a table, and a unique index later.
type indexed struct{ indexes []db.Index }

func (*indexed) ID() string { return "directory" }
func (p *indexed) Register(reg *betterauth.Registry) error {
	reg.Tables(&db.Table{Key: "directoryUser", Columns: []*db.Column{{Name: "connectionId", Kind: db.KindString}, {Name: "externalId", Kind: db.KindString}}, Indexes: p.indexes})
	return nil
}

func TestMigrateIndex(t *testing.T) {
	t.Parallel()
	plugin := &indexed{}
	p := newProject(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{plugin} })
	p.migrate(t)
	plugin.indexes = []db.Index{{Columns: []string{"connectionId", "externalId"}, Unique: true}}
	p.run(t, "migrate", "--yes").want(t, 0, "The migration runs 1 statement:", "create unique index", "The migration is complete.")
	const insert = `INSERT INTO directoryUser (id, connectionId, externalId) VALUES (?, 'okta', 'employee-1')`
	if _, err := p.db.ExecContext(t.Context(), insert, "du1"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.ExecContext(t.Context(), insert, "du2"); err == nil {
		t.Error("the index does not exist")
	}
}

func TestMigrateDeclined(t *testing.T) {
	t.Parallel()
	for _, answer := range []string{"n", "", "maybe"} {
		p := newProject(t).at(answer)
		p.run(t, "migrate").want(t, 130, "Nothing ran.").lacks(t, "Error")
		if tables := p.tables(t); len(tables) > 0 {
			t.Errorf("answer %q created %q", answer, tables)
		}
	}
	p := newProject(t).at("yes")
	p.run(t, "migrate").want(t, 0, "The migration is complete.")
	p = newProject(t).at()
	p.input = strings.NewReader("") // the terminal is gone
	p.run(t, "migrate").want(t, 2, "without --yes")
}

func TestMigrateUnsafe(t *testing.T) {
	t.Parallel()
	p := populated(t)
	before := p.tables(t)
	p.run(t, "migrate", "--yes").want(t, 1, "The migration was refused, and nothing ran.", refused).lacks(t, "goroutine", ".go:")
	if after := p.tables(t); !slices.Equal(before, after) {
		t.Errorf("tables are %q now", after)
	}
}

func TestMigrateProblems(t *testing.T) {
	t.Parallel()
	p := newProject(t)
	p.migrate(t)
	p.exec(t, `DROP TABLE verification`, `CREATE TABLE verification (id text primary key not null, identifier text not null, value text not null, expiresAt date not null, createdAt date not null, updatedAt date not null, legacy text not null)`)
	p.run(t, "migrate", "--yes").want(t, 1, "1 column the server cannot write to", "legacy", "Nothing ran.")
	p.run(t, "generate").want(t, 0, "legacy")
}

func TestMigrateFails(t *testing.T) {
	t.Parallel()
	p := newProject(t)
	p.exec(t, `CREATE VIEW account AS SELECT 1 AS x`)
	p.run(t, "migrate", "--yes").want(t, 1, "Error: ").lacks(t, "The migration is complete.", "goroutine")
	if tables := p.tables(t); len(tables) > 0 {
		t.Errorf("half of it stayed: %q", tables)
	}
}

func TestMemory(t *testing.T) {
	t.Parallel()
	p := newProject(t, func(c *betterauth.Config) { c.Database = nil })
	for command, status := range map[string]int{"generate": 1, "migrate": 1, "check": 2} {
		p.run(t, command).want(t, status, "the server has no database and keeps its data in memory")
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	p := newProject(t)
	p.run(t, "check").want(t, 1, "Database schema mismatch", "user")
	p.migrate(t)
	for _, args := range [][]string{{"check"}, {"check", "schema"}} {
		if r := p.run(t, args...).want(t, 0); r.stdout != "The database fits the configuration.\n" || r.stderr != "" {
			t.Errorf("%q printed %q and %q", args, r.stdout, r.stderr)
		}
	}
	p.exec(t, `ALTER TABLE user DROP COLUMN image`)
	for _, skip := range []bool{false, true} {
		p.config.Advanced.DisableSchemaCheck = skip
		for _, args := range [][]string{{"check"}, {"check", "schema"}} {
			p.run(t, args...).want(t, 1, "Database schema mismatch", "user.image").lacks(t, "fits")
		}
	}
}

// failing is a database whose schema cannot be read.
type failing struct {
	db.Opener
	unchecked bool
}

func (f failing) Open(ctx context.Context, o db.OpenOptions) (db.Driver, error) {
	d, err := f.Opener.Open(ctx, o)
	if err != nil || f.unchecked {
		return struct{ db.Driver }{d}, err
	}
	return failingDriver{d}, nil
}

type failingDriver struct{ db.Driver }

func (failingDriver) CheckSchema(context.Context) ([]db.SchemaFinding, error) {
	return nil, errors.New("connection refused")
}

func TestCheckCannotRun(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		unchecked bool
		want      string
	}{
		"fails":       {false, "Error: the database could not be checked: connection refused\n"},
		"unsupported": {true, "a sqlite database has no schema to check"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProject(t, func(cfg *betterauth.Config) { cfg.Database = failing{cfg.Database, c.unchecked} })
			p.run(t, "check").want(t, 2, c.want).lacks(t, "fits", secret)
		})
	}
}
