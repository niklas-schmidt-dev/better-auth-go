package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json/v2"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type result struct {
	status         int
	stdout, stderr string
}

// better runs the program with an environment of its own.
func better(t *testing.T, databaseURL string, args ...string) *result {
	t.Helper()
	tool := newTool()
	tool.getenv = func(name string) string {
		if name == "DATABASE_URL" {
			return databaseURL
		}
		return ""
	}
	defer func() { tool.close() }()
	var stdout, stderr bytes.Buffer
	app := tool.app()
	app.Name, app.Stdin, app.Stdout, app.Stderr = "better-auth", strings.NewReader(""), &stdout, &stderr
	return &result{app.Run(t.Context(), args), stdout.String(), stderr.String()}
}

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

// emptyDatabase returns the connection string of a new database.
func emptyDatabase(t *testing.T, kind string) string {
	t.Helper()
	if kind == "sqlite" {
		return "sqlite:" + filepath.Join(t.TempDir(), "app.db")
	}
	dsn := os.Getenv("BETTERAUTH_TEST_" + strings.ToUpper(kind))
	if dsn == "" {
		t.Skipf("BETTERAUTH_TEST_%s is not set, see scripts/testdb.sh", strings.ToUpper(kind))
	}
	ctx, name := context.WithoutCancel(t.Context()), "ba_cli_"+strings.ToLower(rand.Text())
	create := func(driver, statement, drop string) {
		pool, err := sql.Open(driver, dsn)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := pool.ExecContext(ctx, drop); err != nil {
				t.Error(err)
			}
			if err := pool.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	if kind == "mysql" {
		config, err := mysqldriver.ParseDSN(dsn)
		if err != nil {
			t.Fatal(err)
		}
		create("mysql", "CREATE DATABASE "+name, "DROP DATABASE "+name)
		return (&url.URL{Scheme: "mysql", User: url.UserPassword(config.User, config.Passwd), Host: config.Addr, Path: name}).String()
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	switch kind {
	case "postgres":
		create("pgx", "CREATE SCHEMA "+name, "DROP SCHEMA "+name+" CASCADE")
		q.Set("search_path", name)
	case "mssql":
		create("sqlserver", "CREATE DATABASE "+name, "ALTER DATABASE "+name+" SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE "+name)
		q.Set("database", name)
	case "mongodb":
		client, err := mongo.Connect(options.Client().ApplyURI(dsn))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := client.Database(name).Drop(ctx); err != nil {
				t.Error(err)
			}
			if err := client.Disconnect(ctx); err != nil {
				t.Error(err)
			}
		})
		u.Path = "/" + name
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// allPlugins leaves out mcp, which is the OAuth provider under another name.
func allPlugins() string {
	names := slices.Sorted(maps.Keys(plugins))
	return strings.Join(slices.DeleteFunc(names, func(name string) bool { return name == "mcp" }), ",")
}

// TestDatabases migrates an empty database of every kind for all plugins.
func TestDatabases(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"sqlite", "postgres", "mysql", "mssql", "mongodb"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			dsn, used := emptyDatabase(t, kind), allPlugins()
			if kind == "mongodb" {
				// The plugin tries a transaction when the server starts. The first
				// statement creates all indexes, and nothing is left to migrate.
				used = strings.Replace(used, "scim,", "", 1)
			}
			with := func(command string, args ...string) *result {
				t.Helper()
				return better(t, dsn, append([]string{command, "--plugins", used}, args...)...)
			}
			if kind != "mongodb" {
				if kind != "sqlite" {
					with("check").want(t, 1, "Database schema mismatch")
				}
				script := with("generate").want(t, 0).stdout
				if written := better(t, "", "generate", "--dialect", kind, "--plugins", used).want(t, 0).stdout; written != script {
					t.Errorf("generate --dialect %s wrote\n%s\nand for an empty database\n%s", kind, written, script)
				}
			}
			with("migrate").want(t, 2, "without --yes")
			with("migrate", "--yes").want(t, 0, "The migration is complete.")
			with("migrate", "--yes").want(t, 0, "The database is up to date.")
			if kind == "mongodb" {
				with("check").want(t, 2, "a mongodb database has no schema to check")
			} else {
				with("check").want(t, 0)
				better(t, dsn, "check").want(t, 0)
			}
			with("create-admin", "--email", "admin@example.com", "--password", "secure-password").want(t, 0, "admin@example.com")
			info := with("info").want(t, 0, "organization")
			if u, err := url.Parse(dsn); err == nil {
				if password, ok := u.User.Password(); ok {
					info.lacks(t, password)
				}
			}
		})
	}
}

// TestPlugins finds plugins with tables that the program does not know.
func TestPlugins(t *testing.T) {
	t.Parallel()
	for name, create := range plugins {
		if id := create().ID(); id != name && name != "mcp" {
			t.Errorf("the plugin %s is called %s", id, name)
		}
		core := better(t, "", "generate", "--dialect", "sqlite").want(t, 0).stdout
		args := []string{"generate", "--dialect", "sqlite", "--plugins", name}
		if needs := map[string]string{"oauth-provider": "jwt", "mcp": "jwt", "ciba": "oauth-provider,jwt"}[name]; needs != "" {
			args[len(args)-1] += "," + needs
			core = better(t, "", "generate", "--dialect", "sqlite", "--plugins", needs).want(t, 0).stdout
		}
		if better(t, "", args...).want(t, 0).stdout == core {
			t.Errorf("the plugin %s does not change the schema", name)
		}
	}
	// These have no tables with their default options.
	without := strings.Fields(`access bearer captcha cimd customsession electron emailotp expo genericoauth haveibeenpwned i18n
		internal lastloginmethod magiclink multisession oauthpopup oauthproxy onetap onetimetoken openapi`)
	for name := range plugins {
		without = append(without, strings.ReplaceAll(name, "-", ""))
	}
	entries, err := os.ReadDir("../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() && !slices.Contains(without, e.Name()) {
			t.Errorf("plugins/%s is new: add it to the map if it has tables, or to this test", e.Name())
		}
	}
}

func TestKindOf(t *testing.T) {
	t.Parallel()
	for dsn, want := range map[string]string{
		"postgres://user@host/app": "postgres", "postgresql://user@host/app": "postgres", "host=db user=app": "postgres", "user=app dbname=app": "postgres",
		"mysql://user@host/app": "mysql", "user:pass@tcp(host:3306)/app": "mysql", "user@unix(/run/mysqld.sock)/app": "mysql",
		"sqlserver://sa@host?database=app": "mssql", "mssql://sa@host?database=app": "mssql",
		"mongodb://host/app": "mongodb", "mongodb+srv://host/app": "mongodb",
		"sqlite:app.db": "sqlite", "sqlite:///var/app": "sqlite", "file:app.db?cache=shared": "sqlite", "./app.db": "sqlite", "/var/lib/app.sqlite3": "sqlite",
		"": "", "app": "", "redis://host": "",
	} {
		if got := kindOf(dsn); got != want {
			t.Errorf("kindOf(%q) = %q, want %q", dsn, got, want)
		}
	}
}

func TestMySQLConfig(t *testing.T) {
	t.Parallel()
	c, err := mysqlConfig("mysql://app:p%40ss%2Fword@db.example.com/auth?tls=skip-verify&timeout=5s", "p@ss/word")
	if err != nil {
		t.Fatal(err)
	}
	if c.User != "app" || c.Passwd != "p@ss/word" || c.Addr != "db.example.com:3306" || c.DBName != "auth" || c.TLSConfig != "skip-verify" || c.Timeout.Seconds() != 5 {
		t.Errorf("config = %+v", c)
	}
	if c, err = mysqlConfig("mysql://root@[::1]:3307/auth", ""); err != nil || c.Addr != "[::1]:3307" {
		t.Errorf("config = %+v, %v", c, err)
	}
	if c, err = mysqlConfig("app:pass@tcp(db:3306)/auth?charset=utf8mb4", ""); err != nil || c.User != "app" || c.DBName != "auth" {
		t.Errorf("config = %+v, %v", c, err)
	}
}

func TestSQLiteFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "it's 100% #1?.db")
	missing := func(step string) {
		t.Helper()
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("%s created %v, %v", step, entries, err)
		}
	}
	dsn := "sqlite://" + strings.ReplaceAll(file, "?", "")
	better(t, dsn, "check").want(t, 2, "there is no database at "+dir)
	better(t, dsn, "create-admin", "--email", "a@example.com", "--password", "password").want(t, 1, "there is no database at")
	missing("check")
	better(t, dsn, "generate").want(t, 0, `create table "user"`)
	missing("generate")
	better(t, dsn, "migrate").want(t, 2)
	better(t, dsn, "migrate", "--yes").want(t, 0)
	better(t, dsn, "check").want(t, 0)
	if _, err := os.Stat(strings.ReplaceAll(file, "?", "")); err != nil {
		t.Error(err)
	}
	for _, dsn := range []string{"sqlite:", "sqlite::memory:", "file:x.db?%zz"} {
		better(t, dsn, "migrate").want(t, 2, "the connection string")
	}
}

// TestPasswordsStayHidden covers what drivers say about connection strings they
// cannot read and servers that refuse the password.
func TestPasswordsStayHidden(t *testing.T) {
	t.Parallel()
	const password = "hunter2-hunter2"
	for name, dsn := range map[string]string{
		"postgres port":   "postgres://app:" + password + "@host:port/app",
		"postgres option": "postgres://app:" + password + "@host/app?sslmode=maybe",
		"postgres words":  "host=db password=" + password + " sslmode=maybe",
		"postgres closed": "postgres://app:" + password + "@127.0.0.1:1/app?connect_timeout=2",
		"mysql port":      "mysql://app:" + password + "@host:port/app",
		"mysql option":    "mysql://app:" + password + "@host/app?timeout=" + password,
		"mysql native":    "app:" + password + "@tcp(host/app",
		"mysql closed":    "mysql://app:" + password + "@127.0.0.1:1/app",
		"mssql port":      "sqlserver://app:" + password + "@host:port?database=app",
		"mssql closed":    "mssql://app:" + password + "@127.0.0.1:1?database=app&dial+timeout=1",
		"mongodb option":  "mongodb://app:" + password + "@host/app?w=-5",
		"mongodb port":    "mongodb://app:" + password + "@host:port/app",
		"mongodb name":    "mongodb://app:" + password + "@host",
		"unknown":         "oracle://app:" + password + "@host/app",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, command := range []string{"check", "info"} {
				r := better(t, dsn, command)
				if r.lacks(t, password); command == "check" && r.want(t, 2, "Error: ").stdout != "" {
					t.Errorf("stdout = %s", r.stdout)
				}
			}
		})
	}
	for _, kind := range []string{"postgres", "mysql", "mssql"} {
		t.Run("refused by "+kind, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(emptyDatabase(t, kind))
			if err != nil {
				t.Fatal(err)
			}
			u.User = url.UserPassword(u.User.Username(), password)
			better(t, u.String(), "check").want(t, 2, "Error: ").lacks(t, password)
		})
	}
}

func TestRefusedConnection(t *testing.T) {
	t.Parallel()
	for _, dsn := range []string{"postgres://127.0.0.1:1/app", "mysql://root@127.0.0.1:1/app", "sqlserver://sa@127.0.0.1:1?database=app"} {
		for _, command := range []string{"generate", "migrate"} {
			better(t, dsn, command).want(t, 1, "Error: ", "refused").lacks(t, "goroutine", ".go:")
		}
	}
}

func TestUsage(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no database":       {[]string{"migrate"}, "pass --database or set DATABASE_URL"},
		"nothing to write":  {[]string{"generate"}, "choose a --dialect"},
		"dialect":           {[]string{"generate", "--dialect", "oracle"}, `unknown dialect "oracle", want one of mssql, mysql, postgres, sqlite`},
		"plugin":            {[]string{"generate", "--dialect", "sqlite", "--plugins", "admin,bearer"}, `the plugin "bearer" is unknown or has no tables`},
		"ids":               {[]string{"generate", "--dialect", "sqlite", "--ids", "ulid"}, `unknown kind of ids "ulid"`},
		"migrate --dialect": {[]string{"migrate", "--dialect", "sqlite"}, "-dialect"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			better(t, "", c.args...).want(t, 2, c.want)
		})
	}
	better(t, "", "generate", "--dialect", "postgres", "--ids", "uuid").want(t, 0, `"id" uuid`)
	better(t, "", "generate", "--dialect", "mysql", "--ids", "serial").want(t, 0, "auto_increment")
	better(t, "", "generate", "--dialect", "sqlite", "--plugins", "admin, username").want(t, 0, "banReason", "displayUsername")
	better(t, "", "secret").want(t, 0, "BETTER_AUTH_SECRET=")
}

func TestInfo(t *testing.T) {
	t.Parallel()
	r := better(t, "", "info", "--json").want(t, 0)
	var info map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &info); err != nil {
		t.Fatal(err)
	}
	if info["server"] != nil || info["error"] != nil || info["system"] == nil {
		t.Errorf("info = %v", info)
	}
	better(t, "", "info", "--plugins", "x").want(t, 2, `the plugin "x" is unknown`)
}
