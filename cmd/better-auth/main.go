// Command better-auth manages the database of an auth server without the code of
// the application: it knows the core tables and those of plugins with their
// default options.
//
//	better-auth secret
//	better-auth migrate --database "$DATABASE_URL" --plugins admin,organization
//	better-auth generate --dialect postgres --plugins passkey > schema.sql
//
// A server that renames tables, adds columns or sets options of plugins that
// change the schema needs a command of its own, which is one line with package
// cli.
package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/cli"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func main() { newTool().app().Main() }

// tool holds the flags.
type tool struct {
	command  *flag.FlagSet
	database string
	dialect  string
	plugins  string
	ids      string

	getenv func(string) string
	// close releases the pool. The process ends without it.
	close func()
}

func newTool() *tool { return &tool{getenv: os.Getenv, close: func() {}} }

func (t *tool) app() *cli.App { return &cli.App{Open: t.open, Flags: t.flags} }

var idModes = map[string]db.IDs{"random": db.RandomIDs, "uuid": db.UUIDs, "serial": db.SerialIDs}

func (t *tool) flags(flags *flag.FlagSet) {
	t.command = flags
	flags.StringVar(&t.database, "database", "", "`URL` or connection string of the database, DATABASE_URL by default")
	flags.StringVar(&t.plugins, "plugins", "", "comma-separated `ids` of plugins: "+list(maps.Keys(plugins)))
	flags.StringVar(&t.ids, "ids", "random", "the `kind` of ids the server creates: "+list(maps.Keys(idModes)))
	if flags.Name() == "generate" {
		flags.StringVar(&t.dialect, "dialect", "", "write for an empty database of this `kind` instead of --database: "+list(maps.Keys(dialects)))
	}
}

func list(names func(func(string) bool)) string { return strings.Join(slices.Sorted(names), ", ") }

// open creates a server with the core tables and the chosen plugins.
func (t *tool) open(ctx context.Context) (*betterauth.Auth, error) {
	c := betterauth.Config{
		Secret: rand.Text() + rand.Text(), // signs nothing that lasts
		// Links are never sent, and a missing URL would only cause a warning.
		BaseURL: "http://localhost",
		Logger:  slog.New(slog.DiscardHandler),
	}
	var ok bool
	if c.Advanced.IDs, ok = idModes[t.ids]; !ok {
		return nil, cli.Usagef("unknown kind of ids %q, want one of %s", t.ids, list(maps.Keys(idModes)))
	}
	names := strings.FieldsFunc(t.plugins, func(r rune) bool { return r == ',' || r == ' ' })
	if t.command.Name() == "create-admin" && !slices.Contains(names, "admin") {
		names = append(names, "admin")
	}
	for _, name := range names {
		create, ok := plugins[name]
		if !ok {
			return nil, cli.Usagef("the plugin %q is unknown or has no tables, want some of %s", name, list(maps.Keys(plugins)))
		}
		c.Plugins = append(c.Plugins, create())
	}
	var err error
	if c.Database, err = t.opener(); c.Database == nil {
		return nil, err
	}
	return betterauth.New(ctx, c)
}

func (t *tool) opener() (db.Opener, error) {
	if t.dialect != "" {
		writer, ok := dialects[t.dialect]
		if !ok {
			return nil, cli.Usagef("unknown dialect %q, want one of %s", t.dialect, list(maps.Keys(dialects)))
		}
		return disconnected{memory.New(), writer()}, t.command.Set("empty", "true")
	}
	dsn := cmp.Or(t.database, t.getenv("DATABASE_URL"))
	if dsn == "" {
		switch t.command.Name() {
		case "info":
			return nil, nil
		case "generate":
			return nil, cli.Usagef("pass --database, set DATABASE_URL, or choose a --dialect")
		}
		return nil, cli.Usagef("pass --database or set DATABASE_URL")
	}
	opener, closePool, err := connect(dsn, t.command.Name())
	if err != nil {
		return nil, err
	}
	t.close = closePool
	return opener, nil
}

// disconnected writes statements for a database there is no connection to.
type disconnected struct {
	db.Opener
	writer db.SchemaWriter
}

func (d disconnected) CreateStatements(o db.OpenOptions) ([]string, error) {
	return d.writer.CreateStatements(o)
}

// hide removes a connection string and its password from an error, since drivers
// repeat what they cannot parse.
func hide(err error, dsn, password string) error {
	text := strings.ReplaceAll(err.Error(), dsn, "[hidden]")
	if password != "" {
		text = strings.ReplaceAll(text, password, "[hidden]")
	}
	if text == err.Error() {
		return err
	}
	return errors.New(text)
}
