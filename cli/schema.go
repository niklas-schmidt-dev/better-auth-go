package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

const yesUsage = "do not ask for confirmation"

func yesFlag(flags *flag.FlagSet) *bool {
	yes := flags.Bool("yes", false, yesUsage)
	flags.BoolVar(yes, "y", false, yesUsage)
	return yes
}

var generateCommand = command{
	name: "generate", summary: "Write the SQL the database needs, without running it", server: true,
	about:   "Write the statements that bring the database up to date with the configuration and\nits plugins, without running them. With --empty it does not look at the database and\nwrites everything an empty one needs.",
	example: "generate > migration.sql\ngenerate --output migrations/\ngenerate --empty > schema.sql",
	setup: func(flags *flag.FlagSet) func(context.Context, *run) error {
		const outputUsage = "write to this `file`, or to a new one in this directory, instead of standard output"
		output := flags.String("output", "", outputUsage)
		flags.StringVar(output, "o", "", outputUsage)
		empty := flags.Bool("empty", false, "write for an empty database, without a connection")
		yes := yesFlag(flags)
		return func(ctx context.Context, r *run) error {
			if err := r.noArguments(); err != nil {
				return err
			}
			return r.withServer(ctx, func(auth *betterauth.Auth) error { return r.generate(ctx, auth, *empty, *output, *yes) })
		}
	},
}

func (r *run) generate(ctx context.Context, auth *betterauth.Auth, empty bool, output string, yes bool) error {
	plan := &db.Migration{}
	var err error
	if empty {
		plan.Statements, err = createStatements(auth)
	} else {
		plan, err = planMigration(ctx, auth)
	}
	if err != nil {
		return err
	}
	r.reportProblems(plan)
	if len(plan.Unsafe) > 0 {
		r.warnf("%s a database with rows in it:", count(len(plan.Unsafe), "of these changes corrupts", "of these changes corrupt"))
		r.list(plan.Unsafe)
		r.warnf("The script starts with the same warning. Fix the columns before you run it.")
	}
	if len(plan.Statements) == 0 {
		r.successf("The database is up to date.")
		return nil
	}
	script := banner(plan.Unsafe) + strings.Join(plan.Statements, ";\n\n") + ";\n"
	if output == "" || output == "-" {
		_, err := fmt.Fprint(r.Stdout, script)
		return err
	}
	return r.write(ctx, output, script, yes)
}

func createStatements(auth *betterauth.Auth) ([]string, error) {
	c := auth.Config()
	w, ok := c.Database.(db.SchemaWriter)
	if !ok {
		return nil, fmt.Errorf("a %s database has no statements for a schema", auth.DB().Driver().Name())
	}
	return w.CreateStatements(db.OpenOptions{Schema: auth.Schema(), IDs: c.Advanced.IDs, Logger: auth.Logger()})
}

func planMigration(ctx context.Context, auth *betterauth.Auth) (*db.Migration, error) {
	if err := needDatabase(auth); err != nil {
		return nil, err
	}
	return auth.PlanMigration(ctx)
}

// needDatabase fails for a server that would forget what a command does.
func needDatabase(auth *betterauth.Auth) error {
	if auth.DB().Driver().Name() == "memory" {
		return errors.New("the server has no database and keeps its data in memory")
	}
	return nil
}

// banner is a comment that keeps people from running a script without reading it.
func banner(unsafe []string) string {
	if len(unsafe) == 0 {
		return ""
	}
	rule := "-- " + strings.Repeat("-", 77)
	lines := []string{rule, "-- DO NOT RUN THIS SCRIPT AS IT IS.", "-- Applying it to a populated database corrupts the rows it touches:"}
	for _, change := range unsafe {
		lines = append(lines, "--", "-- "+strings.ReplaceAll(change, "\n", "\n-- "))
	}
	return strings.Join(append(lines, rule, ""), "\n")
}

// write stores a script. An existing file is replaced after a question.
func (r *run) write(ctx context.Context, path, script string, yes bool) error {
	info, err := os.Stat(path)
	switch {
	case err == nil && info.IsDir():
		path = filepath.Join(path, strings.ReplaceAll(time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), ":", "-")+".sql")
	case err == nil && !yes:
		if err := r.confirm(ctx, path+" exists. Overwrite it?", "overwrite "+path); err != nil {
			return declined(r, err, "Nothing was written.")
		}
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(script), 0o644); err != nil {
		return err
	}
	r.successf("Wrote %s", path)
	return nil
}

// declined says what a no has caused.
func declined(r *run, err error, consequence string) error {
	if errors.Is(err, errCanceled) {
		r.notef("%s", consequence)
	}
	return err
}

var migrateCommand = command{
	name: "migrate", summary: "Bring the database up to date", server: true,
	about:   "Show the statements that bring the database up to date with the configuration and\nits plugins, and run them after a confirmation. Changes that existing rows would\nnot survive are refused.",
	example: "migrate\nmigrate --yes",
	setup: func(flags *flag.FlagSet) func(context.Context, *run) error {
		yes := yesFlag(flags)
		return func(ctx context.Context, r *run) error {
			if err := r.noArguments(); err != nil {
				return err
			}
			return r.withServer(ctx, func(auth *betterauth.Auth) error { return r.migrate(ctx, auth, *yes) })
		}
	},
}

func (r *run) migrate(ctx context.Context, auth *betterauth.Auth, yes bool) error {
	plan, err := planMigration(ctx, auth)
	if err != nil {
		return err
	}
	if len(plan.Unsafe) > 0 {
		r.errorf("The migration was refused, and nothing ran.")
		r.list(plan.Unsafe)
		r.notef("Run %q to read the statements.", r.Name+" generate")
		return reported(statusFailed)
	}
	if r.reportProblems(plan) {
		r.notef("Nothing ran.")
		return reported(statusFailed)
	}
	if len(plan.Statements) == 0 {
		fmt.Fprintln(r.Stdout, "The database is up to date.")
		return nil
	}
	fmt.Fprintf(r.Stdout, "The migration runs %s:\n\n%s;\n\n", count(len(plan.Statements), "statement", "statements"), strings.Join(plan.Statements, ";\n"))
	if !yes {
		if err := r.confirm(ctx, "Run it?", "run the migration"); err != nil {
			return declined(r, err, "Nothing ran.")
		}
	}
	if err := plan.Apply(ctx); err != nil {
		return err
	}
	fmt.Fprintln(r.Stdout, "The migration is complete.")
	return nil
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// reportProblems shows drift that no migration repairs and reports whether there
// is any.
func (r *run) reportProblems(plan *db.Migration) bool {
	if len(plan.Problems) == 0 {
		return false
	}
	r.errorf("The database has %s the server cannot write to. No migration fixes this.", count(len(plan.Problems), "column", "columns"))
	r.list(plan.Problems)
	return true
}

func (r *run) list(lines []string) {
	for _, line := range lines {
		fmt.Fprintln(r.Stderr, "  - "+line)
	}
}

var checkCommand = command{
	name: "check", summary: "Check that the database fits the configuration", server: true,
	about:   "Check that the database can hold what the server and its plugins write. The exit\nstatus is 1 if it cannot and 2 if that is not known, so that a deployment can stop.",
	example: "check",
	setup: func(*flag.FlagSet) func(context.Context, *run) error {
		return func(ctx context.Context, r *run) error {
			// "check schema" works too, as it does with the command line of Better Auth.
			if len(r.args) > 0 && r.args[0] == "schema" {
				r.args = r.args[1:]
			}
			if err := r.noArguments(); err != nil {
				return err
			}
			unknown := func(err error) error {
				if f, ok := errors.AsType[*failure](err); ok {
					return f
				}
				return &failure{statusUsage, fmt.Errorf("the database could not be checked: %w", err)}
			}
			err := r.withServer(ctx, func(auth *betterauth.Auth) error { return r.check(ctx, auth) })
			if mismatch, ok := errors.AsType[*db.SchemaMismatchError](err); ok {
				return mismatch
			}
			if err != nil {
				return unknown(err)
			}
			return nil
		}
	},
}

func (r *run) check(ctx context.Context, auth *betterauth.Auth) error {
	if err := needDatabase(auth); err != nil {
		return err
	}
	driver := auth.DB().Driver()
	checker, ok := driver.(db.SchemaChecker)
	if !ok {
		return fmt.Errorf("a %s database has no schema to check", driver.Name())
	}
	findings, err := checker.CheckSchema(ctx)
	if err != nil {
		return err
	}
	if len(findings) > 0 {
		return &db.SchemaMismatchError{Findings: findings}
	}
	fmt.Fprintln(r.Stdout, "The database fits the configuration.")
	return nil
}
