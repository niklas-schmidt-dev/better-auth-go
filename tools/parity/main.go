// Command parity compares the ledger of upstream test cases with the upstream
// repository and with the Go tests it names.
//
//	go run ./tools/parity                      # check, print and update parity/REPORT.md
//	go run ./tools/parity -missing plugins/jwt # list cases without an entry
//	go test -json ./... > /tmp/tests.json; go run ./tools/parity -results /tmp/tests.json
//
// It exits with status 1 when an entry names something that does not exist.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/upstream"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ok, err := run(ctx, os.Args[1:], os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "parity:", err)
		os.Exit(2)
	}
	if !ok {
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) (ok bool, err error) {
	flags := flag.NewFlagSet("parity", flag.ExitOnError)
	dir := flags.String("upstream", os.Getenv("UPSTREAM_DIR"), "upstream `checkout`; default $UPSTREAM_DIR, else a cached clone of -version")
	version := flags.String("version", "track", "upstream `version`, or stable, beta, track")
	var results []string
	flags.Func("results", "output `file` of go test -json, may be repeated; the tests of all entries must have passed in it", func(name string) error {
		results = append(results, name)
		return nil
	})
	report := flags.String("report", "parity/REPORT.md", "Markdown `file` to write, empty for none")
	missing := flags.String("missing", "", "list the cases without an entry whose module or file contains `text`, \"all\" for every one")
	complete := flags.Bool("complete", false, "also fail when cases have no entry or are not implemented")
	flags.Parse(args)

	root, err := upstream.Root()
	if err != nil {
		return false, err
	}
	versions, err := upstream.LoadVersions(root)
	if err != nil {
		return false, err
	}
	resolved := versions.Resolve(*version)
	if *dir == "" {
		if *dir, err = upstream.Checkout(ctx, resolved); err != nil {
			return false, err
		}
	}
	cases, err := upstream.Cases(*dir)
	if err != nil {
		return false, err
	}
	if len(cases) == 0 {
		return false, fmt.Errorf("%s contains no test cases", *dir)
	}
	scope, err := loadScope(filepath.Join(root, "parity", "scope.json"))
	if err != nil {
		return false, err
	}
	entries, problems, err := loadLedger(filepath.Join(root, "parity", "ledger"))
	if err != nil {
		return false, err
	}

	l := newLedger(cases, scope)
	problems = append(problems, l.assign(entries)...)
	if *missing != "" {
		l.printMissing(out, *missing)
		return true, nil
	}
	tests, err := findTests(ctx, root, l.packages(), results)
	if err != nil {
		return false, err
	}
	problems = append(problems, l.verify(tests)...)

	table := l.table()
	table.text(out)
	if *report != "" {
		var b strings.Builder
		table.markdown(&b, resolved)
		if err := os.WriteFile(filepath.Join(root, *report), []byte(b.String()), 0o644); err != nil {
			return false, err
		}
	}
	if len(problems) > 0 {
		fmt.Fprintf(out, "\n%d problems:\n", len(problems))
		for _, p := range problems {
			fmt.Fprintln(out, " ", p)
		}
		return false, nil
	}
	total := table.total()
	return !*complete || total.missing+total.notImplemented == 0, nil
}
