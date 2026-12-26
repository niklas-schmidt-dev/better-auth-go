package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/manifest"
	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/upstream"
)

var errSkipped = errors.New("not extracted")

// GitHub rejects issue bodies above 65536 characters.
const maxLength = 60_000

// branches are those that follow a channel.
var branches = map[string]string{"stable": "main", "beta": "beta"}

type report struct {
	channel, from, to string
	manifest          []manifest.Change
	manifestErr       error
	dependencies      []dependency
	files             []file
	tests             *testChanges
	// packages are the Go packages with the tests of a module.
	packages map[string][]string
	scope    []upstream.Area
	// noBranch is set if no branch follows the channel.
	noBranch bool
}

// title identifies the issue of a version, so it must stay the same.
func (r *report) title() string {
	return fmt.Sprintf("Upstream %s: Better Auth %s", r.channel, r.to)
}

func (r *report) markdown() string {
	var b strings.Builder
	r.summary(&b)
	r.steps(&b)

	b.WriteString("\n## Manifest\n\nEndpoints, inputs, error codes, columns, cookies and limits of the published packages.\n\n")
	if r.manifestErr != nil {
		fmt.Fprintf(&b, "No comparison: %v.\n", r.manifestErr)
	} else {
		manifest.WriteMarkdown(&b, r.manifest)
	}

	b.WriteString("\n## Dependencies\n\n")
	if len(r.dependencies) == 0 {
		b.WriteString("No changes.\n")
	}
	for _, d := range r.dependencies {
		fmt.Fprintf(&b, "- `%s`: %s → %s", d.name, orNone(d.from), orNone(d.to))
		if d.name == "better-call" { // the router, and with it cookies and errors
			fmt.Fprintf(&b, ", part of the specification: [changes](https://github.com/better-auth/better-call/compare/v%s...v%s)", d.from, d.to)
		}
		b.WriteByte('\n')
	}

	b.WriteString("\n## Source files\n\n")
	if len(r.files) == 0 {
		b.WriteString("No changes.\n")
	} else {
		b.WriteString("The Go packages are those whose tests the ledger names for the module.\n\n")
		b.WriteString("| Module | Files | Lines | Go packages |\n|---|---|--:|---|\n")
		for i := 0; i < len(r.files); {
			module := r.files[i].module()
			var names []string
			plus, minus := 0, 0
			goPackages := r.goPackages(module)
			if r.excluded("packages/" + r.files[i].name) {
				goPackages = "left out in scope.json"
			}
			for ; i < len(r.files) && r.files[i].module() == module; i++ {
				f := r.files[i]
				_, name, _ := strings.Cut(f.name, "/src/")
				names = append(names, "`"+name+"`")
				plus, minus = plus+f.added, minus+f.removed
			}
			fmt.Fprintf(&b, "| %s | %s | +%d -%d | %s |\n", module, limit(names, 12), plus, minus, goPackages)
		}
	}

	r.cases(&b, "New test cases without a ledger entry", "Each one needs an entry in `parity/ledger`.",
		func(c *caseChange) bool { return c.kind == added && c.record == nil && !c.excluded })
	r.cases(&b, "Changed test cases", "The Go tests behind the arrows passed for the old version. Check whether they still say the same.",
		func(c *caseChange) bool { return c.kind == changed && !c.excluded })
	if len(r.tests.setups) > 0 {
		b.WriteString("\n## Test files with changes outside of the cases\n\n")
		for _, name := range r.tests.setups {
			fmt.Fprintf(&b, "- `%s`\n", name)
		}
	}
	r.cases(&b, "Removed test cases with a ledger entry", "Remove their entries, and the Go tests if the behavior is gone.",
		func(c *caseChange) bool { return c.kind == removed && c.record != nil })
	return b.String()
}

func (r *report) summary(b *strings.Builder) {
	var news, unknown, different, gone, excluded int
	for i := range r.tests.cases {
		switch c := &r.tests.cases[i]; {
		case c.excluded:
			excluded++
		case c.kind == changed:
			different++
		case c.kind == removed:
			gone++
		default:
			news++
			if c.record == nil {
				unknown++
			}
		}
	}
	branch := branches[r.channel]
	if r.noBranch {
		branch = "main"
	}
	fmt.Fprintf(b, "Better Auth %s is out on the %s channel. The branch `%s` knows %s.\n\n", r.to, r.channel, branch, r.from)
	fmt.Fprintf(b, "- [Release notes](%s/releases/tag/v%s), [all changes](%s/compare/v%s...v%s)\n", upstream.Repository, r.to, upstream.Repository, r.from, r.to)
	fmt.Fprintf(b, "- %d changes in the manifest, %d changed dependencies, %d changed source files\n", len(r.manifest), len(r.dependencies), len(r.files))
	fmt.Fprintf(b, "- %d new test cases, %d of them without a ledger entry, %d changed and %d removed\n", news, unknown, different, gone)
	if excluded > 0 {
		fmt.Fprintf(b, "- %d more in parts that `parity/scope.json` leaves out\n", excluded)
	}
}

// steps come first, because a long report is cut at the end.
func (r *report) steps(b *strings.Builder) {
	module := "<module>"
	if len(r.files) > 0 {
		module = r.files[0].module()
	}
	branch := branches[r.channel]
	fmt.Fprintf(b, "\n## What to do\n\n[docs/upstream-updates.md](../blob/main/docs/upstream-updates.md) explains the steps. In short:\n\n```sh\n")
	line := func(command, comment string) {
		if comment != "" {
			command = fmt.Sprintf("%-47s # %s", command, comment)
		}
		b.WriteString(command + "\n")
	}
	if r.noBranch {
		line("git switch --create "+branch+" main", "nothing follows this channel yet")
		line("node upstream/update.mjs --track "+r.channel, "")
	} else {
		line("git switch --create upstream-"+r.to+" "+branch, "")
	}
	line("node upstream/update.mjs "+r.channel+" "+r.to, "versions.json, the pinned packages, the manifests")
	line("go test ./parity", "what the manifest has and Go does not")
	line("go run ./tools/parity", "entries of cases that are gone")
	line("go run ./tools/parity -missing all", "cases without an entry")
	line(`eval "$(scripts/testdb.sh env)"; cd conformance`, "scripts/testdb.sh up starts the databases")
	line("pnpm self", "scenarios that no longer describe upstream")
	line("pnpm conformance", "differences between upstream and Go")
	fmt.Fprintf(b, "```\n\nThis prints the source and test changes of one module of the table below:\n\n```sh\n")
	fmt.Fprintf(b, "go run ./tools/upstreamwatch -from %s -to %s -diff %s\n```\n\n", r.from, r.to, module)
	b.WriteString("Not every change of behavior has a test upstream, so read the source changes as well.\n")
}

func (r *report) excluded(file string) bool {
	return slices.ContainsFunc(r.scope, func(a upstream.Area) bool { return a.Contains(file) })
}

func (r *report) goPackages(module string) string {
	names := slices.Clone(r.packages[module])
	for i, name := range names {
		if name == "." {
			name = "(root)"
		}
		names[i] = "`" + name + "`"
	}
	return limit(names, 4)
}

func (r *report) cases(b *strings.Builder, heading, text string, include func(*caseChange) bool) {
	fmt.Fprintf(b, "\n## %s\n\n", heading)
	name := ""
	for i := range r.tests.cases {
		c := &r.tests.cases[i]
		if !include(c) {
			continue
		}
		if c.File != name {
			if name == "" {
				b.WriteString(text + "\n")
			}
			name = c.File
			fmt.Fprintf(b, "\n`%s`\n\n", name)
		}
		fmt.Fprintf(b, "- %s", escape(c.Full()))
		if c.record != nil && c.record.Skip != "" {
			fmt.Fprintf(b, " → skipped, %s", escape(c.record.Skip))
		} else if c.record != nil {
			tests := make([]string, len(c.record.Go))
			for i, test := range c.record.Go {
				tests[i] = "`" + test + "`"
			}
			b.WriteString(" → " + strings.Join(tests, ", "))
		}
		b.WriteByte('\n')
	}
	if name == "" {
		b.WriteString("None.\n")
	}
}

func limit(names []string, n int) string {
	if len(names) > n {
		names = append(slices.Clone(names[:n]), fmt.Sprintf("and %d more", len(names)-n))
	}
	return strings.Join(names, ", ")
}

func orNone(version string) string {
	if version == "" {
		return "none"
	}
	return "`" + version + "`"
}

// escape keeps test titles from becoming markup or mentions.
func escape(title string) string {
	return "`" + strings.ReplaceAll(strings.Join(strings.Fields(title), " "), "`", "'") + "`"
}

func truncate(body string) string {
	if len(body) <= maxLength {
		return body
	}
	cut := strings.LastIndexByte(body[:maxLength], '\n')
	return body[:cut] + "\n\nThe report is longer than an issue can be. `go run ./tools/upstreamwatch` prints all of it.\n"
}
