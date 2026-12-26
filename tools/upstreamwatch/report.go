package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/manifest"
	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/upstream"
)

var errSkipped = errors.New("not extracted")

// GitHub rejects issue bodies above 65536 characters.
const maxLength = 60_000

type report struct {
	channel, from, to string
	manifest          []manifest.Change
	manifestErr       error
	files             []file
	tests             []caseChange
}

// title identifies the issue of a version, so it must stay the same.
func (r *report) title() string {
	return fmt.Sprintf("Upstream %s: Better Auth %s", r.channel, r.to)
}

func (r *report) markdown() string {
	var b strings.Builder
	added, removed, news := 0, 0, 0
	for _, c := range r.tests {
		switch {
		case c.removed:
			removed++
		case !c.recorded:
			news++
			added++
		default:
			added++
		}
	}
	fmt.Fprintf(&b, "Better Auth %s is out on the %s channel. This repository tracks %s.\n\n", r.to, r.channel, r.from)
	fmt.Fprintf(&b, "- [Release notes](%s/releases/tag/v%s), [all changes](%s/compare/v%s...v%s)\n", upstream.Repository, r.to, upstream.Repository, r.from, r.to)
	fmt.Fprintf(&b, "- %d changes in the manifest, %d changed source files\n", len(r.manifest), len(r.files))
	fmt.Fprintf(&b, "- %d new test cases, %d of them without a ledger entry, and %d removed\n\n", added, news, removed)

	b.WriteString("## Manifest\n\nEndpoints, inputs, error codes, columns, cookies and limits.\n\n")
	if r.manifestErr != nil {
		fmt.Fprintf(&b, "No comparison: %v.\n", r.manifestErr)
	} else {
		manifest.WriteMarkdown(&b, r.manifest)
	}

	b.WriteString("\n## Source files\n\n")
	if len(r.files) == 0 {
		b.WriteString("No changes.\n")
	} else {
		b.WriteString("| Module | Files | Lines |\n|---|---|--:|\n")
		for i := 0; i < len(r.files); {
			module := r.files[i].module()
			var names []string
			plus, minus := 0, 0
			for ; i < len(r.files) && r.files[i].module() == module; i++ {
				f := r.files[i]
				_, name, _ := strings.Cut(f.name, "/src/")
				names = append(names, "`"+name+"`")
				plus, minus = plus+f.added, minus+f.removed
			}
			if len(names) > 12 {
				names = append(names[:12], fmt.Sprintf("and %d more", len(names)-12))
			}
			fmt.Fprintf(&b, "| %s | %s | +%d -%d |\n", module, strings.Join(names, ", "), plus, minus)
		}
	}

	r.cases(&b, "New test cases without a ledger entry", func(c caseChange) bool { return !c.removed && !c.recorded })
	r.cases(&b, "Removed test cases with a ledger entry", func(c caseChange) bool { return c.removed && c.recorded })

	fmt.Fprintf(&b, `
## Next steps

1. `+"`node upstream/update.mjs %s %s`"+` moves versions.json, the pinned packages and the manifest.
2. `+"`cd conformance && pnpm self`"+` shows scenarios that no longer describe upstream.
3. Implement the changes until `+"`pnpm conformance`"+` finds no difference.
4. Add ledger entries: `+"`go run ./tools/parity -missing all`"+`.
`, r.channel, r.to)
	return b.String()
}

func (r *report) cases(b *strings.Builder, heading string, include func(caseChange) bool) {
	fmt.Fprintf(b, "\n## %s\n\n", heading)
	name := ""
	for _, c := range r.tests {
		if !include(c) {
			continue
		}
		if c.File != name {
			if name != "" {
				b.WriteString("\n")
			}
			name = c.File
			fmt.Fprintf(b, "`%s`\n\n", name)
		}
		fmt.Fprintf(b, "- %s\n", escape(c.Full()))
	}
	if name == "" {
		b.WriteString("None.\n")
	}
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
