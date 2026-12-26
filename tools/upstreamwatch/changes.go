package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/upstream"
)

// file is one changed source file.
type file struct {
	name           string // below packages/
	added, removed int
}

// module is the part of the path that names a package, or a directory of the
// two packages that contain most of the code.
func (f *file) module() string {
	parts := strings.Split(f.name, "/")
	if (parts[0] == "better-auth" || parts[0] == "core") && len(parts) > 4 && parts[2] == "plugins" {
		return strings.Join([]string{parts[0], parts[2], parts[3]}, "/")
	}
	if (parts[0] == "better-auth" || parts[0] == "core") && len(parts) > 3 {
		return parts[0] + "/" + parts[2]
	}
	return parts[0]
}

// changedFiles compares the shipped source of all packages, without tests.
func changedFiles(ctx context.Context, before, after string) ([]file, error) {
	cmd := exec.CommandContext(ctx, "git", "diff", "--no-index", "--no-renames", "--numstat", "-z", filepath.Join(before, "packages"), filepath.Join(after, "packages"))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	// git exits with 1 when there are differences.
	if exit, ok := errors.AsType[*exec.ExitError](err); err != nil && (!ok || exit.ExitCode() != 1) {
		return nil, fmt.Errorf("git diff: %w: %s", err, stderr.String())
	}
	return parseNumstat(out, before, after)
}

// parseNumstat reads "added TAB removed TAB" followed by two file names, each
// ended by NUL. One of them is /dev/null for added and removed files.
func parseNumstat(out []byte, before, after string) ([]file, error) {
	var files []file
	fields := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	for i := 0; i+2 < len(fields); i += 3 {
		counts := strings.Split(fields[i], "\t")
		if len(counts) < 2 {
			return nil, fmt.Errorf("unexpected output of git diff: %q", fields[i])
		}
		name := fields[i+2]
		root := after
		if name == "/dev/null" {
			name, root = fields[i+1], before
		}
		relative, err := filepath.Rel(filepath.Join(root, "packages"), name)
		if err != nil {
			return nil, err
		}
		relative = filepath.ToSlash(relative)
		if !isSource(relative) {
			continue
		}
		f := file{name: relative}
		f.added, _ = strconv.Atoi(counts[0]) // "-" for binary files
		f.removed, _ = strconv.Atoi(counts[1])
		files = append(files, f)
	}
	slices.SortFunc(files, func(a, b file) int {
		return cmp.Or(strings.Compare(a.module(), b.module()), strings.Compare(a.name, b.name))
	})
	return files, nil
}

func isSource(name string) bool {
	parts := strings.Split(name, "/")
	return len(parts) > 2 && parts[1] == "src" && !strings.Contains(name, ".test.") && !strings.Contains(name, "/__snapshots__/") && parts[0] != "release-tooling"
}

// caseChange is a test case that is new, gone or different.
type caseChange struct {
	upstream.Case
	kind changeKind
	// record is the entry of the ledger, nil without one.
	record *record
	// excluded cases are in a part of the repository without counterpart in Go.
	excluded bool
}

type changeKind uint8

const (
	added changeKind = iota
	changed
	removed
)

// testChanges are the differences between the tests of two versions.
type testChanges struct {
	cases []caseChange
	// setups are files whose cases are the same, but not the code around them.
	setups []string
}

func changedTests(before, after string, known ledger, scope []upstream.Area) (*testChanges, error) {
	old, err := upstream.TestFiles(before)
	if err != nil {
		return nil, err
	}
	current, err := upstream.TestFiles(after)
	if err != nil {
		return nil, err
	}
	changes := diffTests(old, current)
	excluded := func(file string) bool {
		return slices.ContainsFunc(scope, func(a upstream.Area) bool { return a.Contains(file) })
	}
	for i := range changes.cases {
		c := &changes.cases[i]
		c.record, c.excluded = known.find(&c.Case), excluded(c.File)
	}
	changes.setups = slices.DeleteFunc(changes.setups, excluded)
	return changes, nil
}

func diffTests(old, current []upstream.TestFile) *testChanges {
	// Several cases may have the same name.
	type key struct{ file, title string }
	digests := map[key][]uint64{}
	setups := map[string]uint64{}
	for _, f := range old {
		setups[f.Name] = f.Setup
		for i := range f.Cases {
			k := key{f.Name, f.Cases[i].Full()}
			digests[k] = append(digests[k], f.Cases[i].Digest)
		}
	}
	changes := new(testChanges)
	for _, f := range current {
		before := len(changes.cases)
		var rest []upstream.Case
		for _, c := range f.Cases {
			k := key{f.Name, c.Full()}
			if i := slices.Index(digests[k], c.Digest); i >= 0 {
				digests[k] = slices.Delete(digests[k], i, i+1)
			} else {
				rest = append(rest, c)
			}
		}
		for _, c := range rest {
			k := key{f.Name, c.Full()}
			kind := added
			if len(digests[k]) > 0 {
				kind, digests[k] = changed, digests[k][1:]
			}
			changes.cases = append(changes.cases, caseChange{Case: c, kind: kind})
		}
		if setup, ok := setups[f.Name]; ok && setup != f.Setup && len(changes.cases) == before {
			changes.setups = append(changes.setups, f.Name)
		}
	}
	for _, f := range old {
		for i := range f.Cases {
			k := key{f.Name, f.Cases[i].Full()}
			if len(digests[k]) > 0 {
				digests[k] = digests[k][1:]
				changes.cases = append(changes.cases, caseChange{Case: f.Cases[i], kind: removed})
			}
		}
	}
	return changes
}

// record is an entry of the parity ledger.
type record struct {
	File  string `json:"file"`
	Title string `json:"title"`
	Go    names  `json:"go"`
	Skip  string `json:"skip"`
}

// names is one name or a list.
type names []string

func (n *names) UnmarshalJSON(data []byte) error {
	if bytes.HasPrefix(data, []byte("[")) {
		return json.Unmarshal(data, (*[]string)(n))
	}
	*n = names{""}
	return json.Unmarshal(data, &(*n)[0])
}

// ledger holds the records of each upstream file.
type ledger map[string][]*record

func loadLedger(root string) (ledger, error) {
	files, err := filepath.Glob(filepath.Join(root, "parity", "ledger", "*.json"))
	if err != nil {
		return nil, err
	}
	l := ledger{}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		var records []*record
		if err := json.Unmarshal(data, &records); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for _, r := range records {
			l[r.File] = append(l[r.File], r)
		}
	}
	return l, nil
}

var ordinal = regexp.MustCompile(` #\d+$`)

// find returns the record of a case. Its title may leave out describe blocks,
// end with an ordinal, or be "*" for the whole file.
func (l ledger) find(c *upstream.Case) *record {
	normal := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	full := normal(c.Full())
	var rest *record
	for _, r := range l[c.File] {
		title := normal(r.Title)
		if title == "*" {
			rest = r
		}
		for _, title := range []string{title, ordinal.ReplaceAllString(title, "")} {
			if title == full || strings.HasSuffix(full, upstream.Separator+title) {
				return r
			}
		}
	}
	return rest
}

// packages returns the Go packages that the ledger names for each module, the
// most frequent ones first.
func (l ledger) packages() map[string][]string {
	counts := map[string]map[string]int{}
	for name, records := range l {
		name, ok := strings.CutPrefix(name, "packages/")
		if !ok {
			continue
		}
		module := (&file{name: name}).module()
		for _, r := range records {
			for _, test := range r.Go {
				pkg, _, _ := strings.Cut(test, ":")
				if counts[module] == nil {
					counts[module] = map[string]int{}
				}
				counts[module][pkg]++
			}
		}
	}
	packages := map[string][]string{}
	for module, count := range counts {
		packages[module] = slices.SortedFunc(maps.Keys(count), func(a, b string) int {
			return cmp.Or(count[b]-count[a], strings.Compare(a, b))
		})
	}
	return packages
}

// dependency is a package from another repository that upstream requires.
type dependency struct{ name, from, to string }

// changedDependencies compares what the published packages require.
func changedDependencies(before, after string) ([]dependency, error) {
	old, err := dependencies(before)
	if err != nil {
		return nil, err
	}
	current, err := dependencies(after)
	if err != nil {
		return nil, err
	}
	var changes []dependency
	for name := range old {
		if old[name] != current[name] {
			changes = append(changes, dependency{name, old[name], current[name]})
		}
	}
	for name := range current {
		if _, ok := old[name]; !ok {
			changes = append(changes, dependency{name, "", current[name]})
		}
	}
	slices.SortFunc(changes, func(a, b dependency) int { return strings.Compare(a.name, b.name) })
	return changes, nil
}

var catalogEntry = regexp.MustCompile(`^  ['"]?([^'":\s]+)['"]?: ['"]?([^'"#]+?)['"]?\s*$`)

// dependencies returns the versions of all dependencies in packages/. Most of
// them are in the catalog of the pnpm workspace.
func dependencies(dir string) (map[string]string, error) {
	workspace, err := os.ReadFile(filepath.Join(dir, "pnpm-workspace.yaml"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	catalog, inside := map[string]string{}, false
	for line := range strings.Lines(string(workspace)) {
		line = strings.TrimRight(line, "\r\n")
		if line != "" && line[0] != ' ' && line[0] != '#' {
			inside = line == "catalog:"
		} else if m := catalogEntry.FindStringSubmatch(line); inside && m != nil {
			catalog[m[1]] = m[2]
		}
	}
	manifests, err := filepath.Glob(filepath.Join(dir, "packages", "*", "package.json"))
	if err != nil {
		return nil, err
	}
	all := map[string]map[string]bool{}
	for _, name := range manifests {
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		var manifest struct {
			Private                        bool
			Dependencies, PeerDependencies map[string]string
		}
		if err := json.Unmarshal(data, &manifest); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if manifest.Private {
			continue
		}
		for _, list := range []map[string]string{manifest.Dependencies, manifest.PeerDependencies} {
			for name, version := range list {
				if strings.HasPrefix(version, "workspace:") {
					continue
				}
				if version == "catalog:" {
					version = cmp.Or(catalog[name], version)
				}
				if all[name] == nil {
					all[name] = map[string]bool{}
				}
				all[name][version] = true
			}
		}
	}
	versions := map[string]string{}
	for name, set := range all {
		versions[name] = strings.Join(slices.Sorted(maps.Keys(set)), ", ")
	}
	return versions, nil
}

// printDiff writes the changes of one module, with its tests.
func printDiff(ctx context.Context, out io.Writer, before, after, module string) error {
	parts := strings.Split(filepath.ToSlash(filepath.Clean(module)), "/")
	if !filepath.IsLocal(module) {
		return fmt.Errorf("%q is not a module", module)
	}
	inside := filepath.Join(append([]string{"packages", parts[0], "src"}, parts[1:]...)...)
	empty, err := os.MkdirTemp("", "upstreamwatch-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(empty)
	found := false
	var dirs [2]string
	for i, root := range []string{before, after} {
		dirs[i] = filepath.Join(root, inside)
		if _, err := os.Stat(dirs[i]); err != nil {
			dirs[i] = empty
		} else {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("no version has %s", filepath.ToSlash(inside))
	}
	parent := filepath.Dir(before)
	for i, dir := range dirs { // shorter names
		if relative, err := filepath.Rel(parent, dir); err == nil {
			dirs[i] = relative
		}
	}
	cmd := exec.CommandContext(ctx, "git", "diff", "--no-index", "--no-prefix", "--stat", "--patch", dirs[0], dirs[1])
	cmd.Dir = parent
	cmd.Stdout, cmd.Stderr = out, os.Stderr
	err = cmd.Run()
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == 1 {
		return nil
	}
	return err
}
