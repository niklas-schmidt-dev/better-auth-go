package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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

// caseChange is a test case that only one of two versions has.
type caseChange struct {
	upstream.Case
	removed bool
	// recorded cases have an entry in the ledger.
	recorded bool
}

func changedCases(root, before, after string) ([]caseChange, error) {
	old, err := upstream.Cases(before)
	if err != nil {
		return nil, err
	}
	current, err := upstream.Cases(after)
	if err != nil {
		return nil, err
	}
	known, err := recorded(filepath.Join(root, "parity", "ledger"))
	if err != nil {
		return nil, err
	}
	return diffCases(old, current, known), nil
}

func diffCases(old, current []upstream.Case, known map[string]bool) []caseChange {
	count := func(cases []upstream.Case) map[string]int {
		counts := map[string]int{}
		for i := range cases {
			counts[cases[i].File+"\x00"+cases[i].Full()]++
		}
		return counts
	}
	var changes []caseChange
	collect := func(cases []upstream.Case, other map[string]int, removed bool) {
		for i := range cases {
			key := cases[i].File + "\x00" + cases[i].Full()
			if other[key] > 0 {
				other[key]--
				continue
			}
			changes = append(changes, caseChange{Case: cases[i], removed: removed, recorded: known[cases[i].File+"\x00"+cases[i].Title] || known[key]})
		}
	}
	collect(current, count(old), false)
	collect(old, count(current), true)
	return changes
}

// recorded reads the file and title of all ledger entries.
func recorded(dir string) (map[string]bool, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		var entries []struct{ File, Title string }
		if err := json.NewDecoder(bufio.NewReader(bytes.NewReader(data))).Decode(&entries); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for _, e := range entries {
			known[e.File+"\x00"+e.Title] = true
		}
	}
	return known, nil
}
