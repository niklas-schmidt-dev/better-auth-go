package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"strings"
	"sync"
)

// goTests knows which tests exist and, given results, which passed.
type goTests struct {
	// listed maps a package to its top-level tests. A package that does not
	// build maps to an error.
	listed map[string]map[string]bool
	failed map[string]error
	// results maps package:Test/sub to pass, fail or skip; nil without
	// results.
	results map[string]string
}

func (g *goTests) check(name string) error {
	pkg, test, ok := strings.Cut(name, ":")
	if !ok || test == "" || path.Clean(pkg) != pkg {
		return errors.New("not of the form package:Test")
	}
	if err := g.failed[pkg]; err != nil {
		return err
	}
	if g.results != nil {
		switch g.results[name] {
		case "pass":
			return nil
		case "":
			if g.results[pkg] == "" {
				return errors.New("the results do not contain the package")
			}
			return errors.New("the test did not run")
		default:
			return fmt.Errorf("the test did not pass: %s", g.results[name])
		}
	}
	top, _, _ := strings.Cut(test, "/")
	if !g.listed[pkg][top] {
		return errors.New("no such test")
	}
	return nil
}

func findTests(ctx context.Context, root string, packages, results []string) (*goTests, error) {
	g := &goTests{listed: map[string]map[string]bool{}, failed: map[string]error{}}
	if len(results) > 0 {
		modulePath, err := output(ctx, root, "list", "-m")
		if err != nil {
			return nil, err
		}
		g.results = map[string]string{}
		for _, name := range results {
			f, err := os.Open(name)
			if err != nil {
				return nil, err
			}
			err = readResults(f, strings.TrimSpace(modulePath), g.results)
			f.Close()
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
		return g, nil
	}
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	// The go command limits its own parallelism, and shares its build cache.
	for _, pkg := range packages {
		wg.Go(func() {
			listed, err := listTests(ctx, root, pkg)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				g.failed[pkg] = err
				return
			}
			g.listed[pkg] = listed
		})
	}
	wg.Wait()
	return g, ctx.Err()
}

func listTests(ctx context.Context, root, pkg string) (map[string]bool, error) {
	target := "./" + pkg
	if pkg == "." || pkg == "" {
		target = "."
	}
	out, err := output(ctx, root, "test", "-list=.", target)
	if err != nil {
		return nil, err
	}
	tests := map[string]bool{}
	for line := range strings.Lines(out) {
		if name := strings.TrimSpace(line); !strings.ContainsAny(name, " \t") {
			tests[name] = true
		}
	}
	return tests, nil
}

func output(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		message := strings.TrimSpace(stderr.String() + string(out))
		if first, _, more := strings.Cut(message, "\n"); more {
			message = first + " ..."
		}
		return "", fmt.Errorf("go %s: %s", args[0], message)
	}
	return string(out), nil
}

// readResults adds the output of go test -json to results. A test that ran
// more than once must never have failed, and must have passed at least once:
// jobs with different databases skip different tests.
func readResults(r io.Reader, modulePath string, results map[string]string) error {
	rank := map[string]int{"skip": 1, "pass": 2, "fail": 3}
	s := bufio.NewScanner(r)
	s.Buffer(nil, 16<<20)
	for s.Scan() {
		var event struct{ Action, Package, Test string }
		if err := json.Unmarshal(s.Bytes(), &event); err != nil || rank[event.Action] == 0 {
			continue // Build output is not JSON.
		}
		name := strings.TrimPrefix(strings.TrimPrefix(event.Package, modulePath), "/")
		if name == "" {
			name = "."
		}
		if event.Test != "" {
			name += ":" + event.Test
		}
		if rank[event.Action] > rank[results[name]] {
			results[name] = event.Action
		}
	}
	return s.Err()
}
