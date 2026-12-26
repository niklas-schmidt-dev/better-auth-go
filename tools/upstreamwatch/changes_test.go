package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/upstream"
)

func TestChangedFiles(t *testing.T) {
	t.Parallel()
	before, after := t.TempDir(), t.TempDir()
	write := func(root, name, content string) {
		name = filepath.Join(root, "packages", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, root := range []string{before, after} {
		write(root, "core/src/same/a.ts", "same\n")
	}
	write(before, "better-auth/src/plugins/jwt/index.ts", "a\nb\n")
	write(after, "better-auth/src/plugins/jwt/index.ts", "a\nc\nd\n")
	write(before, "better-auth/src/api/old.ts", "a\n")
	write(after, "sso/src/saml/new.ts", "a\nb\n")
	write(after, "sso/src/saml/new.test.ts", "a\n")
	write(after, "sso/package.json", "{}\n")
	files, err := changedFiles(t.Context(), before, after)
	if err != nil {
		t.Fatal(err)
	}
	want := []file{
		{"better-auth/src/api/old.ts", 0, 1},
		{"better-auth/src/plugins/jwt/index.ts", 2, 1},
		{"sso/src/saml/new.ts", 2, 0},
	}
	if len(files) != len(want) {
		t.Fatalf("got %+v", files)
	}
	for i := range want {
		if files[i] != want[i] {
			t.Errorf("got %+v, want %+v", files[i], want[i])
		}
	}
	for i, module := range []string{"better-auth/api", "better-auth/plugins/jwt", "sso"} {
		if got := files[i].module(); got != module {
			t.Errorf("%s: module %s, want %s", files[i].name, got, module)
		}
	}
	if files, err := changedFiles(t.Context(), before, before); err != nil || len(files) != 0 {
		t.Errorf("equal directories: %v, %v", files, err)
	}
}

func TestDiffCases(t *testing.T) {
	t.Parallel()
	c := func(title string) upstream.Case { return upstream.Case{File: "a.test.ts", Title: title} }
	changes := diffCases(
		[]upstream.Case{c("kept"), c("gone"), c("twice"), c("twice")},
		[]upstream.Case{c("kept"), c("twice"), c("new"), c("new and known")},
		map[string]bool{"a.test.ts\x00gone": true, "a.test.ts\x00new and known": true},
	)
	var got []string
	for _, change := range changes {
		line := change.Title
		if change.removed {
			line = "-" + line
		}
		if change.recorded {
			line += "!"
		}
		got = append(got, line)
	}
	if s := strings.Join(got, " "); s != "new new and known! -gone! -twice" {
		t.Errorf("got %s", s)
	}
}

func TestDistTags(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/-/package/better-auth/dist-tags" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"latest":"1.7.33","beta":"1.8.0-beta.14"}`))
	}))
	defer server.Close()
	tags, err := distTags(t.Context(), server.URL+"/")
	if err != nil || tags["latest"] != "1.7.33" || tags["beta"] != "1.8.0-beta.14" {
		t.Errorf("got %v, %v", tags, err)
	}
	if _, err := distTags(t.Context(), server.URL+"/missing"); err == nil {
		t.Error("an error status is not an error")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := distTags(ctx, server.URL); err == nil {
		t.Error("cancellation is ignored")
	}
}

func TestReport(t *testing.T) {
	t.Parallel()
	r := &report{channel: "stable", from: "1.0.0", to: "1.0.1", manifestErr: errSkipped,
		files: []file{{"core/src/api/index.ts", 3, 1}},
		tests: []caseChange{{Case: upstream.Case{File: "a.test.ts", Path: []string{"x"}, Title: "mentions @someone and `code`"}}},
	}
	got := r.markdown()
	for _, want := range []string{
		"| core/api | `api/index.ts` | +3 -1 |",
		"- `x > mentions @someone and 'code'`",
		"1 new test cases, 1 of them without a ledger entry, and 0 removed",
		"No comparison: not extracted.",
		"compare/v1.0.0...v1.0.1",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if long := truncate(strings.Repeat("line\n", 20_000)); len(long) > 65_536 || !strings.Contains(long, "longer than an issue") {
		t.Errorf("%d bytes after truncation", len(long))
	}
}
