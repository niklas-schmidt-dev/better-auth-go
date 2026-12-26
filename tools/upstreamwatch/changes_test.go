package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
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

func TestDiffTests(t *testing.T) {
	t.Parallel()
	read := func(name, src string) upstream.TestFile {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		files, err := upstream.TestFiles(dir)
		if err != nil || len(files) != 1 {
			t.Fatal(files, err)
		}
		return files[0]
	}
	changes := diffTests(
		[]upstream.TestFile{
			read("a.test.ts", `it("kept", () => { f(1) }); it("gone", f); it("twice", f); it("twice", g); it("other", () => { f(1) })`),
			read("b.test.ts", `const setup = 1; it("b", f)`), read("c.test.ts", `it("c", f)`),
		},
		[]upstream.TestFile{
			read("a.test.ts", "it(\"new\", f);\n// moved\nit(\"twice\", g); it(\"kept\", () => {\n\tf(1) },\n); it(\"other\", () => { f(2) })"),
			read("b.test.ts", `const setup = 2; it("b", f)`), read("c.test.ts", `/* c */ it("c", f)`), read("d.test.ts", `it("d", f)`),
		},
	)
	var got []string
	for _, c := range changes.cases {
		got = append(got, [...]string{"+", "~", "-"}[c.kind]+c.Title)
	}
	if s := strings.Join(got, " "); s != "+new ~other +d -gone -twice" {
		t.Errorf("got %s", s)
	}
	if s := strings.Join(changes.setups, " "); s != "b.test.ts" {
		t.Errorf("setups %s", s)
	}
}

func TestLedger(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		name = filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("parity/ledger/a.json", `[
		{"file": "packages/sso/src/a.test.ts", "title": "plain", "go": "plugins/sso:TestA"},
		{"file": "packages/sso/src/a.test.ts", "title": "y > nested", "go": ["plugins/sso:TestB", "oauth:TestC", "plugins/sso:TestD"]},
		{"file": "packages/sso/src/a.test.ts", "title": "twice #2", "skip": "client-only: x"},
		{"file": "packages/sso/src/b.test.ts", "title": "*", "go": ".:TestE", "note": "n"}
	]`)
	l, err := loadLedger(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ file, path, title, want string }{
		{"a", "x", "plain", "plugins/sso:TestA"}, {"a", "x > y", "nested", "plugins/sso:TestB"}, {"a", "z", "nested", ""},
		{"a", "", "twice", "client-only: x"}, {"a", "", "unknown", ""}, {"b", "", "anything", ".:TestE"}, {"c", "", "plain", ""},
	} {
		c := upstream.Case{File: "packages/sso/src/" + tt.file + ".test.ts", Title: tt.title}
		if tt.path != "" {
			c.Path = strings.Split(tt.path, upstream.Separator)
		}
		got := ""
		if r := l.find(&c); r != nil {
			got = strings.Join(append(slices.Clone(r.Go[:min(1, len(r.Go))]), r.Skip), "")
		}
		if got != tt.want {
			t.Errorf("%s %s: got %q, want %q", tt.file, c.Full(), got, tt.want)
		}
	}
	if got := strings.Join(l.packages()["sso"], " "); got != "plugins/sso . oauth" {
		t.Errorf("packages %q", got)
	}
}

func TestDependencies(t *testing.T) {
	t.Parallel()
	before, after := t.TempDir(), t.TempDir()
	write := func(root, name, content string) {
		name = filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for root, version := range map[string]string{before: "1.4.6", after: "1.4.9"} {
		write(root, "pnpm-workspace.yaml", "packages:\n  - packages/*\ncatalog:\n  '@better-fetch/fetch': 1.3.3\n  better-call: "+version+"\ncatalogs:\n  peer:\n    better-call: ~1.4.5\n")
		write(root, "packages/core/package.json", `{"dependencies": {"better-call": "catalog:", "@better-auth/utils": "workspace:*"}, "peerDependencies": {"@better-fetch/fetch": "catalog:"}}`)
		write(root, "packages/tool/package.json", `{"private": true, "dependencies": {"x": "`+version+`"}}`)
	}
	write(before, "packages/sso/package.json", `{"dependencies": {"samlify": "^2.0.0"}}`)
	write(after, "packages/sso/package.json", `{"dependencies": {"jose": "^6.0.0"}}`)
	got, err := changedDependencies(before, after)
	want := []dependency{{"better-call", "1.4.6", "1.4.9"}, {"jose", "", "^6.0.0"}, {"samlify", "^2.0.0", ""}}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestPrintDiff(t *testing.T) {
	t.Parallel()
	before, after := t.TempDir(), t.TempDir()
	for root, content := range map[string]string{before: "old\n", after: "new\n"} {
		dir := filepath.Join(root, "packages", "better-auth", "src", "plugins", "jwt")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "index.ts"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(after, "packages", "fresh", "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := printDiff(t.Context(), &out, before, after, "better-auth/plugins/jwt"); err != nil || !strings.Contains(out.String(), "-old\n+new\n") {
		t.Errorf("%v: %s", err, &out)
	}
	if err := printDiff(t.Context(), io.Discard, before, after, "fresh"); err != nil {
		t.Errorf("a new package: %v", err)
	}
	for _, module := range []string{"nothing", "../x", "/etc", ""} {
		if err := printDiff(t.Context(), io.Discard, before, after, module); err == nil {
			t.Errorf("%q is accepted", module)
		}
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

// Most days nothing is new. The workflow reads the index then, too.
func TestNothingNew(t *testing.T) {
	t.Parallel()
	root, err := upstream.Root()
	if err != nil {
		t.Fatal(err)
	}
	versions, err := upstream.LoadVersions(root)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"latest":%q,"beta":%q}`, versions.Stable.Version, versions.Beta.Version)
	}))
	defer server.Close()
	dir := filepath.Join(t.TempDir(), "report")
	if err := run(t.Context(), []string{"-registry", server.URL, "-out", dir}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if index, err := os.ReadFile(filepath.Join(dir, "index.json")); err != nil || strings.TrimSpace(string(index)) != "[]" {
		t.Errorf("index %q, %v", index, err)
	}
}

func TestReport(t *testing.T) {
	t.Parallel()
	r := &report{
		channel: "stable", from: "1.0.0", to: "1.0.1", manifestErr: errSkipped,
		files:        []file{{"better-auth/src/client/x.ts", 1, 0}, {"core/src/api/index.ts", 3, 1}},
		packages:     map[string][]string{"core/api": {".", "netx"}},
		scope:        []upstream.Area{{Files: "packages/better-auth/src/client/**"}},
		dependencies: []dependency{{"better-call", "1.4.6", "1.4.9"}},
		tests: &testChanges{setups: []string{"c.test.ts"}, cases: []caseChange{
			{Case: upstream.Case{File: "a.test.ts", Path: []string{"x"}, Title: "mentions @someone and `code`"}},
			{Case: upstream.Case{File: "b.test.ts", Title: "different"}, kind: changed, record: &record{Go: names{".:TestB"}}},
			{Case: upstream.Case{File: "b.test.ts", Title: "gone"}, kind: removed, record: &record{Skip: "client-only: x"}},
			{Case: upstream.Case{File: "d.test.ts", Title: "client"}, excluded: true},
		}},
	}
	got := r.markdown()
	for _, want := range []string{
		"| core/api | `api/index.ts` | +3 -1 | `(root)`, `netx` |",
		"| better-auth/client | `client/x.ts` | +1 -0 | left out in scope.json |",
		"- `x > mentions @someone and 'code'`\n",
		"- `different` → `.:TestB`\n",
		"- `gone` → skipped, `client-only: x`\n",
		"1 new test cases, 1 of them without a ledger entry, 1 changed and 1 removed",
		"1 more in parts",
		"No comparison: not extracted.",
		"compare/v1.0.0...v1.0.1",
		"better-call/compare/v1.4.6...v1.4.9",
		"git switch --create upstream-1.0.1 main\nnode upstream/update.mjs stable 1.0.1 ",
		"-from 1.0.0 -to 1.0.1 -diff better-auth/client\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "`client`") {
		t.Error("a case that is left out is listed")
	}
	r.channel, r.noBranch = "beta", true
	if got := r.markdown(); !strings.Contains(got, "git switch --create beta main") || !strings.Contains(got, "node upstream/update.mjs --track beta\n") {
		t.Errorf("without a branch\n%s", got)
	}
	if long := truncate(strings.Repeat("line\n", 20_000)); len(long) > 65_536 || !strings.Contains(long, "longer than an issue") {
		t.Errorf("%d bytes after truncation", len(long))
	}
}
