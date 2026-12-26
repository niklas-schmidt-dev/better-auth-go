package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/upstream"
)

var cases = []upstream.Case{
	{File: "a.test.ts", Path: []string{"sign in"}, Title: "works", Line: 1},
	{File: "a.test.ts", Path: []string{"sign up"}, Title: "works", Line: 2},
	{File: "a.test.ts", Title: "unique", Line: 3},
	{File: "a.test.ts", Path: []string{"twice"}, Title: "same", Line: 4},
	{File: "a.test.ts", Path: []string{"twice"}, Title: "same", Line: 5},
	{File: "b.test.ts", Title: "issue #2", Line: 1},
}

func TestAssign(t *testing.T) {
	t.Parallel()
	e := func(title string) *entry {
		return &entry{File: "a.test.ts", Title: title, Go: names{"x:Test"}, source: "l.json#1"}
	}
	tests := []struct {
		name    string
		entries []*entry
		lines   []int // of the cases that got an entry
		problem string
	}{
		{"plain title", []*entry{e("unique")}, []int{3}, ""},
		{"white space", []*entry{e("  unique ")}, []int{3}, ""},
		{"describe path", []*entry{e("sign up > works")}, []int{2}, ""},
		{"ambiguous", []*entry{e("works")}, nil, `2 cases have this title`},
		{"one entry for each", []*entry{e("works"), e("works")}, []int{1, 2}, ""},
		{"the rest after a precise one", []*entry{e("works"), e("sign in > works")}, []int{1, 2}, ""},
		{"ordinal", []*entry{e("twice > same #2")}, []int{5}, ""},
		{"ordinal of a plain title", []*entry{e("works #1")}, []int{1}, ""},
		{"ordinal too large", []*entry{e("works #3")}, nil, "no such case"},
		{"twice", []*entry{e("unique"), e("unique")}, nil, "2 entries for 1 cases"},
		{"unknown title", []*entry{e("nope")}, nil, "no such case"},
		{"unknown file", []*entry{{File: "z.test.ts", Title: "x", Go: names{"x:Test"}}}, nil, "no such test file"},
		{"whole file", []*entry{{File: "a.test.ts", Title: "*", Skip: "client-only: x"}, e("unique")}, []int{1, 2, 3, 4, 5}, ""},
		{"whole file with a test", []*entry{e("*")}, nil, "only skip"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			l := newLedger(cases, nil)
			problems := strings.Join(l.assign(tt.entries), "\n")
			if (problems == "") != (tt.problem == "") || !strings.Contains(problems, tt.problem) {
				t.Errorf("problems: %q, want %q", problems, tt.problem)
			}
			var lines []int
			for _, it := range l.byFile["a.test.ts"] {
				if it.entry != nil {
					lines = append(lines, it.Line)
				}
			}
			if len(lines) != len(tt.lines) {
				t.Fatalf("lines %v, want %v", lines, tt.lines)
			}
			for i := range lines {
				if lines[i] != tt.lines[i] {
					t.Fatalf("lines %v, want %v", lines, tt.lines)
				}
			}
		})
	}
}

func TestAhead(t *testing.T) {
	t.Parallel()
	in := func(titles ...string) *ledger {
		var cases []upstream.Case
		for i, title := range titles {
			cases = append(cases, upstream.Case{File: "a.test.ts", Title: title, Line: i + 1})
		}
		return newLedger(cases, nil)
	}
	e := func(file, title string) *entry { return &entry{File: file, Title: title, Go: names{"x:Test"}} }
	beta := in("kept", "new in the beta")
	stable := in("kept", "gone", "fixed later", "kept")
	stable.byFile["b.test.ts"] = stable.items[:1]
	rest := beta.splitAhead([]*entry{
		e("a.test.ts", "kept"), e("a.test.ts", "kept #2"), e("a.test.ts", "gone"), e("a.test.ts", "fixed later"), e("a.test.ts", "misspelled"), e("b.test.ts", "*"),
	}, stable, in("kept", "gone"))
	titles := func(entries []*entry) (out []string) {
		for _, e := range entries {
			out = append(out, e.Title)
		}
		return out
	}
	if got, want := titles(rest), []string{"kept", "gone", "misspelled"}; !slices.Equal(got, want) {
		t.Errorf("rest %q, want %q", got, want)
	}
	if got, want := titles(beta.ahead), []string{"kept #2", "fixed later", "*"}; !slices.Equal(got, want) {
		t.Errorf("ahead %q, want %q", got, want)
	}
	beta.assign(rest[:1])
	// Their tests are checked as well.
	if problems := beta.verify(&goTests{listed: map[string]map[string]bool{"x": {}}}); len(problems) != 4 {
		t.Errorf("problems: %q", problems)
	}
	var b strings.Builder
	beta.table().markdown(&b, "1.1.0-beta.1", "1.0.2")
	if !strings.Contains(b.String(), "3 more entries, for cases of Better Auth 1.0.2") {
		t.Error(b.String())
	}
}

func TestTitleThatEndsLikeAnOrdinal(t *testing.T) {
	t.Parallel()
	l := newLedger(cases, nil)
	if problems := l.assign([]*entry{{File: "b.test.ts", Title: "issue #2", Skip: "type-level: x"}}); len(problems) > 0 {
		t.Error(problems)
	}
}

func TestLoadLedger(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.json", `[
		{"file": "a", "title": "one test", "go": "x:Test"},
		{"file": "a", "title": "two tests", "go": ["x:Test", "y:Test"]},
		{"file": "a", "title": "reason", "skip": "type-level: inference"},
		{"file": "a", "title": "both", "go": "x:Test", "skip": "type-level: x"},
		{"file": "a", "title": "neither"},
		{"file": "a", "title": "bad category", "skip": "later: x"},
		{"file": "a", "title": "no text", "skip": "not-implemented"},
		{"file": "a", "go": "x:Test"}
	]`)
	write("b.json", `[{"file": "a", "titel": "x"}]`)
	entries, problems, err := loadLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 || len(entries[1].Go) != 2 {
		t.Errorf("entries: %v", entries)
	}
	if len(problems) != 6 {
		t.Errorf("%d problems: %s", len(problems), strings.Join(problems, "\n"))
	}
}

func TestReadResults(t *testing.T) {
	t.Parallel()
	const module = "example.com/m"
	results := map[string]string{}
	err := readResults(strings.NewReader(`# build output
{"Action":"run","Package":"example.com/m/a","Test":"TestA"}
{"Action":"pass","Package":"example.com/m/a","Test":"TestA/sub_test"}
{"Action":"pass","Package":"example.com/m/a","Test":"TestA"}
{"Action":"fail","Package":"example.com/m/a","Test":"TestB"}
{"Action":"pass","Package":"example.com/m/a","Test":"TestB"}
{"Action":"skip","Package":"example.com/m/a","Test":"TestC"}
{"Action":"fail","Package":"example.com/m/a"}
{"Action":"pass","Package":"example.com/m","Test":"TestRoot"}
{"Action":"pass","Package":"example.com/m"}
`), module, results)
	if err != nil {
		t.Fatal(err)
	}
	// A second job has the database that TestE needs.
	for _, action := range []string{"skip", "pass", "skip"} {
		if err := readResults(strings.NewReader(`{"Action":"`+action+`","Package":"example.com/m/a","Test":"TestE"}`), module, results); err != nil {
			t.Fatal(err)
		}
	}
	g := &goTests{results: results}
	for name, want := range map[string]string{
		"a:TestA":          "",
		"a:TestA/sub_test": "",
		".:TestRoot":       "",
		"a:TestE":          "",
		"a:TestB":          "did not pass: fail",
		"a:TestC":          "did not pass: skip",
		"a:TestD":          "did not run",
		"b:TestA":          "do not contain the package",
		"TestA":            "not of the form",
		"a:":               "not of the form",
	} {
		err := g.check(name)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: got %v, want %q", name, err, want)
		}
	}
}

func TestTable(t *testing.T) {
	t.Parallel()
	l := newLedger(cases, []upstream.Area{{Files: "b.test.ts", Skip: "client-only: x"}})
	problems := l.assign([]*entry{
		{File: "a.test.ts", Title: "unique", Go: names{"x:Test"}},
		{File: "a.test.ts", Title: "sign in > works", Go: names{"x:TestGone"}},
		{File: "a.test.ts", Title: "sign up > works", Skip: "not-implemented: a | b"},
	})
	problems = append(problems, l.verify(&goTests{listed: map[string]map[string]bool{"x": {"Test": true}}})...)
	if len(problems) != 1 || !strings.Contains(problems[0], "no such test") {
		t.Errorf("problems: %q", problems)
	}
	total := l.table().total()
	if want := (row{module: "total", cases: 6, covered: 1, broken: 1, excluded: 1, notImplemented: 1, missing: 2}); *total != want {
		t.Errorf("got %+v, want %+v", *total, want)
	}
	if total.percent() != "20%" {
		t.Errorf("percent: %s", total.percent())
	}
	var b strings.Builder
	l.table().markdown(&b, "1.0.0", "1.0.0")
	if !strings.Contains(b.String(), `| 1 | a \| b |`) {
		t.Error(b.String())
	}
}

func TestModule(t *testing.T) {
	t.Parallel()
	for file, want := range map[string]string{
		"packages/better-auth/src/plugins/two-factor/two-factor.test.ts": "better-auth/plugins/two-factor",
		"packages/better-auth/src/api/routes/sign-in.test.ts":            "better-auth/api",
		"packages/core/src/oauth2/dpop.test.ts":                          "core/oauth2",
		"packages/sso/src/saml/algorithms.test.ts":                       "sso",
		"packages/stripe/test/webhook.test.ts":                           "stripe",
		"e2e/adapter/test/x/y.test.ts":                                   "e2e/adapter",
		"packages/better-auth/src/x.test.ts":                             "better-auth",
	} {
		if got := module(file); got != want {
			t.Errorf("%s: got %s, want %s", file, got, want)
		}
	}
}
