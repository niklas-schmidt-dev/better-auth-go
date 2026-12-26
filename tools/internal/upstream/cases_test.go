package upstream

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestExtractCases(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		src  string
		want []string
	}{
		{"plain", `it("a", () => {}); test('b', async () => {});`, []string{"a", "b"}},
		{"nested", `describe("x", () => { describe("y", () => { it("a", () => {}) }); it("b", () => {}) }); it("c", f)`, []string{"x > y > a", "x > b", "c"}},
		{"comments", "// it(\"no\", f)\n/* it(\"no\", f) */ it(/* why */ \"yes\", f)", []string{"yes"}},
		{"in strings", "const s = 'it(\"no\")'; const u = `it(\"no\", f) ${ `it(\"no\")` } `; it(\"yes\", f)", []string{"yes"}},
		{"in a body", `it("a", () => { const it2 = 1; expect(re.test("x")).toBe(true); it("inner", f) })`, []string{"a"}},
		{"escapes", `it("it's \"quoted\" \u00e9\x41", f); it('don\'t', f)`, []string{`it's "quoted" éA`, "don't"}},
		{"template title", "it(`uses ${a ? `x` : \"}\"} twice`, f)", []string{"uses ${a ? `x` : \"}\"} twice"}},
		{"joined title", `it("a " + "b", f)`, []string{"a b"}},
		{"dynamic title", `for (const c of cases) it(c.title, f); it(name("x", 1), f)`, []string{"c.title", `name("x", 1)`}},
		{"each", `it.each([["(", 1], [")", 2]])("handles %s", f); test.for([1])("for %s", f)`, []string{"handles %s", "for %s"}},
		{"each with types", `it.each<[string, () => void]>([["a", f]])("typed %s", f)`, []string{"typed %s"}},
		{"each as a table", "it.each`\n a | b\n ${1} | ${2}\n`(\"$a and $b\", f)", []string{"$a and $b"}},
		{"describe each", `describe.each([1, 2])("case %i", (n) => { it("a", f) })`, []string{"case %i > a"}},
		{"modifiers", `it.only("a", f); it.concurrent.skip("b", f); it.runIf(process.env.X)("c", f); describe.skipIf(a(b))("d", () => { it("e", f) })`, []string{"a", "b", "c", "d > e"}},
		{"other members", `test.extend({}); test.createUser("no"); a.it("no", f); const test = base.extend<{ a: string }>({})`, nil},
		{"options before the body", `it("a", { timeout: 5 }, async () => {}); it("b", async ({ expect }) => {}, 1000)`, []string{"a", "b"}},
		{"regular expressions", `const r = /["'(]/g; const q = a / b; x.replace(/\/[/"]/, ""); it("a", f)`, []string{"a"}},
		{"brackets in templates", "it(\"a\", () => { f(`}) ${ { a: ')' }.a } `) }); it(\"b\", f)", []string{"a", "b"}},
		{"jsx text", "it(\"a\", () => { render(<p>Don't</p>) });\nit(\"b\", f)", []string{"a", "b"}},
		{"trailing comma and lines", "it(\n\t\"a\",\n\tasync () => {},\n)", []string{"a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, c := range ExtractCases("a.test.ts", tt.src) {
				got = append(got, c.Full())
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExtractCasesPosition(t *testing.T) {
	t.Parallel()
	cases := ExtractCases("a.test.ts", "\n\nit(\"a\", f);\nit.skip(\"b\", f)")
	if len(cases) != 2 || cases[0].Line != 3 || cases[1].Line != 4 || cases[0].Skipped || !cases[1].Skipped {
		t.Errorf("got %+v", cases)
	}
}

func TestExtractSuite(t *testing.T) {
	t.Parallel()
	members := "{ \"create - a\": async () => { x({ \"b\": 1 }) }, \"find - c\": { migrate: { \"d\": {} }, test: async () => {} }, ...tests }"
	for file, src := range map[string]string{
		"packages/test-utils/src/adapter/suites/basic.ts": "return " + members,
		"e2e/adapter/test/x-test-suite.ts":                "export const s = createTestSuite(\"x\", {}, () => (" + members + "))",
		"e2e/adapter/test/x.test.ts":                      "const other = { \"no\": async () => {} }; const s = createTestSuite(\"x\", {}, () => (" + members + ")); testAdapter({ tests: [s()] })",
	} {
		cases := ExtractCases(file, src)
		if len(cases) != 2 || cases[0].Title != "create - a" || cases[1].Title != "find - c" {
			t.Errorf("%s: got %+v", file, cases)
		}
	}
}

// Every line that starts like a test must have been found, unless it is in a
// comment, a string or the body of another test.
func TestCasesOfCheckout(t *testing.T) {
	dir := os.Getenv("UPSTREAM_DIR")
	if dir == "" {
		t.Skip("UPSTREAM_DIR is not set")
	}
	cases, err := Cases(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]map[int]bool{}
	for _, c := range cases {
		if found[c.File] == nil {
			found[c.File] = map[int]bool{}
		}
		found[c.File][c.Line] = true
		if c.Title == "" {
			t.Errorf("%s:%d has no title", c.File, c.Line)
		}
	}
	start := regexp.MustCompile(`^\t*(it|test)(\.(each|for|only|skip|runIf|skipIf))?[<(]`)
	for file, lines := range found {
		src, err := os.ReadFile(dir + "/" + file)
		if err != nil {
			t.Fatal(err)
		}
		missed := 0
		for i, line := range strings.Split(string(src), "\n") {
			if start.MatchString(line) && !lines[i+1] {
				missed++
				t.Logf("%s:%d not extracted: %s", file, i+1, line)
			}
		}
		if missed > 0 {
			t.Errorf("%s: %d lines look like tests but were not extracted", file, missed)
		}
	}
	t.Logf("%d cases in %d files", len(cases), len(found))
}
