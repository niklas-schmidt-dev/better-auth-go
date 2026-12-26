package upstream

import (
	"hash/fnv"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Separator joins the titles of nested describe blocks and a case.
const Separator = " > "

// Case is one test case in the upstream repository. A parameterized case
// (it.each) counts once, under its title template.
type Case struct {
	File string // slash-separated, relative to the repository
	// Path holds the titles of the enclosing describe blocks.
	Path  []string
	Title string
	Line  int
	// Skipped cases are disabled upstream.
	Skipped bool
	// Digest changes with the code of the case, but not with its comments and
	// white space.
	Digest uint64
}

// TestFile is a file with test cases.
type TestFile struct {
	Name  string
	Cases []Case
	// Setup is the digest of everything outside of the cases.
	Setup uint64
}

// Full returns the title with its describe path.
func (c *Case) Full() string {
	return strings.Join(append(slices.Clone(c.Path), c.Title), Separator)
}

// Cases reads all test cases of a checkout, ordered by file and line.
func Cases(dir string) ([]Case, error) {
	files, err := TestFiles(dir)
	var cases []Case
	for _, f := range files {
		cases = append(cases, f.Cases...)
	}
	return cases, err
}

// TestFiles reads all files with test cases of a checkout, ordered by name.
func TestFiles(dir string) ([]TestFile, error) {
	var files []TestFile
	err := filepath.WalkDir(dir, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case "node_modules", "dist", ".git", ".next", ".turbo":
				return filepath.SkipDir
			}
			return nil
		}
		relative, err := filepath.Rel(dir, name)
		if err != nil {
			return err
		}
		file := filepath.ToSlash(relative)
		if !isTestFile(file) {
			return nil
		}
		src, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		files = append(files, readTestFile(file, string(src)))
		return nil
	})
	return files, err
}

// Adapter behavior is specified by suites that several test files run:
// createTestSuite("name", {}, () => ({ "title": async () => {} })). The files
// below also build them in helper functions.
func isSuite(file string) bool {
	ok, _ := path.Match("packages/test-utils/src/adapter/suites/*.ts", file)
	return ok
}

func isTestFile(file string) bool {
	for _, suffix := range []string{".test.ts", ".test.tsx", ".spec.ts", "-test-suite.ts"} {
		if strings.HasSuffix(file, suffix) {
			return true
		}
	}
	return isSuite(file)
}

// ExtractCases finds the test cases in one file.
func ExtractCases(file, src string) []Case { return readTestFile(file, src).Cases }

func readTestFile(file, src string) TestFile {
	e := &extractor{file: file, src: src, tokens: lex(src)}
	e.run()
	setup := slices.Clone(e.tokens)
	for i := len(e.ranges) - 1; i >= 0; i-- {
		setup = slices.Delete(setup, e.ranges[i][0], e.ranges[i][1])
	}
	return TestFile{Name: file, Cases: e.cases, Setup: digest(setup)}
}

// digest hashes tokens. Formatters add and remove trailing commas.
func digest(tokens []token) uint64 {
	h := fnv.New64a()
	for i, t := range tokens {
		if t.is(",") && i+1 < len(tokens) && (tokens[i+1].is(")") || tokens[i+1].is("]") || tokens[i+1].is("}")) {
			continue
		}
		h.Write([]byte{byte(t.kind)})
		h.Write([]byte(t.text))
		h.Write([]byte{0})
	}
	return h.Sum64()
}

func (e *extractor) run() {
	if isSuite(e.file) {
		e.suite(0, len(e.tokens))
		return
	}
	e.scan(0, len(e.tokens), nil)
	for i := 0; i+1 < len(e.tokens); i++ {
		if e.tokens[i].kind == identifier && e.tokens[i].text == "createTestSuite" && e.tokens[i+1].is("(") {
			end := e.match(i+1, len(e.tokens))
			e.suite(i+1, end)
			i = end
		}
	}
}

type extractor struct {
	file, src string
	tokens    []token
	cases     []Case
	ranges    [][2]int // the tokens of each case
}

// add records the case in the tokens from i to end.
func (e *extractor) add(i, end int, describes []string, title string, skipped bool) {
	e.ranges = append(e.ranges, [2]int{i, end})
	e.cases = append(e.cases, Case{
		File:    e.file,
		Path:    slices.Clone(describes),
		Title:   title,
		Line:    1 + strings.Count(e.src[:e.tokens[i].start], "\n"),
		Skipped: skipped,
		Digest:  digest(e.tokens[i:end]),
	})
}

// suite collects the members whose value is an async function, or an object
// with a function named test.
func (e *extractor) suite(from, to int) {
	for i := from; i+2 < to; i++ {
		t := e.tokens[i]
		if t.kind != stringLiteral && t.kind != templateLiteral || !e.tokens[i+1].is(":") {
			continue
		}
		value := e.tokens[i+2]
		if value.kind == identifier && value.text == "async" || value.is("{") && e.hasTest(i+2, to) {
			end := e.member(i+2, to)
			e.add(i, end, nil, t.text, false)
			i = end - 1
		}
	}
}

// member returns the index after the value of an object member at i.
func (e *extractor) member(i, to int) int {
	for ; i < to; i++ {
		switch t := e.tokens[i]; {
		case t.is("("), t.is("["), t.is("{"):
			i = e.match(i, to)
		case t.is(","), t.is(")"), t.is("]"), t.is("}"):
			return i
		}
	}
	return to
}

// hasTest reports whether the object at open has a member named test.
func (e *extractor) hasTest(open, to int) bool {
	end := e.match(open, to)
	for i := open + 1; i+1 < end; i++ {
		t := e.tokens[i]
		if t.is("(") || t.is("[") || t.is("{") {
			i = e.match(i, end)
			continue
		}
		if t.kind == identifier && t.text == "test" && (e.tokens[i+1].is(":") || e.tokens[i+1].is("(")) {
			return true
		}
	}
	return false
}

func (e *extractor) scan(from, to int, describes []string) {
	for i := from; i < to; i++ {
		t := e.tokens[i]
		if t.kind != identifier || (i > 0 && e.tokens[i-1].is(".")) {
			continue
		}
		block := t.text == "describe" || t.text == "suite"
		if !block && t.text != "it" && t.text != "test" {
			continue
		}
		open, skipped, ok := e.call(i+1, to)
		if !ok {
			continue
		}
		end := e.match(open, to)
		title, ok := e.title(open+1, end)
		if !ok {
			continue
		}
		if block {
			e.scan(open+1, end, append(slices.Clip(describes), title))
		} else {
			e.add(i, end+1, describes, title, skipped)
		}
		i = end
	}
}

// call follows modifiers such as .only or .each(...) after describe, it or
// test, and returns the index of the parenthesis that opens the call.
func (e *extractor) call(i, to int) (open int, skipped, ok bool) {
	pending := "" // a modifier that takes arguments of its own
	for i < to {
		t := e.tokens[i]
		switch {
		case t.is(".") && i+1 < to && e.tokens[i+1].kind == identifier:
			switch name := e.tokens[i+1].text; name {
			case "only", "concurrent", "sequential", "shuffle", "fails":
			case "skip", "todo":
				skipped = true
			case "each", "for", "runIf", "skipIf":
				pending = name
			default: // test.extend, or a member of something else named test
				return 0, false, false
			}
			i += 2
		case t.is("<"):
			i = e.typeArguments(i, to)
		case t.kind == templateLiteral && pending != "":
			pending = ""
			i++
		case t.is("("):
			if pending == "" {
				return i, skipped, true
			}
			pending = ""
			i = e.match(i, to) + 1
		default:
			return 0, false, false
		}
	}
	return 0, false, false
}

// typeArguments returns the index after the > that closes the < at i.
func (e *extractor) typeArguments(i, to int) int {
	for depth := 0; i < to; i++ {
		switch t := e.tokens[i]; {
		case t.is("<"):
			depth++
		case t.is(">"):
			if depth--; depth == 0 {
				return i + 1
			}
		case t.is("("), t.is("["), t.is("{"):
			i = e.match(i, to)
		}
	}
	return to
}

// match returns the index of the bracket that closes the one at open.
func (e *extractor) match(open, to int) int {
	depth := 0
	for i := open; i < to; i++ {
		if e.tokens[i].kind != punctuation {
			continue
		}
		switch e.tokens[i].text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return to - 1
}

// title reads the first argument of a call: a string, a template, or the
// source of any other expression.
func (e *extractor) title(from, to int) (string, bool) {
	i := from
	for depth := 0; i < to; i++ {
		t := e.tokens[i]
		if t.is("(") || t.is("[") || t.is("{") {
			depth++
		} else if t.is(")") || t.is("]") || t.is("}") {
			depth--
		} else if t.is(",") && depth == 0 {
			break
		}
	}
	if i == from {
		return "", false
	}
	if i == from+1 && (e.tokens[from].kind == stringLiteral || e.tokens[from].kind == templateLiteral) {
		return e.tokens[from].text, true
	}
	// "a" + "b" is one title.
	var b strings.Builder
	concatenation := true
	for j := from; j < i; j++ {
		t := e.tokens[j]
		if (j-from)%2 == 0 && (t.kind == stringLiteral || t.kind == templateLiteral) {
			b.WriteString(t.text)
		} else if (j-from)%2 == 0 || !t.is("+") {
			concatenation = false
			break
		}
	}
	if concatenation && (i-from)%2 == 1 {
		return b.String(), true
	}
	return strings.Join(strings.Fields(e.src[e.tokens[from].start:e.tokens[i-1].end]), " "), true
}
