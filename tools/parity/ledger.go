package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/upstream"
)

// entry maps one upstream case to Go tests, or to a reason why there is none.
type entry struct {
	File  string `json:"file"`
	Title string `json:"title"`
	// Go names tests as package:Test/subtest, with the package relative to
	// the module.
	Go   names  `json:"go,omitempty"`
	Skip string `json:"skip,omitempty"`
	Note string `json:"note,omitempty"`

	source string // ledger file and position, for messages
}

// names is one test or a list of tests.
type names []string

func (n *names) UnmarshalJSON(data []byte) error {
	if bytes.HasPrefix(data, []byte("[")) {
		return json.Unmarshal(data, (*[]string)(n))
	}
	var one string
	if err := json.Unmarshal(data, &one); err != nil {
		return err
	}
	*n = names{one}
	return nil
}

func (e *entry) String() string { return fmt.Sprintf("%s: %s: %q", e.source, e.File, e.Title) }

// Categories of reasons to skip a case. All but notImplemented take the case
// out of the coverage.
const (
	typeLevel       = "type-level"
	clientOnly      = "client-only"
	runtimeSpecific = "runtime-specific"
	notImplemented  = "not-implemented"
)

func category(reason string) (string, bool) {
	name, text, _ := strings.Cut(reason, ":")
	switch name {
	case typeLevel, clientOnly, runtimeSpecific, notImplemented:
		return name, strings.TrimSpace(text) != ""
	}
	return "", false
}

// loadScope reads the parts of the repository that are left out.
func loadScope(root string) ([]upstream.Area, error) {
	areas, err := upstream.LoadScope(root)
	for _, a := range areas {
		if _, ok := category(a.Skip); !ok {
			return nil, fmt.Errorf("parity/scope.json: %s: bad reason %q", a.Files, a.Skip)
		}
	}
	return areas, err
}

func decode(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// loadLedger reads all entries. Mistakes inside them are problems, not
// errors, so that one run reports all.
func loadLedger(dir string) (entries []*entry, problems []string, err error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, nil, err
	}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, nil, err
		}
		base := filepath.Base(name)
		var list []*entry
		if err := decode(data, &list); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", base, err))
			continue
		}
		for i, e := range list {
			e.source = fmt.Sprintf("%s#%d", base, i+1)
			_, validReason := category(e.Skip)
			switch {
			case e.File == "" || e.Title == "":
				problems = append(problems, e.String()+": file and title are required")
			case (len(e.Go) == 0) == (e.Skip == ""):
				problems = append(problems, e.String()+": needs either go or skip")
			case e.Skip != "" && !validReason:
				problems = append(problems, fmt.Sprintf("%s: reason %q is not \"category: text\" with one of %s, %s, %s, %s", e, e.Skip, typeLevel, clientOnly, runtimeSpecific, notImplemented))
			default:
				entries = append(entries, e)
				continue
			}
		}
	}
	return entries, problems, nil
}

// item is an upstream case with what the ledger says about it.
type item struct {
	*upstream.Case
	module string
	entry  *entry
	area   *upstream.Area
	broken bool // the entry names a test that is missing or failed
}

func (it *item) category() string {
	switch {
	case it.entry != nil && it.entry.Skip != "":
		name, _ := category(it.entry.Skip)
		return name
	case it.entry == nil && it.area != nil:
		name, _ := category(it.area.Skip)
		return name
	}
	return ""
}

type ledger struct {
	items  []*item
	byFile map[string][]*item
	// ahead are entries for cases that only the stable release has.
	ahead []*entry
}

func newLedger(cases []upstream.Case, scope []upstream.Area) *ledger {
	l := &ledger{byFile: map[string][]*item{}}
	for i := range cases {
		it := &item{Case: &cases[i], module: module(cases[i].File)}
		for j := range scope {
			if scope[j].Contains(it.File) {
				it.area = &scope[j]
				break
			}
		}
		l.items = append(l.items, it)
		l.byFile[it.File] = append(l.byFile[it.File], it)
	}
	return l
}

var ordinal = regexp.MustCompile(` #(\d+)$`)

// find returns the cases an entry's title can mean: the plain title, or the
// title after some or all of its describe path. " #2" selects the second of
// several equal ones.
func (l *ledger) find(file, title string) []*item {
	normal := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	search := func(title string) (found []*item) {
		title = normal(title)
		for _, it := range l.byFile[file] {
			if normal(it.Title) == title {
				found = append(found, it)
			}
		}
		if found != nil {
			return found
		}
		for _, it := range l.byFile[file] {
			if full := normal(it.Full()); full == title || strings.HasSuffix(full, upstream.Separator+title) {
				found = append(found, it)
			}
		}
		return found
	}
	if found := search(title); found != nil {
		return found
	}
	if m := ordinal.FindStringSubmatchIndex(title); m != nil {
		found := search(title[:m[0]])
		if n, err := strconv.Atoi(title[m[2]:m[3]]); err == nil && n >= 1 && n <= len(found) {
			return found[n-1 : n]
		}
	}
	return nil
}

// has reports whether there is a case, or for the title "*" a file, that the
// entry can mean.
func (l *ledger) has(e *entry) bool {
	if e.Title == "*" {
		return l.byFile[e.File] != nil
	}
	return l.find(e.File, e.Title) != nil
}

// splitAhead takes the entries out whose case is newer than the stable release
// that the beta is based on, and not in the beta yet. The branch beta has the
// fixes of all stable releases, so the behavior behind them stays. A case that
// base has as well was removed by the beta: its entry is a problem.
func (l *ledger) splitAhead(entries []*entry, stable, base *ledger) (rest []*entry) {
	for _, e := range entries {
		if !l.has(e) && stable.has(e) && !base.has(e) {
			l.ahead = append(l.ahead, e)
		} else {
			rest = append(rest, e)
		}
	}
	return rest
}

// assign gives every entry its case. Several entries with the same title
// take cases with that title in the order of the file.
func (l *ledger) assign(entries []*entry) (problems []string) {
	type key struct{ file, title string }
	groups := map[key][]*entry{}
	var order []key
	for _, e := range entries {
		k := key{e.File, e.Title}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], e)
	}
	// Precise titles go first and take their cases out of the ambiguous ones.
	matches := func(k key) int {
		if k.title == "*" {
			return math.MaxInt
		}
		return len(l.find(k.file, k.title))
	}
	slices.SortStableFunc(order, func(a, b key) int { return cmp.Compare(matches(a), matches(b)) })
	for _, k := range order {
		group := groups[k]
		if k.title == "*" {
			problems = append(problems, l.assignAll(group)...)
			continue
		}
		if l.byFile[k.file] == nil {
			problems = append(problems, group[0].String()+": upstream has no such test file")
			continue
		}
		found := l.find(k.file, k.title)
		if found == nil {
			problems = append(problems, group[0].String()+": upstream has no such case")
			continue
		}
		free := slices.DeleteFunc(slices.Clone(found), func(it *item) bool { return it.entry != nil })
		switch {
		case len(free) == 0:
			problems = append(problems, fmt.Sprintf("%s: already recorded in %s", group[0], found[0].entry.source))
		case len(group) > len(free):
			problems = append(problems, fmt.Sprintf("%s: %d entries for %d cases", group[0], len(group), len(free)))
		case len(group) < len(free):
			var options []string
			for i, it := range free {
				options = append(options, fmt.Sprintf("%q (line %d)", it.Full(), it.Line))
				if i == 4 && len(free) > 5 {
					options = append(options, fmt.Sprintf("and %d more", len(free)-5))
					break
				}
			}
			problems = append(problems, fmt.Sprintf("%s: %d cases have this title, use the describe path or add \" #2\": %s", group[0], len(free), strings.Join(options, ", ")))
		default:
			for i, e := range group {
				free[i].entry = e
			}
		}
	}
	return problems
}

// assignAll handles the title "*", which covers the rest of a file.
func (l *ledger) assignAll(group []*entry) (problems []string) {
	for _, e := range group {
		if len(e.Go) > 0 {
			problems = append(problems, e.String()+": only skip can cover a whole file")
			continue
		}
		items := l.byFile[e.File]
		if items == nil {
			problems = append(problems, e.String()+": upstream has no such test file")
		}
		for _, it := range items {
			if it.entry == nil {
				it.entry = e
			}
		}
	}
	return problems
}

// packages lists the Go packages the entries name.
func (l *ledger) packages() []string {
	set := map[string]bool{}
	add := func(e *entry) {
		for _, name := range e.Go {
			pkg, _, _ := strings.Cut(name, ":")
			set[pkg] = true
		}
	}
	for _, it := range l.items {
		if it.entry != nil {
			add(it.entry)
		}
	}
	for _, e := range l.ahead {
		add(e)
	}
	return slices.Sorted(maps.Keys(set))
}

// verify checks the tests that entries name.
func (l *ledger) verify(tests *goTests) (problems []string) {
	seen := map[string]bool{}
	check := func(e *entry) (ok bool) {
		ok = true
		for _, name := range e.Go {
			if err := tests.check(name); err != nil {
				ok = false
				if message := fmt.Sprintf("%s: %s: %v", e, name, err); !seen[message] {
					seen[message] = true
					problems = append(problems, message)
				}
			}
		}
		return ok
	}
	for _, it := range l.items {
		it.broken = it.entry != nil && !check(it.entry)
	}
	for _, e := range l.ahead {
		check(e)
	}
	return problems
}

// printAhead lists the entries that splitAhead took out.
func (l *ledger) printAhead(out io.Writer) {
	file := ""
	for _, e := range l.ahead {
		if e.File != file {
			file = e.File
			fmt.Fprintln(out, file)
		}
		fmt.Fprintf(out, "  %s\n", e.Title)
	}
	fmt.Fprintf(out, "%d entries are ahead of this version\n", len(l.ahead))
}

func (l *ledger) printMissing(out io.Writer, text string) {
	count, file := 0, ""
	for _, it := range l.items {
		if it.entry != nil || it.area != nil || (text != "all" && !strings.Contains(it.module, text) && !strings.Contains(it.File, text)) {
			continue
		}
		if it.File != file {
			file = it.File
			fmt.Fprintln(out, file)
		}
		fmt.Fprintf(out, "  %d: %s\n", it.Line, it.Full())
		count++
	}
	fmt.Fprintf(out, "%d cases without an entry\n", count)
}

// module groups files for the report: a plugin, a directory of the two large
// packages, or a package.
func module(file string) string {
	parts := strings.Split(file, "/")
	if parts[0] != "packages" || len(parts) < 4 {
		return strings.Join(parts[:min(len(parts)-1, 2)], "/")
	}
	name := parts[1]
	if name != "better-auth" && name != "core" || len(parts) < 5 {
		return name
	}
	if parts[3] == "plugins" && len(parts) > 5 {
		return name + "/plugins/" + parts[4]
	}
	return name + "/" + parts[3]
}
