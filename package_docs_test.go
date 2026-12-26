package betterauth_test

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/doc/comment"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type listedPackage struct {
	ImportPath, Name, Dir, Export, Doc string
	GoFiles                            []string
	Module                             *struct{ Main bool }
}

// docPackages are what the code in a comment may use without an import.
var docPackages = map[string]string{
	"context": "context", "errors": "errors", "fmt": "fmt", "http": "net/http", "log": "log", "os": "os", "slog": "log/slog",
	"strings": "strings", "time": "time",
}

// TestDocs compiles the code in the comments of all packages, in README.md and in
// docs. "..." stands for something left out, and names of the application, such as
// mailer, may be unknown, but not those of a package.
func TestDocs(t *testing.T) {
	t.Parallel()
	cmd := exec.CommandContext(t.Context(), "go", "list", "-e", "-export", "-deps", "-json=ImportPath,Name,Dir,Export,Doc,GoFiles,Module", "./...")
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("go list: %v", err) // a package that does not build fails elsewhere
	}
	exports, ours := map[string]string{}, []listedPackage{}
	names := map[string]string{}
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var p listedPackage
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		exports[p.ImportPath] = p.Export
		if p.Module != nil && p.Module.Main && p.Name != "main" && !strings.Contains(p.ImportPath, "/conformance") {
			ours = append(ours, p)
			if !strings.Contains(p.ImportPath, "/internal/") || names[p.Name] == "" {
				names[p.Name] = p.ImportPath
			}
		}
	}
	fset := token.NewFileSet()
	imports := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) { return os.Open(exports[path]) })
	checked := 0
	for _, p := range ours {
		for _, name := range p.GoFiles {
			file, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, group := range file.Comments {
				for _, code := range codeIn(group) {
					if !strings.Contains(code, p.Name+".") && !strings.Contains(code, "betterauth.") {
						continue // a format, or code of the package itself
					}
					checked++
					if err := compileDoc(imports, names, code); err != nil {
						t.Errorf("%s: %v\n%s", fset.Position(group.Pos()), err, code)
					}
				}
			}
		}
	}
	pages, err := filepath.Glob("docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range append(pages, "README.md") {
		if page == "docs/design.md" {
			continue // sketches
		}
		text, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range fence.FindAllStringSubmatch(string(text), -1) {
			checked++
			if err := compileDoc(imports, names, m[1]); err != nil {
				t.Errorf("%s: %v\n%s", page, err, m[1])
			}
		}
	}
	if checked < 20 {
		t.Errorf("only %d pieces of code were found", checked)
	}
}

func codeIn(group *ast.CommentGroup) (list []string) {
	for _, block := range new(comment.Parser).Parse(group.Text()).Content {
		if c, ok := block.(*comment.Code); ok {
			list = append(list, c.Text)
		}
	}
	return list
}

var (
	fence    = regexp.MustCompile("(?s)```go\n(.*?)\n```")
	leftOut  = regexp.MustCompile(`(?m),? *\.\.\.( *[)}]| //|$)`)
	usedName = regexp.MustCompile(`\b([a-z]\w*)\.[A-Z]`)
	// The errors that something left out or unknown causes.
	expected = regexp.MustCompile(`declared and not used|could not import|and not used$|is not used|missing return|(too many|not enough) return values|` +
		`^undefined: \w+$|has no field or method [a-z]\w*\)$`)
)

// compileFile checks a complete file, which has to compile as it is.
func compileFile(imports types.Importer, code string) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "doc.go", code, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	_, err = (&types.Config{Importer: imports}).Check("doc", fset, []*ast.File{file}, nil)
	return err
}

// compileDoc reports a mistake in code from a comment: statements, declarations, or
// fields of a struct literal. Code with several of them is taken apart at empty lines.
func compileDoc(imports types.Importer, names map[string]string, code string) error {
	if strings.HasPrefix(code, "package ") {
		return compileFile(imports, code)
	}
	code = leftOut.ReplaceAllString(code, "$1")
	var head strings.Builder
	head.WriteString("package doc\nimport \"context\"\nimport \"net/http\"\nimport betterauth \"" + names["betterauth"] + "\"\n")
	seen := map[string]bool{"context": true, "http": true, "betterauth": true}
	for _, m := range usedName.FindAllStringSubmatch(code, -1) {
		name := m[1]
		path := names[name]
		if path == "" {
			path = docPackages[name]
		}
		if path != "" && !seen[name] {
			seen[name] = true
			head.WriteString("import " + name + " \"" + path + "\"\n")
		}
	}
	const (
		handler  = "func _(ctx context.Context, w http.ResponseWriter, r *http.Request) error {\n"
		endpoint = "func _(ctx context.Context, r *betterauth.Request) error {\n"
	)
	var unparsed, mistake error
	for _, form := range [][2]string{
		{handler, "\n}"}, {endpoint, "\n}"}, {"", ""}, {handler + "_ = betterauth.Config{", "\n}\n}"}, {handler + "_ = betterauth.Spec{", "\n}\n}"},
	} {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "doc.go", head.String()+form[0]+code+form[1], parser.SkipObjectResolution)
		if err != nil {
			if unparsed == nil {
				unparsed = err
			}
			continue
		}
		var found error
		conf := types.Config{Importer: imports, Error: func(err error) {
			if e, ok := err.(types.Error); ok && found == nil && !expected.MatchString(e.Msg) {
				found = err
			}
		}}
		_, _ = conf.Check("doc", fset, []*ast.File{file}, nil)
		if found == nil {
			return nil
		}
		if mistake == nil {
			mistake = found
		}
	}
	if mistake != nil {
		return mistake
	}
	pieces := strings.Split(code, "\n\n")
	if len(pieces) == 1 {
		if strings.HasPrefix(code, "$ ") {
			return nil // for a shell
		}
		return unparsed
	}
	for _, piece := range pieces {
		if err := compileDoc(imports, names, piece); err != nil {
			return err
		}
	}
	return nil
}
