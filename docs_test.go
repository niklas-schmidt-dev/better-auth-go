package betterauth_test

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// configFields returns the paths of all settings, as in "Session.ExpiresIn".
func configFields(t reflect.Type, prefix string) []string {
	var out []string
	for f := range t.Fields() {
		path := prefix + f.Name
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		switch {
		case !f.IsExported():
		case ft.Kind() == reflect.Struct && ft.PkgPath() == t.PkgPath() && !slices.Contains([]string{"DatabaseHooks", "ErrorPageConfig"}, ft.Name()),
			ft == reflect.TypeFor[netx.ClientIP]():
			out = append(out, configFields(ft, path+".")...)
		default:
			out = append(out, path)
		}
	}
	return out
}

// TestConfigurationDocs keeps docs/configuration.md in step with Config.
func TestConfigurationDocs(t *testing.T) {
	t.Parallel()
	doc, err := os.ReadFile("docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	fields := configFields(reflect.TypeFor[betterauth.Config](), "")
	named := map[string]bool{}
	name := regexp.MustCompile("`([A-Z][A-Za-z0-9]*(?:\\.[A-Z][A-Za-z0-9]*)*)`")
	for line := range strings.Lines(string(doc)) {
		if strings.HasPrefix(line, "## Tables and columns") {
			break
		}
		cells := strings.Split(line, "|")
		if len(cells) < 5 {
			continue
		}
		for _, cell := range cells[1:3] { // the Go field is in the second, or the first without a counterpart
			for _, m := range name.FindAllStringSubmatch(cell, -1) {
				named[m[1]] = true
				if !slices.Contains(fields, m[1]) {
					t.Errorf("Config has no field %s", m[1])
				}
			}
		}
	}
	for _, f := range fields {
		if !named[f] {
			t.Errorf("%s is not documented", f)
		}
	}
}
