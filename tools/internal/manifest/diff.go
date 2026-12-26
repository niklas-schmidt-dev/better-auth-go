// Package manifest compares the manifests that upstream/extract writes.
package manifest

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
)

// Manifest is the decoded content of a manifest.json file. The differ needs
// its shape only down to the level at which changes are reported.
type Manifest map[string]any

// Load reads a manifest.
func Load(name string) (Manifest, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return m, nil
}

// Version returns the Better Auth version the manifest describes.
func (m Manifest) Version() string {
	v, _ := m["version"].(string)
	return v
}

// Change is one difference between two manifests.
type Change struct {
	// Section is a heading, such as "oauth-provider: endpoints".
	Section string
	// Name is the endpoint, column, error code or other thing that differs.
	Name   string
	Kind   Kind
	Detail []string
}

// Kind tells what happened to a thing.
type Kind string

const (
	Added   Kind = "added"
	Removed Kind = "removed"
	Changed Kind = "changed"
)

// Diff lists the changes from one manifest to another in a stable order.
func Diff(from, to Manifest) []Change {
	d := &differ{}
	before, after := object(from["core"]), object(to["core"])
	d.part("core", before, after)
	for _, name := range []string{"http", "https", "crossSubDomain", "other"} {
		d.things("core: cookies ("+name+")", object(object(before["cookies"])[name]), object(object(after["cookies"])[name]))
	}

	before, after = object(from["plugins"]), object(to["plugins"])
	d.things("plugins", names(before), names(after))
	for _, id := range keys(before, after) {
		x, y := object(before[id]), object(after[id])
		if x == nil || y == nil {
			// Everything in a new plugin is new. Its size says enough.
			continue
		}
		d.things(id+": error codes", object(x["errorCodes"]), object(y["errorCodes"]))
		d.things(id+": cookies", object(x["cookies"]), object(y["cookies"]))
		x, y = object(x["configurations"]), object(y["configurations"])
		for _, configuration := range keys(x, y) {
			title := id
			if configuration != "default" {
				title += " (" + configuration + ")"
			}
			d.part(title, object(x[configuration]), object(y[configuration]))
		}
	}
	d.things("social providers", object(from["socialProviders"]), object(to["socialProviders"]))
	return d.changes
}

type differ struct{ changes []Change }

// part compares endpoints, tables, limits and the remaining members of the
// core or of one configuration of a plugin.
func (d *differ) part(title string, before, after map[string]any) {
	d.things(title+": endpoints", object(before["endpoints"]), object(after["endpoints"]))
	d.things(title+": error codes", object(before["errorCodes"]), object(after["errorCodes"]))
	d.tables(title+": tables", object(before["tables"]), object(after["tables"]))
	d.things(title+": rate limits", object(before["rateLimits"]), object(after["rateLimits"]))
	rest := func(m map[string]any) map[string]any {
		m = maps.Clone(m)
		for _, key := range []string{"endpoints", "errorCodes", "tables", "rateLimits", "cookies"} {
			delete(m, key)
		}
		return m
	}
	d.things(title+": other", rest(before), rest(after))
}

func (d *differ) tables(section string, before, after map[string]any) {
	flatten := func(tables map[string]any) map[string]any {
		out := map[string]any{}
		for table, value := range tables {
			attributes := maps.Clone(object(value))
			for column, value := range object(attributes["columns"]) {
				out[table+"."+column] = value
			}
			delete(attributes, "columns")
			out[table] = attributes
		}
		return out
	}
	d.things(section, flatten(before), flatten(after))
}

func (d *differ) things(section string, before, after map[string]any) {
	for _, name := range keys(before, after) {
		x, inBefore := before[name]
		y, inAfter := after[name]
		change := Change{Section: section, Name: name}
		switch {
		case !inBefore:
			change.Kind, change.Detail = Added, describe(y)
		case !inAfter:
			change.Kind, change.Detail = Removed, describe(x)
		case reflect.DeepEqual(x, y):
			continue
		default:
			change.Kind, change.Detail = Changed, compare("", x, y)
		}
		d.changes = append(d.changes, change)
	}
}

// describe summarizes a new or removed thing in one line.
func describe(v any) []string {
	m := object(v)
	if m == nil {
		return []string{text(v)}
	}
	if path, ok := m["path"]; ok { // an endpoint
		var methods []string
		for _, method := range array(m["methods"]) {
			methods = append(methods, fmt.Sprint(method))
		}
		line := strings.Join(methods, "|") + " "
		if path == nil {
			line += "(server only)"
		} else {
			line += fmt.Sprint(path)
		}
		lines := []string{line}
		for _, input := range []string{"body", "query"} {
			if members := object(object(m[input])["properties"]); len(members) > 0 {
				lines = append(lines, input+": "+strings.Join(slices.Sorted(maps.Keys(members)), ", "))
			}
		}
		return lines
	}
	return []string{text(v)}
}

// compare lists the members that differ, with their path.
func compare(path string, x, y any) []string {
	if reflect.DeepEqual(x, y) {
		return nil
	}
	a, b := object(x), object(y)
	if a != nil && b != nil {
		var out []string
		for _, key := range keys(a, b) {
			child := strings.TrimPrefix(path+"."+key, ".")
			u, inA := a[key]
			v, inB := b[key]
			switch {
			case !inA:
				out = append(out, fmt.Sprintf("%s: added %s", child, text(v)))
			case !inB:
				out = append(out, fmt.Sprintf("%s: removed %s", child, text(u)))
			default:
				out = append(out, compare(child, u, v)...)
			}
		}
		return out
	}
	prefix := path
	if prefix != "" {
		prefix += ": "
	}
	if added, removed, ok := compareSets(array(x), array(y)); ok {
		line := prefix
		if len(added) > 0 {
			line += "added " + strings.Join(added, ", ")
		}
		if len(removed) > 0 {
			if len(added) > 0 {
				line += "; "
			}
			line += "removed " + strings.Join(removed, ", ")
		}
		return []string{line}
	}
	return []string{fmt.Sprintf("%s%s → %s", prefix, text(x), text(y))}
}

// compareSets compares lists of strings, whose order rarely matters.
func compareSets(x, y []any) (added, removed []string, ok bool) {
	set := func(list []any) map[string]bool {
		out := map[string]bool{}
		for _, v := range list {
			s, isString := v.(string)
			if !isString {
				return nil
			}
			out[s] = true
		}
		return out
	}
	a, b := set(x), set(y)
	if a == nil || b == nil || x == nil || y == nil {
		return nil, nil, false
	}
	for _, s := range slices.Sorted(maps.Keys(b)) {
		if !a[s] {
			added = append(added, s)
		}
	}
	for _, s := range slices.Sorted(maps.Keys(a)) {
		if !b[s] {
			removed = append(removed, s)
		}
	}
	return added, removed, len(added)+len(removed) > 0
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func array(v any) []any {
	a, _ := v.([]any)
	return a
}

// names keeps the keys and replaces each plugin with its package.
func names(plugins map[string]any) map[string]any {
	out := map[string]any{}
	for id, plugin := range plugins {
		out[id] = object(plugin)["package"]
	}
	return out
}

func keys(objects ...map[string]any) []string {
	set := map[string]bool{}
	for _, m := range objects {
		for key := range m {
			set[key] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

func text(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	const limit = 160
	if s := string(data); len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(string(data[:limit]), "") + "..."
}

// WriteMarkdown writes the changes as nested lists.
func WriteMarkdown(w io.Writer, changes []Change) error {
	if len(changes) == 0 {
		_, err := fmt.Fprintln(w, "No changes.")
		return err
	}
	section := ""
	var b strings.Builder
	for _, c := range changes {
		if c.Section != section {
			if section != "" {
				b.WriteByte('\n')
			}
			section = c.Section
			fmt.Fprintf(&b, "**%s**\n\n", section)
		}
		fmt.Fprintf(&b, "- %s `%s`", c.Kind, c.Name)
		if len(c.Detail) == 1 {
			fmt.Fprintf(&b, ": %s", code(c.Detail[0]))
		}
		b.WriteByte('\n')
		if len(c.Detail) > 1 {
			for _, line := range c.Detail {
				fmt.Fprintf(&b, "  - %s\n", code(line))
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func code(s string) string { return "`" + strings.ReplaceAll(s, "`", "'") + "`" }
