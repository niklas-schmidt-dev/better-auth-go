package bind

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// objectNode decodes the fields of a struct that come from one source.
type objectNode struct {
	typ      reflect.Type
	fields   []field
	known    map[string]bool
	extra    *extra
	choices  []choice // embedded unions
	options  options
	rules    []rule // of embedded structs, before validate
	validate *validateNode
}

// rule is the Validate method of an embedded struct.
type rule struct {
	index []int
	node  *validateNode
}

type field struct {
	name     string
	index    []int
	node     node
	optional bool
	nullable bool
	omitZero bool // a value field that may be missing
	null     func(dst reflect.Value)
	fallback any // the default, when hasDefault is set
	defaults bool
	fills    bool // only sets a target that is empty
}

// extra collects members without a field.
type extra struct {
	index  []int
	node   *mapNode
	record bool // the object is also checked as a record

	members []member // see Members
	closed  bool     // collects only members
}

type choice struct {
	index []int
	node  node
}

func (n *objectNode) decode(d *decoder, v any, dst reflect.Value) {
	start := len(d.issues)
	m, ok := v.(map[string]any)
	switch {
	case !ok && n.options.record:
		d.wrongType("record", v)
	case !ok:
		d.wrongType("object", v)
	default:
		n.decodeFields(d, m, dst)
	}
	if n.extra != nil && n.extra.record && !ok {
		d.wrongType("record", v)
	}
	for i := range n.choices {
		c := &n.choices[i]
		c.node.decode(d, v, dst.FieldByIndex(c.index))
	}
	for i := range n.rules {
		if r := &n.rules[i]; !d.aborted(start) {
			r.node.run(d, dst.FieldByIndex(r.index))
		}
	}
	if n.validate != nil && !d.aborted(start) {
		n.validate.run(d, dst)
	}
}

func (n *objectNode) decodeFields(d *decoder, m map[string]any, dst reflect.Value) {
	for i := range n.fields {
		f := &n.fields[i]
		v, present := m[f.name]
		if _, missing := v.(js.Undefined); missing {
			present = false
		}
		if !present {
			switch {
			case f.defaults:
				v = f.fallback
			case f.optional:
				continue
			default:
				d.missing(f, dst)
				continue
			}
		}
		target := dst.FieldByIndex(f.index)
		if f.fills && !target.IsZero() {
			target = reflect.New(target.Type()).Elem()
		}
		if v == nil && f.nullable {
			if f.null != nil {
				f.null(target)
			}
			continue
		}
		d.enter(f.name)
		f.node.decode(d, canonical(v), target)
		d.leave()
	}
	if n.extra == nil && !n.options.strict {
		return
	}
	if n.extra != nil && n.extra.closed {
		n.extra.decodeMembers(d, m, dst.FieldByIndex(n.extra.index))
		return
	}
	var unknown []string
	for name := range m {
		if !n.known[name] && (n.options.strict || name != protoKey) {
			unknown = append(unknown, name)
		}
	}
	slices.Sort(unknown)
	if n.options.strict {
		if len(unknown) > 0 {
			d.add(unknownIssue(unknown))
		}
		return
	}
	if len(unknown) == 0 {
		return
	}
	target := dst.FieldByIndex(n.extra.index)
	if target.IsNil() {
		target.Set(reflect.MakeMapWithSize(target.Type(), len(unknown)))
	}
	for _, name := range unknown {
		n.extra.node.set(d, target, name, m[name])
	}
}

func unknownIssue(names []string) Issue {
	label := "Unrecognized key: "
	if len(names) > 1 {
		label = "Unrecognized keys: "
	}
	return Issue{Code: CodeUnrecognizedKeys, Message: label + `"` + strings.Join(names, `", "`) + `"`, Keys: names}
}

// missing reports a required member that is not there.
func (d *decoder) missing(f *field, dst reflect.Value) {
	start := len(d.issues)
	d.enter(f.name)
	f.node.decode(d, js.Undefined{}, reflect.New(dst.FieldByIndex(f.index).Type()).Elem())
	if len(d.issues) == start {
		d.wrongType("nonoptional", js.Undefined{})
	}
	d.leave()
}

func (n *objectNode) encode(src reflect.Value) (any, error) { return n.encodeObject(src) }

func (n *objectNode) encodeObject(src reflect.Value) (map[string]any, error) {
	m := make(map[string]any, len(n.fields))
	if n.extra != nil {
		if err := n.extra.node.encodeInto(m, src.FieldByIndex(n.extra.index)); err != nil {
			return nil, err
		}
	}
	for i := range n.fields {
		f := &n.fields[i]
		v := src.FieldByIndex(f.index)
		if v.Kind() == reflect.Pointer && v.IsNil() && f.optional || f.omitZero && v.IsZero() {
			continue
		}
		if o, ok := addressable(v).Addr().Interface().(optional); ok && !o.Present() {
			continue
		}
		value, err := f.node.encode(v)
		if err != nil {
			return nil, fmt.Errorf("bind: %s: %w", f.name, err)
		}
		m[f.name] = value
	}
	for i := range n.choices {
		v, err := n.choices[i].node.encode(src.FieldByIndex(n.choices[i].index))
		if err != nil {
			return nil, err
		}
		members, _ := v.(map[string]any)
		for name, value := range members {
			m[name] = value
		}
	}
	return m, nil
}

// unionNode tries its alternatives in order.
type unionNode struct {
	alternatives []field // pointers; only index and node are used
	exclusive    bool
	msg          string
}

func (n *unionNode) decode(d *decoder, v any, dst reflect.Value) {
	start := len(d.issues)
	matched := -1
	var match reflect.Value
	var single []Issue // of the only alternative that failed without a type error
	usable := 0
	for i := range n.alternatives {
		a := &n.alternatives[i]
		out := reflect.New(dst.FieldByIndex(a.index).Type()).Elem()
		a.node.decode(d, v, out)
		if len(d.issues) == start {
			if matched >= 0 {
				d.noMatch(n.msg, "Invalid input: more than one option matched")
				return
			}
			matched, match = i, out
			if !n.exclusive {
				break
			}
			continue
		}
		if !d.aborted(start) {
			usable++
			single = slices.Clone(d.issues[start:])
		}
		d.issues = d.issues[:start]
	}
	switch {
	case matched >= 0:
		dst.FieldByIndex(n.alternatives[matched].index).Set(match)
	case usable == 1 && !n.exclusive:
		d.issues = append(d.issues, single...)
	default:
		d.noMatch(n.msg, "Invalid input")
	}
}

func (n *unionNode) encode(src reflect.Value) (any, error) {
	for _, a := range n.alternatives {
		if v := src.FieldByIndex(a.index); !v.IsNil() {
			return a.node.encode(v)
		}
	}
	return map[string]any{}, nil
}
