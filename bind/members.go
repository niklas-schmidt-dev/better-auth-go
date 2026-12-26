package bind

import (
	"fmt"
	"reflect"
	"slices"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Member is a member of an input object whose name and type are only known at
// run time, such as a column that an application adds to a table.
type Member struct {
	Name string
	// Type is string, float64, bool, time.Time, []string, []float64 or any.
	Type reflect.Type
	// Optional members may be missing. Nullable ones may also be null.
	Optional bool
	Nullable bool
	Doc      string
}

// Members declares further members of the body or, with a path, of an object in
// it. The map tagged ",embed" of that object receives them and no longer
// collects unknown members. Names the struct has a field for are skipped.
func Members(path string, members ...Member) Option {
	return Option{members: &memberOption{path, members}}
}

type memberOption struct {
	path    string
	members []Member
}

func (p *Plan[T]) addMembers(o *memberOption) error {
	t := reflect.TypeFor[T]()
	if p.body == nil {
		return fmt.Errorf("bind: %v is no struct", t)
	}
	n := p.body
	if o.path != "" {
		i := slices.IndexFunc(n.fields, func(f field) bool { return f.name == o.path })
		if i < 0 {
			return fmt.Errorf("bind: %v has no body member %q", t, o.path)
		}
		if n = objectOf(n.fields[i].node); n == nil {
			return fmt.Errorf("bind: member %q of %v is no struct", o.path, t)
		}
	}
	if n.extra == nil || !n.extra.node.direct {
		return fmt.Errorf("bind: %v has no map[string]any for the members at %q", t, o.path)
	}
	n.extra.closed = true
	for _, m := range o.members {
		if n.known[m.Name] {
			continue
		}
		var tg tags
		if m.Type == anyType {
			tg.words = []word{{name: "type", value: "string|number|boolean|null|array|object", hasValue: true}}
		}
		c := &compiler{structs: map[reflect.Type]*objectNode{}}
		elem, err := c.node(m.Type, tg)
		if err != nil {
			return fmt.Errorf("bind: member %q: %w", m.Name, err)
		}
		n.known[m.Name] = true
		n.extra.members = append(n.extra.members, member{m, describe(elem, m.Doc, m.Nullable)})
	}
	return nil
}

type member struct {
	Member
	node node
}

func (m *member) mayMiss() bool { return m.Optional || m.Nullable }

// objectOf returns the struct behind pointers and descriptions.
func objectOf(n node) *objectNode {
	switch n := n.(type) {
	case *objectNode:
		return n
	case *pointerNode:
		return objectOf(n.elem)
	case *describedNode:
		return objectOf(n.node)
	case *validateNode:
		return objectOf(n.node)
	}
	return nil
}

// decodeMembers puts the declared members into the map dst.
func (e *extra) decodeMembers(d *decoder, in map[string]any, dst reflect.Value) {
	for i := range e.members {
		m := &e.members[i]
		v, present := in[m.Name]
		if _, missing := v.(js.Undefined); missing || !present {
			if m.mayMiss() {
				continue
			}
			v = js.Undefined{}
		}
		if v = canonical(v); v != nil || !m.Nullable {
			start := len(d.issues)
			d.enter(m.Name)
			m.node.decode(d, v, reflect.New(m.Type).Elem())
			d.leave()
			if len(d.issues) > start {
				continue
			}
		}
		if dst.IsNil() {
			dst.Set(reflect.MakeMap(dst.Type()))
		}
		dst.SetMapIndex(reflect.ValueOf(m.Name).Convert(dst.Type().Key()), anyValue(v))
	}
}
