package scim

import (
	"reflect"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

// Op is the kind of a PATCH operation.
type Op string

const (
	Add     Op = "add"
	Replace Op = "replace"
	Remove  Op = "remove"
)

// Operation is one step of a PATCH request, see RFC 7644, section 3.5.2.
type Operation struct {
	Op Op `json:"op" check:"string,lower,oneof=replace add remove" default:"replace"`
	// Path names what the operation changes, such as "active" or
	// `emails[type eq "work"].value`. Without one, Value is an object of
	// attributes.
	Path  *string        `json:"path"`
	Value opt.Value[any] `json:"value"`
}

// Set returns an operation that replaces the value at a path.
func Set(path string, value any) Operation {
	return Operation{Op: Replace, Path: &path, Value: opt.Of(value)}
}

// Append returns an operation that adds a value at a path.
func Append(path string, value any) Operation {
	return Operation{Op: Add, Path: &path, Value: opt.Of(value)}
}

// Unset returns an operation that removes the value at a path.
func Unset(path string) Operation { return Operation{Op: Remove, Path: &path} }

// PatchBody holds the operations of a PATCH request. They apply in their order,
// all or none.
type PatchBody struct {
	Schemas    []string    `json:"schemas" check:"length=1" each:"oneof=urn:ietf:params:scim:api:messages:2.0:PatchOp" msg.length:"schemas must contain only the PatchOp schema"`
	Operations []Operation `json:"Operations"`
}

// NewPatch returns the body of a PATCH request.
func NewPatch(operations ...Operation) PatchBody {
	return PatchBody{Schemas: []string{patchSchema}, Operations: operations}
}

// operation is an Operation whose value keeps the order of its members.
type operation struct {
	op    Op
	path  string // without blanks around it, or "" for none
	value any    // js.Undefined if there is none, which is not the same as null
}

func (o *operation) missing() bool { _, ok := o.value.(js.Undefined); return ok }

// operations returns the steps of a request. Decoding it has lost the order of
// members, so the values come from the body as it was sent, unless a hook has
// changed them.
func operations(r *betterauth.Request, in []Operation) ([]operation, error) {
	var sent []any
	if raw := r.RawBody(); len(raw) > 0 {
		body, err := jsonx.Parse(raw)
		if err != nil {
			return nil, err
		}
		if doc, ok := body.(*jsonx.Object); ok {
			list, _ := doc.Get("Operations")
			sent, _ = list.([]any)
		}
	}
	out := make([]operation, len(in))
	for i, o := range in {
		out[i] = operation{op: o.Op, value: js.Undefined{}}
		if o.Path != nil {
			out[i].path = js.TrimSpace(*o.Path)
		}
		if !o.Value.Present() {
			continue
		}
		if len(sent) == len(in) {
			if doc, ok := sent[i].(*jsonx.Object); ok {
				v, _ := doc.Get("value")
				if reflect.DeepEqual(plain(v), o.Value.Any()) {
					out[i].value = v
					continue
				}
			}
		}
		v, err := ordered(o.Value.Any())
		if err != nil {
			return nil, err
		}
		out[i].value = v
	}
	return out, nil
}

// nullRule says what null means at a path. RFC 7643, section 2.5, makes it equal
// to an attribute that is not assigned, so in a PATCH operation it removes the
// attribute.
type nullRule struct {
	kind nullKind
	// below returns the path of a member, for nullMerges.
	below func(name string) string
}

type nullKind uint8

const (
	nullRemoves nullKind = iota
	nullMerges           // a complex value is merged, so null in it removes a member
	nullEntries          // values are stored as they are, so null in them is left out
	nullIgnored          // the attribute is read-only
	nullRefused
)

// operations returns what null at the path stands for.
func (t nullRule) operations(path string) ([]operation, error) {
	switch t.kind {
	case nullIgnored:
		return nil, nil
	case nullRefused:
		return nil, invalid(InvalidValue, path+" cannot be null")
	}
	return []operation{{op: Remove, path: path, value: js.Undefined{}}}, nil
}

// expandNulls replaces null in the values of operations by operations that remove
// the attribute. They come last, so that they see the other changes.
func expandNulls(list []operation, rule func(path string) nullRule) ([]operation, error) {
	var out []operation
	for _, o := range list {
		steps, err := o.expandNulls(rule)
		if err != nil {
			return nil, err
		}
		out = append(out, steps...)
	}
	return out, nil
}

func (o operation) expandNulls(rule func(path string) nullRule) ([]operation, error) {
	asIs := []operation{o}
	if o.op == Remove {
		return asIs, nil
	}
	t := nullRule{kind: nullMerges, below: func(name string) string { return name }}
	doc, _ := o.value.(*jsonx.Object)
	if o.path != "" {
		t = rule(o.path)
		if o.value == nil {
			return t.operations(o.path)
		}
		doc = singleObject(o.value)
	}
	switch {
	case t.kind == nullEntries:
		asIs[0].value = withoutNulls(o.value, 0)
		return asIs, nil
	case t.kind != nullMerges || doc == nil:
		return asIs, nil
	}
	kept, removals, err := splitNulls(doc, t.below, rule)
	if err != nil {
		return nil, err
	}
	// An object that was empty from the start stays, to be refused or ignored.
	if kept.Len() == 0 && doc.Len() > 0 {
		return removals, nil
	}
	asIs[0].value = wrapLike(o.value, kept)
	return append(asIs, removals...), nil
}

// singleObject returns an object, or the only one in a list.
func singleObject(v any) *jsonx.Object {
	doc, _ := single(v).(*jsonx.Object)
	return doc
}

// wrapLike puts doc into a list if original was one.
func wrapLike(original any, doc *jsonx.Object) any {
	if _, ok := original.([]any); ok {
		return []any{doc}
	}
	return doc
}

// splitNulls separates the members that are null from the others.
func splitNulls(doc *jsonx.Object, below func(string) string, rule func(string) nullRule) (kept *jsonx.Object, removals []operation, err error) {
	kept = &jsonx.Object{}
	for name, v := range doc.All() {
		switch v.(type) {
		case bool, string, float64:
			kept.Set(name, v)
			continue
		}
		path := below(name)
		t := rule(path)
		if v == nil {
			steps, err := t.operations(path)
			if err != nil {
				return nil, nil, err
			}
			removals = append(removals, steps...)
			continue
		}
		inner := singleObject(v)
		if t.kind == nullMerges && inner != nil {
			nested, more, err := splitNulls(inner, t.below, rule)
			if err != nil {
				return nil, nil, err
			}
			removals = append(removals, more...)
			if nested.Len() > 0 || inner.Len() == 0 {
				kept.Set(name, wrapLike(v, nested))
			}
			continue
		}
		if t.kind == nullEntries {
			v = withoutNulls(v, 0)
		}
		kept.Set(name, v)
	}
	return kept, removals, nil
}

// textValue reads a value that has to be a string with content.
func textValue(v any, attribute string) (string, error) {
	s, _ := single(v).(string)
	if s = js.TrimSpace(s); s == "" {
		return "", invalid(InvalidValue, attribute+" must be a non-empty string")
	}
	return s, nil
}

func isReadOnly(attribute string) error { return invalid(Mutability, attribute+" is read-only") }

// isCommonReadOnly reports whether a lowercase path is an attribute that only the
// server sets.
func isCommonReadOnly(path string) bool {
	return slices.Contains([]string{"id", "schemas", "meta"}, path) || strings.HasPrefix(path, "meta.")
}
