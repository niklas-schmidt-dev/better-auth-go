package bind

import (
	"encoding/json/jsontext"
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// decoder collects the issues of one input.
type decoder struct {
	issues []Issue
	path   []step
}

// step is a member name, or an index when name is unset.
type step struct {
	name  string
	index int // -1 for a name
}

func (d *decoder) enter(name string) { d.path = append(d.path, step{name, -1}) }
func (d *decoder) leave()            { d.path = d.path[:len(d.path)-1] }

// maxIssues bounds the size of an error, which a long list of wrong values would
// otherwise blow up to many times the size of the request.
const maxIssues = 1000

// add records an issue. Its path is relative to the current value.
func (d *decoder) add(i Issue) {
	if len(d.issues) >= maxIssues {
		return
	}
	if len(d.path) > 0 || i.Path != nil {
		path := make(Path, 0, len(d.path)+len(i.Path))
		for _, s := range d.path {
			if s.index >= 0 {
				path = append(path, s.index)
			} else {
				path = append(path, s.name)
			}
		}
		i.Path = append(path, i.Path...)
	}
	d.issues = append(d.issues, i)
}

func (d *decoder) aborted(start int) bool {
	return slices.ContainsFunc(d.issues[start:], func(i Issue) bool { return i.effect != proceed })
}

func (d *decoder) stopped(start int) bool {
	return slices.ContainsFunc(d.issues[start:], func(i Issue) bool { return i.effect == stop })
}

func (d *decoder) error(in string) *Error { return &Error{In: in, Issues: d.issues} }

func (d *decoder) wrongType(expected string, v any) { d.add(typeIssue(expected, v, skip)) }

func typeIssue(expected string, v any, e effect) Issue {
	received := typeName(v)
	return Issue{
		Code: CodeInvalidType, Expected: expected, Received: received, effect: e,
		Message: "Invalid input: expected " + expected + ", received " + received,
	}
}

func typeName(v any) string {
	switch v := v.(type) {
	case js.Undefined:
		return "undefined"
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return js.FormatNumber(v)
		}
		return "number"
	case []any:
		return "array"
	case time.Time:
		return "Date"
	}
	return "object"
}

// canonical turns values that Go code put into the input, such as an int or a
// []string, into the types JSON decoding produces.
func canonical(v any) any {
	switch v := v.(type) {
	case nil, bool, string, float64, []any, map[string]any, time.Time, js.Undefined:
		return v
	}
	return canonicalSlow(reflect.ValueOf(v), 0)
}

func canonicalSlow(v reflect.Value, depth int) any {
	if depth > 100 {
		return nil
	}
	if v.IsValid() && v.CanInterface() {
		switch v := v.Interface().(type) {
		case time.Time:
			return v
		case interface{ Any() any }: // opt.Value
			return canonical(v.Any())
		}
	}
	switch v.Kind() {
	case reflect.Bool:
		return v.Bool()
	case reflect.String:
		return v.String()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return float64(v.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return float64(v.Uint())
	case reflect.Float32, reflect.Float64:
		return v.Float()
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return canonicalSlow(v.Elem(), depth+1)
	case reflect.Slice, reflect.Array:
		list := make([]any, v.Len())
		for i := range list {
			list[i] = canonicalSlow(v.Index(i), depth+1)
		}
		return list
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String {
			break
		}
		m := make(map[string]any, v.Len())
		for iter := v.MapRange(); iter.Next(); {
			m[iter.Key().String()] = canonicalSlow(iter.Value(), depth+1)
		}
		return m
	case reflect.Struct:
		if text, err := jsonx.Marshal(v.Interface()); err == nil {
			if tree, err := jsonx.Decode(text); err == nil {
				return tree
			}
		}
	}
	return nil
}

// node decodes one value. v is never a named type; js.Undefined stands for a
// missing value. dst is settable.
type node interface {
	decode(d *decoder, v any, dst reflect.Value)
	encode(src reflect.Value) (any, error)
	schema(outer []*objectNode) *Schema // outer are the structs around it
}

type stringNode struct {
	checks  []check
	enum    *check // set when oneof takes the place of the type check
	coerce  bool
	typeMsg string
}

func (n *stringNode) decode(d *decoder, v any, dst reflect.Value) {
	start := len(d.issues)
	if n.enum != nil {
		if !d.checkOneOf(n.enum, v) {
			return
		}
	} else if n.coerce {
		v = js.String(v)
	}
	s, ok := v.(string)
	if !ok {
		issue := typeIssue("string", v, skip)
		if n.typeMsg != "" {
			issue.Message = n.typeMsg
		}
		d.add(issue)
	}
	if len(n.checks) > 0 {
		s = d.checkString(n.checks, v, s, start)
	}
	if ok {
		dst.SetString(s)
	}
}

func (n *stringNode) encode(src reflect.Value) (any, error) { return src.String(), nil }

type numberNode struct {
	checks []check
	enum   *check
	coerce bool
}

func (n *numberNode) decode(d *decoder, v any, dst reflect.Value) {
	start := len(d.issues)
	if n.enum != nil {
		if !d.checkOneOf(n.enum, v) {
			return
		}
	} else if n.coerce {
		v = js.Number(v)
	}
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
		d.wrongType("number", v)
		return
	}
	d.checkNumber(n.checks, v, f, start)
	if len(d.issues) > start {
		return
	}
	switch dst.Kind() {
	case reflect.Float32, reflect.Float64:
		dst.SetFloat(f)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		dst.SetUint(uint64(f))
	default:
		dst.SetInt(int64(f))
	}
}

func (n *numberNode) encode(src reflect.Value) (any, error) { return canonicalSlow(src, 0), nil }

type boolNode struct {
	enum   *check
	coerce bool
}

func (n *boolNode) decode(d *decoder, v any, dst reflect.Value) {
	if n.enum != nil {
		if !d.checkOneOf(n.enum, v) {
			return
		}
	} else if n.coerce {
		v = js.Bool(v)
	}
	b, ok := v.(bool)
	if !ok {
		d.wrongType("boolean", v)
		return
	}
	dst.SetBool(b)
}

func (n *boolNode) encode(src reflect.Value) (any, error) { return src.Bool(), nil }

type timeNode struct{}

func (timeNode) decode(d *decoder, v any, dst reflect.Value) {
	t, ok := v.(time.Time)
	if !ok {
		d.wrongType("date", v)
		return
	}
	dst.Set(reflect.ValueOf(t).Convert(dst.Type()))
}

func (timeNode) encode(src reflect.Value) (any, error) {
	return src.Convert(reflect.TypeFor[time.Time]()).Interface(), nil
}

// anyNode keeps the value as it is.
type anyNode struct {
	types []string // accepted types, any when empty
	never *check
	msg   string
	raw   bool // for jsontext.Value
}

func (n *anyNode) decode(d *decoder, v any, dst reflect.Value) {
	if n.never != nil {
		d.fail(n.never, typeIssue("never", v, skip))
		return
	}
	if _, missing := v.(js.Undefined); missing && len(n.types) == 0 {
		return // the caller reports it
	}
	if len(n.types) > 0 && !slices.ContainsFunc(n.types, func(t string) bool { return isType(v, t) }) {
		if len(n.types) == 1 && n.msg == "" {
			d.wrongType(n.types[0], v)
		} else {
			d.noMatch(n.msg, "Invalid input")
		}
		return
	}
	if n.raw {
		text, err := jsonx.Marshal(v)
		if err != nil {
			d.add(Issue{Code: CodeCustom, Message: "Invalid input", effect: skip})
			return
		}
		dst.SetBytes(text)
		return
	}
	if v != nil {
		dst.Set(reflect.ValueOf(v))
	}
}

func isType(v any, name string) bool {
	switch name {
	case "string[]", "number[]":
		list, ok := v.([]any)
		return ok && !slices.ContainsFunc(list, func(e any) bool { return !isType(canonical(e), name[:6]) })
	}
	return typeName(v) == name
}

var rawType = reflect.TypeFor[jsontext.Value]()

var anyTypes = []string{"string", "number", "boolean", "object", "array", "null", "string[]", "number[]"}

func (n *anyNode) encode(src reflect.Value) (any, error) {
	if n.raw {
		if src.Len() == 0 {
			return nil, nil
		}
		return jsonx.Decode(src.Bytes())
	}
	return canonical(src.Interface()), nil
}

// customNode is a type that decodes itself.
type customNode struct {
	typ   reflect.Type
	guard *anyNode // checks the type of the value first, if set
}

func (n *customNode) decode(d *decoder, v any, dst reflect.Value) {
	if n.guard != nil {
		start := len(d.issues)
		n.guard.decode(d, v, reflect.New(anyType).Elem())
		if len(d.issues) > start {
			return
		}
	}
	if _, missing := v.(js.Undefined); missing {
		return // the caller reports it
	}
	if err := dst.Addr().Interface().(Unmarshaler).UnmarshalValue(v); err != nil {
		for _, issue := range issuesOf(err, skip) {
			if issue.effect == proceed {
				issue.effect = skip
			}
			d.add(issue)
		}
	}
}

func (n *customNode) encode(src reflect.Value) (any, error) {
	text, err := jsonx.Marshal(src.Interface())
	if err != nil {
		return nil, err
	}
	return jsonx.Decode(text)
}

type listNode struct {
	elem   node
	null   bool // elements may be null
	checks []check
	single bool
	msg    string
}

func (n *listNode) decode(d *decoder, v any, dst reflect.Value) {
	if !n.single {
		n.decodeList(d, v, dst)
		return
	}
	// A choice between one element and a list. The issues of the only
	// alternative with the right type explain the problem best.
	start := len(d.issues)
	one := reflect.New(dst.Type().Elem()).Elem()
	n.elem.decode(d, v, one)
	_, missing := v.(js.Undefined)
	if !missing && len(d.issues) == start {
		list := reflect.MakeSlice(dst.Type(), 1, 1)
		list.Index(0).Set(one)
		dst.Set(list)
		return
	}
	first := slices.Clone(d.issues[start:])
	firstAborted := missing || d.aborted(start)
	d.issues = d.issues[:start]
	n.decodeList(d, v, dst)
	if len(d.issues) == start {
		return
	}
	if listAborted := d.aborted(start); listAborted == firstAborted {
		d.issues = d.issues[:start]
		d.noMatch(n.msg, "Invalid input")
	} else if listAborted {
		d.issues = append(d.issues[:start], first...)
	}
}

// unwrapNode takes the element of a list that has only one.
type unwrapNode struct{ node }

func (n *unwrapNode) decode(d *decoder, v any, dst reflect.Value) {
	if list, ok := v.([]any); ok && len(list) == 1 {
		v = canonical(list[0])
	}
	n.node.decode(d, v, dst)
}

// noMatch reports a value none of several alternatives accepts.
func (d *decoder) noMatch(custom, message string) {
	if custom != "" {
		message = custom
	}
	d.add(Issue{Code: CodeInvalidUnion, Message: message, effect: skip})
}

func (n *listNode) decodeList(d *decoder, v any, dst reflect.Value) {
	start := len(d.issues)
	list, ok := v.([]any)
	if !ok {
		d.wrongType("array", v)
		d.checkList(n.checks, v, start)
		return
	}
	// A list that is too long fails before its elements are looked at.
	for i := range n.checks {
		c := &n.checks[i]
		if limit, ok := c.cap(); ok && len(list) > limit {
			d.checkSize(c, float64(len(list)), "array", stop)
			return
		}
	}
	out := reflect.MakeSlice(dst.Type(), len(list), len(list))
	for i, item := range list {
		if item == nil && n.null {
			continue
		}
		d.path = append(d.path, step{index: i})
		n.elem.decode(d, canonical(item), out.Index(i))
		d.leave()
	}
	d.checkList(n.checks, v, start)
	dst.Set(out)
}

func (n *listNode) encode(src reflect.Value) (any, error) {
	list := make([]any, src.Len())
	for i := range list {
		if n.null && isNil(src.Index(i)) {
			continue
		}
		v, err := n.elem.encode(src.Index(i))
		if err != nil {
			return nil, err
		}
		list[i] = v
	}
	return list, nil
}

func isNil(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice:
		return v.IsNil()
	}
	return false
}

type mapNode struct {
	elem   node
	null   bool
	direct bool // map[string]any, which needs no decoding
}

// protoKey is never kept as a member of an open object: JavaScript treats it as
// the prototype.
const protoKey = "__proto__"

func (n *mapNode) decode(d *decoder, v any, dst reflect.Value) {
	m, ok := v.(map[string]any)
	if !ok {
		d.wrongType("record", v)
		return
	}
	out := reflect.MakeMapWithSize(dst.Type(), len(m))
	if n.direct {
		for name, v := range m {
			if name != protoKey {
				out.SetMapIndex(reflect.ValueOf(name).Convert(dst.Type().Key()), anyValue(v))
			}
		}
		dst.Set(out)
		return
	}
	for _, name := range sortedKeys(m) {
		n.set(d, out, name, m[name])
	}
	dst.Set(out)
}

var anyType = reflect.TypeFor[any]()

func anyValue(v any) reflect.Value {
	if v == nil {
		return reflect.Zero(anyType)
	}
	return reflect.ValueOf(v)
}

// set decodes one member into the map out.
func (n *mapNode) set(d *decoder, out reflect.Value, name string, v any) {
	if name == protoKey {
		return
	}
	item := reflect.New(out.Type().Elem()).Elem()
	if v != nil || !n.null {
		d.enter(name)
		n.elem.decode(d, canonical(v), item)
		d.leave()
	}
	out.SetMapIndex(reflect.ValueOf(name).Convert(out.Type().Key()), item)
}

func (n *mapNode) encode(src reflect.Value) (any, error) {
	m := make(map[string]any, src.Len())
	return m, n.encodeInto(m, src)
}

func (n *mapNode) encodeInto(m map[string]any, src reflect.Value) error {
	for iter := src.MapRange(); iter.Next(); {
		name, item := iter.Key().String(), iter.Value()
		if n.null && isNil(item) || item.Kind() == reflect.Interface && item.IsNil() {
			m[name] = nil
			continue
		}
		v, err := n.elem.encode(item)
		if err != nil {
			return err
		}
		m[name] = v
	}
	return nil
}

type pointerNode struct{ elem node }

func (n *pointerNode) decode(d *decoder, v any, dst reflect.Value) {
	p := reflect.New(dst.Type().Elem())
	n.elem.decode(d, v, p.Elem())
	dst.Set(p)
}

func (n *pointerNode) encode(src reflect.Value) (any, error) {
	if src.IsNil() {
		return nil, nil
	}
	return n.elem.encode(src.Elem())
}

// optional is implemented by *opt.Value.
type optional interface {
	Alloc() any
	SetNull()
	IsNull() bool
	Present() bool
}

type optNode struct{ elem node }

func (n *optNode) decode(d *decoder, v any, dst reflect.Value) {
	n.elem.decode(d, v, reflect.ValueOf(dst.Addr().Interface().(optional).Alloc()).Elem())
}

func (n *optNode) encode(src reflect.Value) (any, error) {
	o := addressable(src).Addr().Interface().(optional)
	if !o.Present() || o.IsNull() {
		return nil, nil
	}
	return n.elem.encode(reflect.ValueOf(o.Alloc()).Elem())
}

// addressable returns v, or a copy of it that has an address.
func addressable(v reflect.Value) reflect.Value {
	if v.CanAddr() {
		return v
	}
	c := reflect.New(v.Type()).Elem()
	c.Set(v)
	return c
}

// validateNode calls Validate once everything else about the value is right.
type validateNode struct {
	node
	pointer bool // the method has a pointer receiver
}

func (n *validateNode) decode(d *decoder, v any, dst reflect.Value) {
	start := len(d.issues)
	n.node.decode(d, v, dst)
	if _, missing := v.(js.Undefined); !missing && !d.aborted(start) {
		n.run(d, dst)
	}
}

func (n *validateNode) run(d *decoder, dst reflect.Value) {
	if n.pointer {
		dst = dst.Addr()
	}
	if err := dst.Interface().(Validator).Validate(); err != nil {
		for _, issue := range issuesOf(err, proceed) {
			d.add(issue)
		}
	}
}
