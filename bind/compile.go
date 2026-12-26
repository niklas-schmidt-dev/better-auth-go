package bind

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

type source uint8

const (
	inBody source = iota
	inQuery
	inPath
)

var sourceTags = [...]string{inBody: "json", inQuery: "query", inPath: "path"}

// compiler turns types into nodes. Struct types are shared, which also ties the
// knot for recursive ones.
type compiler struct {
	structs map[reflect.Type]*objectNode
}

// tags are the struct tags that apply to a value.
type tags struct {
	words   []word              // from check or each
	msg     func(string) string // message for a constraint
	each    *tags
	typeMsg string // for a value of the wrong type
}

// word is one entry of a check tag.
type word struct {
	name, value string
	hasValue    bool
}

func parseWords(tag string) ([]word, error) {
	var words []word
	for tag != "" {
		var w word
		end := strings.IndexAny(tag, ",=")
		if end < 0 {
			end = len(tag)
		}
		w.name, tag = strings.TrimSpace(tag[:end]), tag[end:]
		if strings.HasPrefix(tag, "=") {
			w.hasValue, tag = true, tag[1:]
			if strings.HasPrefix(tag, "'") {
				// The value ends at a quote before a comma or the end.
				end := strings.Index(tag[1:], "',")
				if end < 0 {
					if len(tag) < 2 || !strings.HasSuffix(tag, "'") {
						return nil, fmt.Errorf("unterminated quote in %q", tag)
					}
					end = len(tag) - 2
				}
				w.value, tag = tag[1:end+1], tag[end+2:]
			} else {
				w.value, _, _ = strings.Cut(tag, ",")
				tag = tag[len(w.value):]
			}
		}
		if w.name == "" {
			return nil, errors.New("empty constraint")
		}
		words = append(words, w)
		if tag == "," {
			return nil, errors.New("empty constraint")
		}
		tag = strings.TrimPrefix(tag, ",")
	}
	return words, nil
}

// take removes a flag from the words and reports whether it was there.
func (t *tags) take(name string) bool {
	n := len(t.words)
	t.words = slices.DeleteFunc(slices.Clone(t.words), func(w word) bool { return w.name == name && !w.hasValue })
	return len(t.words) < n
}

func fieldTags(tag reflect.StructTag) (tags, error) {
	words, err := parseWords(tag.Get("check"))
	if err != nil {
		return tags{}, err
	}
	each, err := parseWords(tag.Get("each"))
	if err != nil {
		return tags{}, err
	}
	message := func(name string) string {
		if msg, ok := tag.Lookup("msg." + name); ok {
			return msg
		}
		return tag.Get("msg")
	}
	t := tags{words: words, msg: message, typeMsg: tag.Get("msg.type")}
	if len(each) > 0 {
		t.each = &tags{words: each, msg: func(string) string { return tag.Get("msg.each") }}
	}
	return t, nil
}

func (t *tags) message(name string) string {
	if t.msg == nil {
		return ""
	}
	return t.msg(name)
}

// checks compiles the words for a value of one kind.
func (t *tags) checks(kind typeSet) ([]check, error) {
	list := make([]check, 0, len(t.words))
	for _, w := range t.words {
		c, err := parseCheck(w.name, w.value, w.hasValue, kind)
		if err != nil {
			return nil, err
		}
		c.msg = t.message(w.name)
		list = append(list, c)
	}
	return list, nil
}

var (
	unmarshalerType = reflect.TypeFor[Unmarshaler]()
	validatorType   = reflect.TypeFor[Validator]()
	optionalType    = reflect.TypeFor[optional]()
	timeType        = reflect.TypeFor[time.Time]()
)

func isOptional(t reflect.Type) bool { return reflect.PointerTo(t).Implements(optionalType) }

// isLeaf reports whether a struct type is a value of its own.
func isLeaf(t reflect.Type) bool {
	return t.ConvertibleTo(timeType) || isOptional(t) || reflect.PointerTo(t).Implements(unmarshalerType)
}

func (c *compiler) node(t reflect.Type, tg tags) (node, error) {
	n, err := c.plain(t, tg)
	if err != nil || t.Kind() == reflect.Pointer || t.Kind() == reflect.Interface || isOptional(t) {
		return n, err
	}
	if _, ok := n.(*objectNode); ok {
		return n, nil // calls Validate itself
	}
	if v := validator(t, n); v != nil {
		return v, nil
	}
	return n, nil
}

func validator(t reflect.Type, n node) *validateNode {
	switch {
	case t.Implements(validatorType):
		return &validateNode{node: n}
	case reflect.PointerTo(t).Implements(validatorType):
		return &validateNode{node: n, pointer: true}
	}
	return nil
}

func (c *compiler) plain(t reflect.Type, tg tags) (node, error) {
	if tg.each != nil && t.Kind() != reflect.Slice && t.Kind() != reflect.Map && t.Kind() != reflect.Pointer && !isOptional(t) {
		return nil, errors.New("the each tag needs a slice or map")
	}
	if t.Kind() != reflect.Pointer && !isOptional(t) && tg.take("unwrap") {
		n, err := c.plain(t, tg)
		return &unwrapNode{n}, err
	}
	noChecks := func() error {
		if len(tg.words) > 0 {
			return fmt.Errorf("constraint %q does not apply to this type", tg.words[0].name)
		}
		return nil
	}
	switch {
	case t.Kind() == reflect.Pointer:
		if t.Elem().Kind() == reflect.Pointer {
			return nil, errors.New("pointer to a pointer")
		}
		elem, err := c.node(t.Elem(), tg)
		return &pointerNode{elem}, err
	case isOptional(t):
		value := reflect.New(t).Interface().(optional).Alloc()
		elem, err := c.node(reflect.TypeOf(value).Elem(), tg)
		return &optNode{elem}, err
	case reflect.PointerTo(t).Implements(unmarshalerType):
		n := &customNode{typ: t}
		if len(tg.words) > 0 {
			guard, err := anyValueNode(tg)
			if err != nil {
				return nil, err
			}
			n.guard = guard
		}
		return n, nil
	case t.Kind() == reflect.Struct && t.ConvertibleTo(timeType):
		return timeNode{}, noChecks()
	case t == rawType:
		n, err := anyValueNode(tg)
		if err == nil {
			n.raw = true
		}
		return n, err
	}

	switch t.Kind() {
	case reflect.Interface:
		if t.NumMethod() > 0 {
			break
		}
		return anyValueNode(tg)
	case reflect.String:
		enum, coerce, checks, err := scalar(tg, forString)
		return &stringNode{checks: checks, enum: enum, coerce: coerce, typeMsg: tg.typeMsg}, err
	case reflect.Bool:
		enum, coerce, checks, err := scalar(tg, forBool)
		if err == nil && len(checks) > 0 {
			err = fmt.Errorf("constraint %q must come first", checks[0].name)
		}
		return &boolNode{enum: enum, coerce: coerce}, err
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		enum, coerce, checks, err := scalar(tg, forNumber)
		if i := slices.IndexFunc(checks, func(c check) bool { return c.name == "oneof" }); err == nil && i >= 0 {
			err = errors.New(`constraint "oneof" must come first`)
		}
		return &numberNode{checks: integerChecks(t, checks), enum: enum, coerce: coerce}, err
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return nil, errors.New("bytes need a type with UnmarshalValue")
		}
		n := &listNode{single: tg.take("single"), msg: tg.message("single")}
		var err error
		if n.checks, err = tg.checks(forList); err != nil {
			return nil, err
		}
		n.elem, n.null, err = c.element(t.Elem(), tg.each)
		return n, err
	case reflect.Map:
		if err := noChecks(); err != nil {
			return nil, err
		}
		return c.mapNode(t, tg.each)
	case reflect.Struct:
		if err := noChecks(); err != nil {
			return nil, err
		}
		if options := structOptions(t); options.err != nil {
			return nil, options.err
		} else if options.choice() {
			return c.union(t, options)
		}
		return c.nested(t)
	}
	return nil, fmt.Errorf("unsupported type %v", t)
}

// scalar compiles the constraints of a string, number or boolean.
func scalar(tg tags, kind typeSet) (enum *check, coerce bool, checks []check, err error) {
	checks, err = tg.checks(kind)
	if err != nil {
		return nil, false, nil, err
	}
	if len(checks) > 0 && checks[0].name == "oneof" {
		enum, checks = &checks[0], checks[1:]
	}
	checks = slices.DeleteFunc(slices.Clone(checks), func(c check) bool {
		coerce = coerce || c.name == "coerce"
		return c.name == "coerce" || c.name == "string"
	})
	if enum != nil && coerce {
		err = errors.New(`"coerce" must come before "oneof"`)
	}
	return enum, coerce, checks, err
}

// integerChecks makes a number fit an integer type. The check comes first unless
// the tag says where.
func integerChecks(t reflect.Type, checks []check) []check {
	var low, high float64
	switch t.Kind() {
	case reflect.Float32, reflect.Float64:
		return checks
	case reflect.Int8, reflect.Int16, reflect.Int32:
		high = math.Ldexp(1, t.Bits()-1) - 1
		low = -high - 1
	case reflect.Uint8, reflect.Uint16, reflect.Uint32:
		high = math.Ldexp(1, t.Bits()) - 1
	case reflect.Uint, reflect.Uint64:
		high = maxSafeInteger
	}
	i := slices.IndexFunc(checks, func(c check) bool { return c.name == "int" })
	if i < 0 {
		checks, i = slices.Insert(checks, 0, check{name: "int"}), 0
	}
	checks[i].low, checks[i].high = low, high
	return checks
}

func anyValueNode(tg tags) (*anyNode, error) {
	checks, err := tg.checks(forAny)
	if err != nil {
		return nil, err
	}
	n := &anyNode{}
	for i := range checks {
		switch c := &checks[i]; c.name {
		case "never":
			n.never = c
		case "type":
			n.types, n.msg = strings.Split(c.text, "|"), c.msg
			for _, name := range n.types {
				if !slices.Contains(anyTypes, name) {
					return nil, fmt.Errorf("unknown type %q", name)
				}
			}
		}
	}
	return n, nil
}

func (c *compiler) element(t reflect.Type, each *tags) (n node, null bool, err error) {
	var tg tags
	if each != nil {
		tg = *each
		null = tg.take("nullable")
	}
	n, err = c.node(t, tg)
	return n, null, err
}

func (c *compiler) mapNode(t reflect.Type, each *tags) (*mapNode, error) {
	if t.Key().Kind() != reflect.String {
		return nil, fmt.Errorf("unsupported map key %v", t.Key())
	}
	n := &mapNode{direct: t.Elem() == anyType && each == nil}
	var err error
	n.elem, n.null, err = c.element(t.Elem(), each)
	return n, err
}

// options come from the `_ struct{}` field.
type options struct {
	declared, strict, optional, record, union, xor bool

	msg string
	err error
}

func (o options) choice() bool { return o.union || o.xor }

func structOptions(t reflect.Type) (o options) {
	for i := range t.NumField() {
		f := t.Field(i)
		tag, ok := f.Tag.Lookup("check")
		if f.Name != "_" || !ok {
			continue
		}
		words, err := parseWords(tag)
		if err != nil {
			o.err = err
			return o
		}
		o.declared, o.msg = true, f.Tag.Get("msg")
		for _, w := range words {
			switch w.name {
			case "strict":
				o.strict = true
			case "optional":
				o.optional = true
			case "record":
				o.record = true
			case "union":
				o.union = true
			case "xor":
				o.xor = true
			default:
				o.err = fmt.Errorf("unknown struct option %q", w.name)
			}
		}
		if o.choice() && (len(words) > 1) {
			o.err = errors.New("union and xor take no other options")
		}
	}
	return o
}

func (c *compiler) union(t reflect.Type, o options) (node, error) {
	n := &unionNode{exclusive: o.xor, msg: o.msg}
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Name == "_" {
			continue
		}
		if f.Type.Kind() != reflect.Pointer || !f.IsExported() {
			return nil, fmt.Errorf("%v.%s: an alternative must be an exported pointer", t, f.Name)
		}
		tg, err := fieldTags(f.Tag)
		if err != nil {
			return nil, fmt.Errorf("%v.%s: %w", t, f.Name, err)
		}
		alternative, err := c.node(f.Type, tg)
		if err != nil {
			return nil, fmt.Errorf("%v.%s: %w", t, f.Name, err)
		}
		n.alternatives = append(n.alternatives, field{name: f.Name, index: f.Index, node: alternative})
	}
	if len(n.alternatives) == 0 {
		return nil, errors.New("a choice without alternatives")
	}
	return n, nil
}

// nested compiles a struct inside of another value.
func (c *compiler) nested(t reflect.Type) (node, error) {
	if n := c.structs[t]; n != nil {
		return n, nil
	}
	n := &objectNode{}
	c.structs[t] = n
	sources, err := c.object(t)
	if err != nil {
		return nil, err
	}
	for s, other := range sources[1:] {
		if len(other.fields) > 0 || other.extra != nil || len(other.choices) > 0 {
			return nil, fmt.Errorf("%v: the %s tag works only on the outermost struct", t, sourceTags[s+1])
		}
	}
	if sources[inBody].options.optional {
		return nil, fmt.Errorf("%v: the option optional works only on the outermost struct", t)
	}
	*n = *sources[inBody]
	return n, nil
}

// object compiles the fields of a struct for each source.
func (c *compiler) object(t reflect.Type) ([3]*objectNode, error) {
	var sources [3]*objectNode
	for s := range sources {
		sources[s] = &objectNode{typ: t, known: map[string]bool{}}
	}
	body := sources[inBody]
	body.options = structOptions(t)
	if body.options.err != nil {
		return sources, fmt.Errorf("%v: %w", t, body.options.err)
	}
	if err := c.fields(t, nil, &sources); err != nil {
		return sources, err
	}
	if v := validator(t, nil); v != nil {
		body.validate = v
	}
	if body.options.strict && (body.extra != nil || len(body.choices) > 0) {
		return sources, fmt.Errorf("%v: strict excludes embedded maps and choices", t)
	}
	for _, n := range sources {
		for i := range n.choices {
			names(n.choices[i].node, n.known)
		}
	}
	return sources, nil
}

// names adds the member names of a node to known.
func names(n node, known map[string]bool) {
	switch n := n.(type) {
	case *objectNode:
		maps.Copy(known, n.known)
	case *pointerNode:
		names(n.elem, known)
	case *validateNode:
		names(n.node, known)
	case *unionNode:
		for _, a := range n.alternatives {
			names(a.node, known)
		}
	}
}

func (c *compiler) fields(t reflect.Type, prefix []int, sources *[3]*objectNode) error {
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Name == "_" {
			continue
		}
		index := append(slices.Clone(prefix), i)
		if err := c.field(f, index, sources); err != nil {
			return fmt.Errorf("%v.%s: %w", t, f.Name, err)
		}
		if embedsStruct(f) && !validates(t) && validates(f.Type) {
			return fmt.Errorf("%v.%s: its Validate method is hidden, declare one on %v that calls it", t, f.Name, t)
		}
	}
	return nil
}

func validates(t reflect.Type) bool {
	return t.Implements(validatorType) || reflect.PointerTo(t).Implements(validatorType)
}

func embedsStruct(f reflect.StructField) bool {
	if f.Type.Kind() != reflect.Struct || isLeaf(f.Type) {
		return false
	}
	name, opts, tagged := memberName(f, "json")
	return tagged && name == "" && slices.Contains(opts, "embed") || f.Anonymous && name == ""
}

// memberName splits a json, query or path tag.
func memberName(f reflect.StructField, key string) (name string, opts []string, ok bool) {
	tag, ok := f.Tag.Lookup(key)
	if !ok {
		return "", nil, false
	}
	if rest, quoted := strings.CutPrefix(tag, "'"); quoted {
		if name, rest, quoted = strings.Cut(rest, "'"); quoted {
			tag = rest
			return name, strings.Split(tag, ",")[1:], true
		}
	}
	parts := strings.Split(tag, ",")
	return parts[0], parts[1:], true
}

func (c *compiler) field(f reflect.StructField, index []int, sources *[3]*objectNode) error {
	src, name, opts, count := inBody, "", []string(nil), 0
	for s, key := range sourceTags {
		if n, o, ok := memberName(f, key); ok {
			src, name, opts = source(s), n, o
			count++
		}
	}
	parameter, _, inBoth := memberName(f, "query")
	if inBoth = inBoth && count == 2 && src == inQuery; inBoth {
		src, count = inBody, 1
		name, opts, _ = memberName(f, "json")
		if name == "" || parameter == "" || len(opts) > 0 || embedsStruct(f) {
			return errors.New("json and query tags on one field need a name each and take no options")
		}
	}
	switch {
	case count > 1:
		return errors.New("more than one of the json, query and path tags")
	case name == "-" && len(opts) == 0:
		return nil
	case embedsStruct(f):
		return c.embedded(f, index, sources)
	case !f.IsExported():
		if count > 0 {
			return errors.New("a tag on an unexported field")
		}
		return nil
	case count == 0:
		return errors.New("no json, query or path tag")
	}
	target := sources[src]
	tg, err := fieldTags(f.Tag)
	if err != nil {
		return err
	}
	if slices.Contains(opts, "embed") {
		if f.Type.Kind() != reflect.Map || src == inPath {
			return errors.New("the option embed needs a struct or map")
		}
		if target.extra != nil {
			return errors.New("a second map for other members")
		}
		target.extra = &extra{index: index, record: tg.take("record")}
		if len(tg.words) > 0 {
			return fmt.Errorf("constraint %q does not apply to this type", tg.words[0].name)
		}
		target.extra.node, err = c.mapNode(f.Type, tg.each)
		return err
	}
	if slices.Contains(opts, "string") {
		return errors.New("the option string is not supported, use check:\"coerce\"")
	}
	if name == "" {
		name = f.Name
	}

	out := field{name: name, index: index}
	optional, required := tg.take("optional"), tg.take("required")
	out.nullable = tg.take("nullable")
	never := slices.ContainsFunc(tg.words, func(w word) bool { return w.name == "never" })
	isOpt, isPointer := isOptional(f.Type), f.Type.Kind() == reflect.Pointer
	fallback, hasDefault := f.Tag.Lookup("default")
	if required && (optional || hasDefault || never) {
		return errors.New("required excludes optional, never and a default")
	}
	out.optional = !required && (optional || never || isOpt || isPointer)
	out.omitZero = !isOpt && !isPointer && (optional || never || hasDefault)
	if isOpt {
		out.nullable = true
		out.null = func(dst reflect.Value) { dst.Addr().Interface().(interface{ SetNull() }).SetNull() }
	}
	if out.node, err = c.node(f.Type, tg); err != nil {
		return err
	}
	out.node = describe(out.node, f.Tag.Get("doc"), out.nullable)
	if hasDefault {
		if err := out.setDefault(f.Type, fallback); err != nil {
			return err
		}
	}
	if inBoth {
		if !out.optional || hasDefault {
			return errors.New("a field with json and query tags has to be optional, without a default")
		}
		second := out
		second.name, second.fills = parameter, true
		if err := sources[inQuery].add(second); err != nil {
			return err
		}
	}
	return target.add(out)
}

// setDefault parses the default tag and checks it like input.
func (f *field) setDefault(t reflect.Type, text string) error {
	elem := t
	if isOptional(t) {
		elem = reflect.TypeOf(reflect.New(t).Interface().(optional).Alloc()).Elem()
	} else if t.Kind() == reflect.Pointer {
		elem = t.Elem()
	}
	if text == "true" && t.Kind() == reflect.Bool {
		return errors.New("a bool that defaults to true cannot be set to false from Go, use *bool")
	}
	f.defaults, f.fallback = true, text
	if elem.Kind() != reflect.String {
		tree, err := jsonx.Decode([]byte(text))
		if err != nil {
			return fmt.Errorf("default %q: %w", text, err)
		}
		if elem == anyType && (reflect.TypeOf(tree) == reflect.TypeFor[map[string]any]() || reflect.TypeOf(tree) == reflect.TypeFor[[]any]()) {
			return errors.New("a default that requests would share")
		}
		f.fallback = tree
	}
	if f.fallback == nil && f.nullable {
		return nil
	}
	var d decoder
	f.node.decode(&d, f.fallback, reflect.New(t).Elem())
	if len(d.issues) > 0 {
		return fmt.Errorf("default %q: %w", text, d.error(""))
	}
	return nil
}

// add registers a field. The outermost of several with one name wins, like in
// Go and encoding/json.
func (n *objectNode) add(f field) error {
	i := slices.IndexFunc(n.fields, func(o field) bool { return o.name == f.name })
	if i < 0 {
		n.fields = append(n.fields, f)
		n.known[f.name] = true
		return nil
	}
	switch other := len(n.fields[i].index); {
	case len(f.index) < other:
		n.fields[i] = f
	case len(f.index) == other:
		return fmt.Errorf("a second field for %q", f.name)
	}
	return nil
}

func (c *compiler) embedded(f reflect.StructField, index []int, sources *[3]*objectNode) error {
	if !f.Anonymous && !f.IsExported() {
		return errors.New("a tag on an unexported field")
	}
	options := structOptions(f.Type)
	if options.err != nil {
		return options.err
	}
	if options.choice() {
		if validates(f.Type) {
			return errors.New("an embedded choice cannot have a Validate method")
		}
		n, err := c.union(f.Type, options)
		if err != nil {
			return err
		}
		target := sources[inBody]
		if _, opts, ok := memberName(f, "query"); ok && slices.Contains(opts, "embed") {
			target = sources[inQuery]
		}
		target.choices = append(target.choices, choice{index: index, node: n})
		return nil
	}
	if options.declared {
		return errors.New("options of an embedded struct have no effect")
	}
	return c.fields(f.Type, index, sources)
}
