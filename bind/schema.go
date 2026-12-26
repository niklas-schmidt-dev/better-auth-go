package bind

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"reflect"
	"slices"
	"strings"
)

// Schema is an OpenAPI 3.1 schema object. Its JSON equals what the open-api
// plugin of the JavaScript implementation generates for the same input, which
// describes types and lengths but no formats and no ranges.
type Schema struct {
	Ref                  string     `json:"$ref,omitzero"`
	Type                 Types      `json:"type,omitzero"`
	Description          string     `json:"description,omitzero"`
	Format               string     `json:"format,omitzero"`
	Enum                 []any      `json:"enum,omitzero"`
	Default              any        `json:"default,omitzero"`
	ReadOnly             bool       `json:"readOnly,omitzero"`
	Deprecated           bool       `json:"deprecated,omitzero"`
	MinLength            *int       `json:"minLength,omitzero"`
	MaxLength            *int       `json:"maxLength,omitzero"`
	Properties           Properties `json:"properties,omitzero"`
	Required             []string   `json:"required,omitzero"`
	PropertyNames        *Schema    `json:"propertyNames,omitzero"`
	AdditionalProperties *Schema    `json:"additionalProperties,omitzero"`
	Items                *Schema    `json:"items,omitzero"`
	AllOf                []*Schema  `json:"allOf,omitzero"`
	AnyOf                []*Schema  `json:"anyOf,omitzero"`
	OneOf                []*Schema  `json:"oneOf,omitzero"`
}

// Types is one type, or several for a value that may also be null.
type Types []string

// MarshalJSONTo implements json.MarshalerTo.
func (t Types) MarshalJSONTo(enc *jsontext.Encoder) error {
	if len(t) == 1 {
		return enc.WriteToken(jsontext.String(t[0]))
	}
	return json.MarshalEncode(enc, []string(t))
}

// Properties are the members of an object in their order.
type Properties []Property

// Property is one member of an object schema.
type Property struct {
	Name   string
	Schema *Schema
}

// Get returns the schema of a member, or nil.
func (p Properties) Get(name string) *Schema {
	for _, property := range p {
		if property.Name == name {
			return property.Schema
		}
	}
	return nil
}

// MarshalJSONTo implements json.MarshalerTo.
func (p Properties) MarshalJSONTo(enc *jsontext.Encoder) error {
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	for _, property := range p {
		if err := enc.WriteToken(jsontext.String(property.Name)); err != nil {
			return err
		}
		if err := json.MarshalEncode(enc, property.Schema); err != nil {
			return err
		}
	}
	return enc.WriteToken(jsontext.EndObject)
}

// Parameter is an OpenAPI parameter object.
type Parameter struct {
	Name     string  `json:"name"`
	In       string  `json:"in"`
	Required bool    `json:"required,omitzero"`
	Schema   *Schema `json:"schema"`
	// Choice marks a parameter that belongs to one alternative of a union. The
	// open-api plugin of the JavaScript implementation does not list those.
	Choice bool `json:"-"`
}

// Schemaer is implemented by types that describe their own JSON form.
type Schemaer interface{ JSONSchema() *Schema }

// JSONSchema describes the body, or returns nil when T takes nothing from it.
func (p *Plan[T]) JSONSchema() *Schema {
	switch {
	case p.value != nil:
		return p.value.schema(nil)
	case p.ReadsBody():
		return p.body.schema(nil)
	}
	return nil
}

// Parameters describes the path and query parameters.
func (p *Plan[T]) Parameters() []Parameter {
	var list []Parameter
	if p.path != nil {
		for _, f := range p.path.fields {
			list = append(list, Parameter{Name: f.name, In: "path", Required: true, Schema: f.node.schema(nil)})
		}
	}
	if p.query != nil {
		for _, f := range p.query.fields {
			list = append(list, Parameter{Name: f.name, In: "query", Schema: f.node.schema(nil)})
		}
		for _, c := range p.query.choices {
			for _, f := range choiceFields(c.node) {
				if !slices.ContainsFunc(list, func(o Parameter) bool { return o.In == "query" && o.Name == f.name }) {
					list = append(list, Parameter{Name: f.name, In: "query", Schema: f.node.schema(nil), Choice: true})
				}
			}
		}
	}
	return list
}

// choiceFields returns the fields of all alternatives.
func choiceFields(n node) []field {
	switch n := n.(type) {
	case *objectNode:
		return n.fields
	case *pointerNode:
		return choiceFields(n.elem)
	case *validateNode:
		return choiceFields(n.node)
	case *unionNode:
		var all []field
		for _, a := range n.alternatives {
			all = append(all, choiceFields(a.node)...)
		}
		return all
	}
	return nil
}

// describedNode adds to the schema of a field.
type describedNode struct {
	node
	doc  string
	null bool
}

func describe(n node, doc string, null bool) node {
	if doc == "" && !null {
		return n
	}
	return &describedNode{n, doc, null}
}

func (n *describedNode) schema(outer []*objectNode) *Schema {
	s := n.node.schema(outer)
	if n.doc != "" {
		s.Description = n.doc
	}
	if n.null {
		return withNull(s)
	}
	return s
}

func withNull(s *Schema) *Schema {
	if reflect.DeepEqual(s, &Schema{Description: s.Description}) {
		return s // anything, which includes null
	}
	if len(s.Type) == 0 {
		return &Schema{AnyOf: []*Schema{s, {Type: Types{"null"}}}}
	}
	if !slices.Contains(s.Type, "null") {
		s.Type = append(slices.Clone(s.Type), "null")
	}
	return s
}

func (n *stringNode) schema([]*objectNode) *Schema {
	if n.enum != nil {
		s := &Schema{Enum: n.enum.values}
		if len(n.enum.values) > 1 {
			s.Type = Types{"string"}
		}
		return s
	}
	s := &Schema{Type: Types{"string"}}
	if slices.ContainsFunc(n.checks, func(c check) bool { return c.name == "email" }) {
		return s
	}
	for _, c := range n.checks {
		bound := int(c.bound)
		if c.name == "min" || c.name == "nonempty" || c.name == "length" {
			if s.MinLength == nil || bound > *s.MinLength {
				s.MinLength = &bound
			}
		}
		if c.name == "max" || c.name == "length" {
			if s.MaxLength == nil || bound < *s.MaxLength {
				s.MaxLength = &bound
			}
		}
	}
	return s
}

func (n *numberNode) schema([]*objectNode) *Schema {
	if n.enum != nil {
		return &Schema{Enum: n.enum.values}
	}
	return &Schema{Type: Types{"number"}}
}

func (n *boolNode) schema([]*objectNode) *Schema {
	if n.enum != nil {
		return &Schema{Enum: n.enum.values}
	}
	return &Schema{Type: Types{"boolean"}}
}

func (timeNode) schema([]*objectNode) *Schema { return &Schema{Type: Types{"string"}} }

func (n *anyNode) schema([]*objectNode) *Schema {
	if n.never != nil {
		return &Schema{Type: Types{"string"}} // like every type without a case
	}
	all := &Schema{}
	for i, name := range n.types {
		s := &Schema{Type: Types{name}}
		if elem, ok := strings.CutSuffix(name, "[]"); ok {
			s = &Schema{Type: Types{"array"}, Items: &Schema{Type: Types{elem}}}
		}
		if i == 0 {
			all = s
		} else {
			all = &Schema{AnyOf: []*Schema{all, s}}
		}
	}
	return all
}

func (n *customNode) schema(outer []*objectNode) *Schema {
	if s, ok := reflect.New(n.typ).Interface().(Schemaer); ok {
		return s.JSONSchema()
	}
	if n.guard != nil {
		return n.guard.schema(outer)
	}
	return &Schema{}
}

func (n *validateNode) schema(outer []*objectNode) *Schema { return n.node.schema(outer) }
func (n *pointerNode) schema(outer []*objectNode) *Schema  { return n.elem.schema(outer) }
func (n *optNode) schema(outer []*objectNode) *Schema      { return n.elem.schema(outer) }

func elementSchema(n node, null bool, outer []*objectNode) *Schema {
	if null {
		return withNull(n.schema(outer))
	}
	return n.schema(outer)
}

func (n *listNode) schema(outer []*objectNode) *Schema {
	list := &Schema{Type: Types{"array"}, Items: elementSchema(n.elem, n.null, outer)}
	if n.single {
		return &Schema{AnyOf: []*Schema{n.elem.schema(outer), list}}
	}
	return list
}

func (n *mapNode) schema(outer []*objectNode) *Schema {
	return &Schema{Type: Types{"object"}, PropertyNames: &Schema{Type: Types{"string"}}, AdditionalProperties: elementSchema(n.elem, n.null, outer)}
}

func (n *objectNode) schema(outer []*objectNode) *Schema {
	if slices.Contains(outer, n) {
		return &Schema{Type: Types{"object"}} // a struct that contains itself
	}
	outer = append(slices.Clip(outer), n)
	s := &Schema{Type: Types{"object"}, Properties: Properties{}}
	for i := range n.fields {
		f := &n.fields[i]
		s.Properties = append(s.Properties, Property{f.name, f.node.schema(outer)})
		if !f.optional && !f.defaults {
			s.Required = append(s.Required, f.name)
		}
	}
	if n.extra != nil {
		for i := range n.extra.members {
			m := &n.extra.members[i]
			s.Properties = append(s.Properties, Property{m.Name, m.node.schema(outer)})
			if !m.mayMiss() {
				s.Required = append(s.Required, m.Name)
			}
		}
	}
	if n.extra != nil && n.extra.record {
		record := n.extra.node.schema(outer)
		s.PropertyNames, s.AdditionalProperties = record.PropertyNames, record.AdditionalProperties
	}
	if n.options.record && n.extra != nil && len(s.Properties) == 0 {
		s = n.extra.node.schema(outer) // only takes members without a name
	}
	if len(n.choices) == 0 {
		return s
	}
	all := []*Schema{s}
	for _, c := range n.choices {
		all = append(all, c.node.schema(outer))
	}
	return &Schema{AllOf: all}
}

func (n *unionNode) schema(outer []*objectNode) *Schema {
	list := make([]*Schema, len(n.alternatives))
	for i, a := range n.alternatives {
		list[i] = a.node.schema(outer)
	}
	if n.exclusive {
		return &Schema{OneOf: list}
	}
	return &Schema{AnyOf: list}
}

// SchemaOf describes the JSON that encoding a value of type t produces, for the
// responses of an endpoint. Members that are never left out are required, and a
// pointer that is kept when nil may be null. The doc tag is the description of a
// member. A type that contains itself is described only once per branch.
func SchemaOf(t reflect.Type) *Schema { return schemaOf(t, nil) }

var (
	schemaerType  = reflect.TypeFor[Schemaer]()
	marshalerType = reflect.TypeFor[json.Marshaler]()
	encoderType   = reflect.TypeFor[json.MarshalerTo]()
)

func schemaOf(t reflect.Type, outer []reflect.Type) *Schema {
	if t.Implements(schemaerType) && t.Kind() != reflect.Pointer && t.Kind() != reflect.Interface {
		return reflect.Zero(t).Interface().(Schemaer).JSONSchema()
	}
	switch {
	case t.Kind() == reflect.Pointer:
		return withNull(schemaOf(t.Elem(), outer))
	case isOptional(t):
		return withNull(schemaOf(reflect.TypeOf(reflect.New(t).Interface().(optional).Alloc()).Elem(), outer))
	case t == timeType:
		return &Schema{Type: Types{"string"}, Format: "date-time"}
	case t.Implements(marshalerType) || t.Implements(encoderType):
		return &Schema{}
	}
	switch t.Kind() {
	case reflect.String:
		return &Schema{Type: Types{"string"}}
	case reflect.Bool:
		return &Schema{Type: Types{"boolean"}}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return &Schema{Type: Types{"string"}}
		}
		return &Schema{Type: Types{"array"}, Items: schemaOf(t.Elem(), outer)}
	case reflect.Map:
		return &Schema{Type: Types{"object"}, AdditionalProperties: schemaOf(t.Elem(), outer)}
	case reflect.Struct:
		if slices.Contains(outer, t) {
			return &Schema{Type: Types{"object"}}
		}
		s := &Schema{Type: Types{"object"}, Properties: Properties{}}
		members(s, t, append(slices.Clip(outer), t))
		return s
	case reflect.Interface, reflect.Func, reflect.Chan, reflect.Complex64, reflect.Complex128, reflect.UnsafePointer:
		return &Schema{}
	}
	return &Schema{Type: Types{"number"}}
}

func members(s *Schema, t reflect.Type, outer []reflect.Type) {
	for i := range t.NumField() {
		f := t.Field(i)
		name, opts, _ := memberName(f, "json")
		embedded := slices.Contains(opts, "embed") || f.Anonymous && name == ""
		switch elem := f.Type; {
		case name == "-" && len(opts) == 0:
			continue
		case embedded && (elem.Kind() == reflect.Struct || elem.Kind() == reflect.Pointer && elem.Elem().Kind() == reflect.Struct):
			if elem.Kind() == reflect.Pointer {
				elem = elem.Elem()
			}
			members(s, elem, outer)
			continue
		case embedded || !f.IsExported():
			continue
		}
		if name == "" {
			name = f.Name
		}
		omitted := slices.Contains(opts, "omitzero") || slices.Contains(opts, "omitempty")
		elem := f.Type
		if omitted && elem.Kind() == reflect.Pointer {
			elem = elem.Elem()
		}
		member := schemaOf(elem, outer)
		if doc := f.Tag.Get("doc"); doc != "" {
			member.Description = doc
		}
		if s.Properties.Get(name) != nil {
			continue
		}
		s.Properties = append(s.Properties, Property{name, member})
		if !omitted {
			s.Required = append(s.Required, name)
		}
	}
}
