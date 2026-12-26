package db

import (
	"encoding/json/jsontext"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// Model is a struct that maps to one table. TableKey returns the schema key,
// must not depend on the value and needs a value receiver.
//
// Fields map to columns with a tag, `db:"name,option,..."`. Fields without a
// tag are ignored; an embedded struct without one contributes its fields.
// Options:
//
//	unique, index     single-column index
//	sortable          text type that can be indexed and sorted on every database
//	bigint            64-bit integer column
//	null              nullable column whose NULL is the zero value of the field
//	hidden            Column.Hidden
//	readonly          Column.ReadOnly
//	optional          Column.Optional
//	json              KindJSON, for any type encoding/json/v2 handles
//	jsontext          the same, but in a KindString column that holds JSON
//	enum=a|b          Column.Enum
//	ref=user.id       foreign key by schema key and logical column
//	ondelete=...      cascade (default), noaction, restrict, setnull, setdefault
//	default=...       now, true, false, a number or a string
//	onupdate=now      set to the current time by updates
//
// The Go type gives the kind: string, integer, float and bool types,
// time.Time, []string and []int64. A pointer field is a nullable column.
//
// A field of type [Values] tagged `db:",extra"` receives the columns that the
// configuration or a plugin adds.
//
// A model covers all columns of its table, so that none is overlooked. To read
// or update only some of them, use another struct with the same TableKey and a
// field _ struct{} tagged `db:",partial"`. Such a model cannot be inserted.
type Model interface{ TableKey() string }

type modelField struct {
	index []int
	typ   reflect.Type
	col   *Column
}

type model struct {
	key     string
	typ     reflect.Type
	fields  []modelField
	extra   []int // index of the Values field
	partial bool
}

// TableOf returns the table that the tags of T describe. The result is a fresh
// copy; set what tags cannot express, such as functions, compound indexes and
// the order, on it. It panics if a tag is malformed, which is a programming
// error.
func TableOf[T Model]() *Table {
	m, err := parseModel(reflect.TypeFor[T]())
	if err == nil && m.partial {
		err = fmt.Errorf("db: model %s is partial and does not describe its table", m.typ)
	}
	if err != nil {
		panic(err)
	}
	t := &Table{Key: m.key, Name: m.key}
	for _, f := range m.fields {
		t.Columns = append(t.Columns, f.col)
	}
	return t
}

var (
	timeType    = reflect.TypeFor[time.Time]()
	valuesType  = reflect.TypeFor[Values]()
	stringsType = reflect.TypeFor[[]string]()
	intsType    = reflect.TypeFor[[]int64]()
	rawJSONType = reflect.TypeFor[jsontext.Value]()
)

func parseModel(t reflect.Type) (*model, error) {
	if t.Kind() != reflect.Struct {
		return nil, fmt.Errorf("db: model %s is not a struct", t)
	}
	m := &model{key: reflect.Zero(t).Interface().(Model).TableKey(), typ: t}
	if err := m.parse(t, nil); err != nil {
		return nil, fmt.Errorf("db: model %s: %w", t, err)
	}
	if m.partial && m.extra != nil {
		return nil, fmt.Errorf("db: model %s: a partial model has no extra columns", t)
	}
	return m, nil
}

func (m *model) parse(t reflect.Type, prefix []int) error {
	for i := range t.NumField() {
		f := t.Field(i)
		tag, tagged := f.Tag.Lookup("db")
		index := append(slices.Clone(prefix), i)
		if tag == "-" || !tagged && !(f.Anonymous && f.Type.Kind() == reflect.Struct) {
			continue
		}
		if f.Name == "_" && tag == ",partial" {
			m.partial = true
			continue
		}
		if !f.IsExported() && !f.Anonymous {
			return fmt.Errorf("field %s is not exported", f.Name)
		}
		if !tagged {
			if err := m.parse(f.Type, index); err != nil {
				return err
			}
			continue
		}
		if tag == ",extra" {
			if f.Type != valuesType || m.extra != nil {
				return fmt.Errorf("field %s: extra needs a single field of type db.Values", f.Name)
			}
			m.extra = index
			continue
		}
		col, err := parseTag(f.Type, tag)
		if err != nil {
			return fmt.Errorf("field %s: %w", f.Name, err)
		}
		if slices.ContainsFunc(m.fields, func(o modelField) bool { return o.col.Name == col.Name }) {
			return fmt.Errorf("field %s: column %s is mapped twice", f.Name, col.Name)
		}
		m.fields = append(m.fields, modelField{index: index, typ: f.Type, col: col})
	}
	return nil
}

func parseTag(t reflect.Type, tag string) (*Column, error) {
	name, options, _ := strings.Cut(tag, ",")
	if name == "" {
		return nil, fmt.Errorf("tag %q has no column name", tag)
	}
	c := &Column{Name: name}
	base := t
	if t.Kind() == reflect.Pointer {
		c.Nullable = true
		base = t.Elem()
	}
	var def, onDelete string
	var hasDefault bool
	for opt := range strings.SplitSeq(options, ",") {
		key, value, _ := strings.Cut(opt, "=")
		switch key {
		case "":
		case "unique":
			c.Unique = true
		case "index":
			c.Index = true
		case "sortable":
			c.Sortable = true
		case "bigint":
			c.BigInt = true
		case "null":
			c.Nullable = true
		case "hidden":
			c.Hidden = true
		case "readonly":
			c.ReadOnly = true
		case "optional":
			c.Optional = true
		case "json":
			c.Kind = KindJSON
		case "jsontext":
			c.Kind, c.Encode, c.Decode = KindString, encodeText, decodeText(base)
		case "enum":
			c.Enum = strings.Split(value, "|")
		case "ref":
			table, column, ok := strings.Cut(value, ".")
			if !ok {
				return nil, fmt.Errorf("ref %q is not table.column", value)
			}
			c.Ref = &Reference{Table: table, Column: column}
		case "ondelete":
			onDelete = value
		case "default":
			def, hasDefault = value, true
		case "onupdate":
			if value != "now" {
				return nil, fmt.Errorf("onupdate %q is not now", value)
			}
			c.OnUpdate = now
		default:
			return nil, fmt.Errorf("unknown option %q", opt)
		}
	}
	if c.Kind == 0 {
		if c.Kind = kindOf(base); c.Kind == 0 {
			return nil, fmt.Errorf("type %s needs the json option", t)
		}
	}
	if onDelete != "" {
		action, ok := map[string]OnDelete{
			"cascade": Cascade, "noaction": NoAction, "restrict": Restrict, "setnull": SetNull, "setdefault": SetDefault,
		}[onDelete]
		if !ok || c.Ref == nil {
			return nil, fmt.Errorf("invalid ondelete %q", onDelete)
		}
		c.Ref.OnDelete = action
	}
	if hasDefault {
		if err := c.parseDefault(def); err != nil {
			return nil, err
		}
	}
	if c.OnUpdate != nil && c.Kind != KindTime {
		return nil, fmt.Errorf("onupdate=now needs a time column")
	}
	return c, nil
}

// encodeText and decodeText keep a value as JSON in a text column.
func encodeText(v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	b, err := jsonx.Marshal(v)
	return string(b), err
}

func decodeText(t reflect.Type) func(any) (any, error) {
	return func(v any) (any, error) {
		text, ok := v.(string)
		if !ok {
			return nil, nil
		}
		p := reflect.New(t)
		if err := jsonx.Unmarshal([]byte(text), p.Interface()); err != nil {
			return nil, invalid("column does not hold the expected JSON")
		}
		return p.Elem().Interface(), nil
	}
}

func now() any { return truncate(time.Now()) }

func (c *Column) parseDefault(s string) error {
	if c.Kind == KindTime {
		if s != "now" {
			return fmt.Errorf("default %q is not now", s)
		}
		c.Default = now
		return nil
	}
	var v any
	var err error
	switch c.Kind {
	case KindString:
		v = s
	case KindBool:
		v, err = strconv.ParseBool(s)
	case KindInt:
		v, err = strconv.ParseInt(s, 10, 64)
	case KindFloat:
		v, err = strconv.ParseFloat(s, 64)
	default:
		err = fmt.Errorf("a %s column takes no default in a tag", c.Kind)
	}
	if err != nil {
		return fmt.Errorf("default: %w", err)
	}
	c.Default, c.DefaultConst = func() any { return v }, true
	return nil
}

func kindOf(t reflect.Type) Kind {
	if t == timeType {
		return KindTime
	}
	switch t.Kind() {
	case reflect.String:
		return KindString
	case reflect.Bool:
		return KindBool
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint8, reflect.Uint16, reflect.Uint32:
		return KindInt
	case reflect.Float32, reflect.Float64:
		return KindFloat
	case reflect.Slice:
		if t == rawJSONType {
			return 0
		}
		switch t.Elem().Kind() {
		case reflect.String:
			return KindStrings
		case reflect.Int, reflect.Int32, reflect.Int64:
			return KindInts
		}
	}
	return 0
}

func (k Kind) goType() reflect.Type {
	switch k {
	case KindString:
		return reflect.TypeFor[string]()
	case KindInt:
		return reflect.TypeFor[int64]()
	case KindFloat:
		return reflect.TypeFor[float64]()
	case KindBool:
		return reflect.TypeFor[bool]()
	case KindTime:
		return timeType
	case KindStrings:
		return stringsType
	case KindInts:
		return intsType
	}
	return reflect.TypeFor[any]()
}

// mapping joins a model with its resolved table. It is immutable.
type mapping struct {
	table   *Table
	typ     reflect.Type
	fields  []boundField
	extra   []boundField // columns without a struct field
	extraAt []int        // the Values field
	columns []*Column    // of fields, then of extra
	id      int          // index in fields, -1 without one
	order   []int        // positions in columns, in the order of the table
	partial bool
}

type boundField struct {
	col   *Column
	index []int        // nil for extra columns
	typ   reflect.Type // of the struct field
	id    bool         // integer column exposed as a string

	direct reflect.Type // the driver scans into the field, seen as this pointer type
}

func (m *model) bind(t *Table, serial bool) (*mapping, error) {
	b := &mapping{table: t, typ: m.typ, extraAt: m.extra, id: -1, partial: m.partial}
	fail := func(column string, err error) (*mapping, error) {
		return nil, fmt.Errorf("db: model %s: %w", m.typ, &ColumnError{t.Key, column, err})
	}
	for _, f := range m.fields {
		col := t.Column(f.col.Name)
		if col == nil {
			return fail(f.col.Name, ErrUnknownColumn)
		}
		bf := boundField{col: col, index: f.index, typ: f.typ}
		want := f.col.Kind
		if serial && col.IsID() {
			bf.id = want == KindString
			want = KindInt
		}
		if col.Kind != want {
			return fail(col.Name, fmt.Errorf("column is a %s, field a %s", col.Kind, f.typ))
		}
		bf.direct = directType(col, f.typ, bf.id)
		if col.Name == "id" {
			b.id = len(b.fields)
		}
		b.fields = append(b.fields, bf)
		b.columns = append(b.columns, col)
	}
	for _, col := range t.Columns {
		if slices.Contains(b.columns, col) {
			continue
		}
		if m.partial {
			continue
		}
		if m.extra == nil {
			return fail(col.Name, fmt.Errorf("no field for this column, and the model has no db.Values field for extra columns"))
		}
		b.extra = append(b.extra, boundField{col: col, id: serial && col.IsID()})
	}
	for _, f := range b.extra {
		b.columns = append(b.columns, f.col)
	}
	for _, col := range t.Columns {
		if i := slices.Index(b.columns, col); i >= 0 {
			b.order = append(b.order, i)
		}
	}
	return b, nil
}

// directType returns the pointer type under which a driver can scan the column
// straight into a field, or nil when the value needs a detour.
func directType(c *Column, t reflect.Type, id bool) reflect.Type {
	if c.Decode != nil || id {
		return nil
	}
	ptr := reflect.PointerTo(t)
	if c.Kind == KindJSON {
		return ptr
	}
	want := c.Kind.goType()
	if c.Kind == KindStrings || c.Kind == KindInts {
		// NULL and nil are the same for slices.
	} else if c.Nullable {
		want = reflect.PointerTo(want)
	}
	if t == want {
		return ptr
	}
	if t.Kind() == want.Kind() && t.Kind() != reflect.Pointer && ptr.ConvertibleTo(reflect.PointerTo(want)) {
		return reflect.PointerTo(want)
	}
	return nil
}

func (b *mapping) at(i int) *boundField {
	if i < len(b.fields) {
		return &b.fields[i]
	}
	return &b.extra[i-len(b.fields)]
}

// scanner moves rows into structs. It is reused for the rows of one result.
type scanner struct {
	m    *mapping
	dest []any
	// holders are the destinations of columns that are not scanned directly.
	holders []any
}

func (m *mapping) scanner(dest []any) *scanner {
	s := &scanner{m: m, dest: dest}
	for i, col := range m.columns {
		if m.at(i).direct != nil {
			continue
		}
		if s.holders == nil {
			s.holders = make([]any, len(m.columns))
		}
		s.holders[i] = holder(col)
		dest[i] = s.holders[i]
	}
	return s
}

func holder(c *Column) any {
	switch c.Kind {
	case KindString:
		return holderFor[string](c.Nullable)
	case KindInt:
		return holderFor[int64](c.Nullable)
	case KindFloat:
		return holderFor[float64](c.Nullable)
	case KindBool:
		return holderFor[bool](c.Nullable)
	case KindTime:
		return holderFor[time.Time](c.Nullable)
	case KindStrings:
		return new([]string)
	case KindInts:
		return new([]int64)
	}
	return new(any)
}

func holderFor[T any](nullable bool) any {
	if nullable {
		return new(*T)
	}
	return new(T)
}

// held returns the value in a holder and resets it for the next row.
func held(h any) any {
	switch h := h.(type) {
	case *string:
		return *h
	case **string:
		return release(h)
	case *int64:
		return *h
	case **int64:
		return release(h)
	case *float64:
		return *h
	case **float64:
		return release(h)
	case *bool:
		return *h
	case **bool:
		return release(h)
	case *time.Time:
		return *h
	case **time.Time:
		return release(h)
	case *[]string:
		return releaseSlice(h)
	case *[]int64:
		return releaseSlice(h)
	case *any:
		v := *h
		*h = nil
		return v
	}
	return nil
}

func release[T any](h **T) any {
	if *h == nil {
		return nil
	}
	v := **h
	*h = nil
	return v
}

func releaseSlice[E any](h *[]E) any {
	if *h == nil {
		return nil
	}
	v := *h
	*h = nil
	return v
}

// prepare points the direct destinations at the fields of v.
func (s *scanner) prepare(v reflect.Value) {
	for i := range s.m.fields {
		f := &s.m.fields[i]
		if f.direct == nil {
			continue
		}
		p := v.FieldByIndex(f.index).Addr()
		if p.Type() != f.direct {
			p = p.Convert(f.direct)
		}
		s.dest[i] = p.Interface()
	}
}

// finish stores the values that did not go straight into v.
func (s *scanner) finish(v reflect.Value) error {
	m := s.m
	if len(m.extra) > 0 {
		extra := make(Values, len(m.extra))
		for i := range m.extra {
			f := &m.extra[i]
			x, err := f.decoded(held(s.holders[len(m.fields)+i]))
			if err != nil {
				return &ColumnError{m.table.Key, f.col.Name, err}
			}
			extra[f.col.Name] = x
		}
		v.FieldByIndex(m.extraAt).Set(reflect.ValueOf(extra))
	}
	if s.holders == nil {
		return nil
	}
	for i := range m.fields {
		f := &m.fields[i]
		if f.direct != nil {
			continue
		}
		x, err := f.decoded(held(s.holders[i]))
		if err == nil {
			err = assign(v.FieldByIndex(f.index), x)
		}
		if err != nil {
			return &ColumnError{m.table.Key, f.col.Name, err}
		}
	}
	return nil
}

// decoded turns a stored value into the one the application sees.
func (f *boundField) decoded(x any) (any, error) {
	if f.id {
		if n, ok := x.(int64); ok {
			x = strconv.FormatInt(n, 10)
		}
	}
	if f.col.Decode != nil {
		return f.col.Decode(x)
	}
	return x, nil
}

// assign sets a struct field from a value of its kind; nil is its zero value.
func assign(field reflect.Value, x any) error {
	if x == nil {
		field.SetZero()
		return nil
	}
	v := reflect.ValueOf(x)
	t := field.Type()
	if v.Type().AssignableTo(t) {
		field.Set(v)
		return nil
	}
	if t.Kind() == reflect.Pointer {
		p := reflect.New(t.Elem())
		if err := assign(p.Elem(), x); err != nil {
			return err
		}
		field.Set(p)
		return nil
	}
	switch {
	case t.Kind() == reflect.String && v.Kind() == reflect.String:
		field.SetString(v.String())
		return nil
	case t.Kind() == reflect.Bool && v.Kind() == reflect.Bool:
		field.SetBool(v.Bool())
		return nil
	case field.CanInt() && v.CanInt():
		if field.OverflowInt(v.Int()) {
			return invalid("number does not fit %s", t)
		}
		field.SetInt(v.Int())
		return nil
	case field.CanUint() && v.CanInt():
		if v.Int() < 0 || field.OverflowUint(uint64(v.Int())) {
			return invalid("number does not fit %s", t)
		}
		field.SetUint(uint64(v.Int()))
		return nil
	case field.CanFloat() && v.CanFloat():
		field.SetFloat(v.Float())
		return nil
	case field.CanFloat() && v.CanInt():
		field.SetFloat(float64(v.Int()))
		return nil
	case t.Kind() == reflect.Slice && v.Kind() == reflect.Slice:
		out := reflect.MakeSlice(t, v.Len(), v.Len())
		for i := range v.Len() {
			if err := assign(out.Index(i), v.Index(i).Interface()); err != nil {
				return err
			}
		}
		field.Set(out)
		return nil
	case v.Type().ConvertibleTo(t) && v.Kind() == t.Kind():
		field.Set(v.Convert(t))
		return nil
	}
	return invalid("cannot store %s in %s", v.Type(), t)
}

// fieldValue reads a struct field for a write. It returns nil for a value that
// means "not given": a nil pointer, a zero time, and any zero value where that
// stands for NULL or a default can replace it.
func (f *boundField) value(v reflect.Value) any {
	field := v.FieldByIndex(f.index)
	switch field.Kind() {
	case reflect.Pointer, reflect.Interface:
		if field.IsNil() {
			return nil
		}
	default:
		if !field.IsZero() || f.col.Kind == KindBool && f.col.Default != nil {
			break
		}
		if f.col.Nullable || f.typ == timeType {
			return nil
		}
		if f.col.Default != nil {
			return nil
		}
	}
	return field.Interface()
}
