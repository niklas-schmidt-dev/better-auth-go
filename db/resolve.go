package db

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// SchemaOptions turns table definitions into the [Schema] a driver works on.
type SchemaOptions struct {
	// IDs decides the kind of id columns and of the columns that refer to them.
	IDs IDs
	// SnakeCase derives physical names in snake_case ("userId" is stored as
	// user_id). Names that are set explicitly are kept.
	SnakeCase bool
	// Plural appends an "s" to every table name.
	Plural bool
	// Tables customizes tables by schema key. Keys without a table are
	// ignored, since a feature that is off has none.
	Tables map[string]TableOptions
}

// TableOptions customizes one table.
type TableOptions struct {
	// Name is the physical table name.
	Name string
	// Columns maps logical to physical column names.
	Columns map[string]string
	// Extra are additional columns. They replace columns with the same name.
	Extra []*Column
	// Indexes are additional indexes.
	Indexes []Index
}

// ResolveSchema builds the schema from tables in the order core, plugins.
//
// Several tables may have the same key. The later ones extend the first: their
// columns are added or replace those with the same name, their indexes are
// added, and a Name that is set wins. TableOptions apply last. Every table
// gets an id column, and all names are resolved and checked.
//
// The input is not modified and may be shared.
func ResolveSchema(opts SchemaOptions, tables ...*Table) (Schema, error) {
	var schema Schema
	for _, in := range tables {
		if in.Key == "" {
			return nil, errors.New("db: table without a key")
		}
		t := schema.Table(in.Key)
		if t == nil {
			t = &Table{Key: in.Key}
			schema = append(schema, t)
		}
		if in.Name != "" && in.Name != in.Key {
			t.Name = in.Name
		}
		if t.Order == 0 {
			t.Order = in.Order
		}
		t.Unmanaged = t.Unmanaged || in.Unmanaged
		t.extend(in.Columns, in.Indexes)
	}
	for _, t := range schema {
		if err := t.resolve(opts); err != nil {
			return nil, err
		}
	}
	schema.sort()
	if err := schema.resolveIndexes(); err != nil {
		return nil, err
	}
	return schema, schema.validate(opts.IDs)
}

// extend adds copies of the columns and the indexes that are new.
func (t *Table) extend(columns []*Column, indexes []Index) {
	for _, c := range columns {
		t.Set(c.clone())
	}
	for _, ix := range indexes {
		if !slices.ContainsFunc(t.Indexes, func(o Index) bool {
			return o.Name == ix.Name && o.Unique == ix.Unique && slices.Equal(o.Columns, ix.Columns)
		}) {
			ix.Columns = slices.Clone(ix.Columns)
			t.Indexes = append(t.Indexes, ix)
		}
	}
}

func (c *Column) clone() *Column {
	out := *c
	if c.Ref != nil {
		ref := *c.Ref
		out.Ref = &ref
	}
	return &out
}

func (t *Table) resolve(opts SchemaOptions) error {
	o := opts.Tables[t.Key]
	t.extend(o.Extra, o.Indexes)
	if t.Column("id") == nil {
		t.Columns = slices.Insert(t.Columns, 0, &Column{Name: "id", Kind: KindString})
	}

	switch {
	case o.Name != "":
		t.Name = o.Name
	case t.Name != "":
	case opts.SnakeCase:
		t.Name = snakeCase(t.Key)
	default:
		t.Name = t.Key
	}
	if opts.Plural {
		t.Name += "s"
	}

	for name := range o.Columns {
		if _, err := t.lookup(name); err != nil {
			return err
		}
	}
	for _, c := range t.Columns {
		if name := o.Columns[c.Name]; name != "" {
			c.DBName = name
		} else if c.DBName == "" {
			c.DBName = c.Name
			if opts.SnakeCase {
				c.DBName = snakeCase(c.Name)
			}
		}
		if opts.IDs.Serial() && c.IsID() && c.Kind == KindString {
			c.Kind = KindInt
		}
	}
	return nil
}

// snakeCase joins the lower-cased words of s with underscores, splitting them
// like upstream's schema generator: "ssoOIDCConfig" is sso_oidc_config.
func snakeCase(s string) string {
	r := []rune(s)
	small := func(i int) bool { return i < len(r) && (unicode.IsLower(r[i]) || unicode.IsDigit(r[i])) }
	upper := func(i int) bool { return i < len(r) && unicode.IsUpper(r[i]) }
	var words []string
	for i := 0; i < len(r); {
		start := i
		switch {
		case small(i):
			for small(i) {
				i++
			}
		case upper(i):
			for upper(i) {
				i++
			}
			if i < len(r) && unicode.IsLower(r[i]) {
				if i--; i == start { // a capitalized word
					for i++; small(i); i++ {
					}
				}
			}
		default:
			i++
			continue
		}
		words = append(words, strings.ToLower(string(r[start:i])))
	}
	return strings.Join(words, "_")
}

// sort orders tables by Order and moves referenced tables before those that
// refer to them.
func (s Schema) sort() {
	slices.SortStableFunc(s, func(a, b *Table) int {
		return cmp.Or(cmp.Compare(btoi(a.Order == 0), btoi(b.Order == 0)), cmp.Compare(a.Order, b.Order))
	})
	sorted := make(Schema, 0, len(s))
	visited := map[*Table]bool{}
	var visit func(t *Table)
	visit = func(t *Table) {
		if t == nil || visited[t] {
			return // a cycle keeps the given order
		}
		visited[t] = true
		for _, c := range t.Columns {
			if c.Ref != nil {
				visit(s.Table(c.Ref.Table))
			}
		}
		sorted = append(sorted, t)
	}
	for _, t := range s {
		visit(t)
	}
	copy(s, sorted)
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// validate checks what a Conn and the drivers rely on.
func (s Schema) validate(ids IDs) error {
	idKind := KindString
	if ids.Serial() {
		idKind = KindInt
	}
	keys := map[string]bool{}
	for _, t := range s {
		if t.Name == "" || keys[t.Key] {
			return fmt.Errorf("db: table %q is defined twice or has no name", t.Key)
		}
		keys[t.Key] = true
		id := t.Column("id")
		if id == nil {
			return fmt.Errorf("db: table %s has no id column; build the schema with ResolveSchema", t.Key)
		}
		if id.Kind != idKind {
			return fmt.Errorf("db: id column of %s is a %s, which does not fit the id strategy", t.Key, id.Kind)
		}
		names := map[string]string{}
		for _, c := range t.Columns {
			if c.Name == "" || c.Kind == 0 {
				return fmt.Errorf("db: table %s has a column without a name or kind", t.Key)
			}
			if len(c.Enum) > 0 && c.Kind != KindString {
				return fmt.Errorf("db: %s.%s: only a string column can have an enum", t.Key, c.Name)
			}
			physical := strings.ToLower(c.Physical())
			if other, ok := names[physical]; ok {
				return fmt.Errorf("db: columns %s and %s of table %s share the name %q", other, c.Name, t.Key, c.Physical())
			}
			names[physical] = c.Name
			if c.Ref != nil {
				if ref := s.Table(c.Ref.Table); ref != nil && ref.Column(c.Ref.Column) == nil {
					return fmt.Errorf("db: %s.%s refers to unknown column %s.%s", t.Key, c.Name, c.Ref.Table, c.Ref.Column)
				}
			}
		}
		for _, ix := range t.Indexes {
			if ix.Name == "" {
				return fmt.Errorf("db: an index of table %s has no name; build the schema with ResolveSchema", t.Key)
			}
			for _, c := range ix.Columns {
				if t.Column(c) == nil {
					return fmt.Errorf("db: index %s refers to unknown column %s.%s", ix.Name, t.Key, c)
				}
			}
		}
	}
	return nil
}

var indexNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// resolveIndexes names every index and rejects definitions that would not work
// the same on all databases. Index names are unique in the whole schema, since
// SQLite and PostgreSQL do not scope them to a table.
func (s Schema) resolveIndexes() error {
	// Tables may share storage under one physical name.
	owners := map[string]*Table{}
	storage := map[string]bool{}
	for _, t := range s {
		if t.Unmanaged {
			continue
		}
		if o := owners[t.Name]; o != nil && o.needsIndexes()+t.needsIndexes() > 0 {
			return fmt.Errorf(`db: database schema resolves more than one indexed logical table to %q; define table-level indexes through one logical schema key`, t.Name)
		} else if o == nil {
			owners[t.Name] = t
		}
		storage[strings.ToLower(t.Name)] = true
	}

	type use struct{ table, column string }
	fieldIndexes := map[string]use{}
	for _, t := range s {
		if t.Unmanaged {
			continue
		}
		for _, c := range t.Columns {
			if !c.Index && !c.Unique {
				continue
			}
			name := IndexName(t.Name, []string{c.Physical()}, c.Unique)
			id := strings.ToLower(name)
			if storage[id] {
				return fmt.Errorf("db: index name %q conflicts with a table name", name)
			}
			u := use{t.Name, c.Physical()}
			if o, ok := fieldIndexes[id]; ok && o != u {
				return fmt.Errorf("db: field-level index name %q is used by both table %q and table %q", name, o.table, t.Name)
			}
			fieldIndexes[id] = u
		}
	}

	indexes := map[string]string{}
	for _, t := range s {
		if err := t.resolveIndexes(); err != nil {
			return err
		}
		if t.Unmanaged {
			continue
		}
		for _, ix := range t.Indexes {
			id := strings.ToLower(ix.Name)
			if storage[id] {
				return fmt.Errorf("db: index name %q conflicts with a table name", ix.Name)
			}
			if o, ok := fieldIndexes[id]; ok {
				return fmt.Errorf("db: index name %q is already reserved by a column-level index on table %q; remove the duplicate or give it a distinct name", ix.Name, o.table)
			}
			if o, ok := indexes[id]; ok && o != t.Name {
				return fmt.Errorf("db: index name %q is used by both table %q and table %q", ix.Name, o, t.Name)
			}
			indexes[id] = t.Name
		}
	}
	return nil
}

// needsIndexes returns how many indexes the table cannot do without.
func (t *Table) needsIndexes() int {
	n := 0
	for i := range t.Indexes {
		n += btoi(!t.Indexes[i].Advisory)
	}
	return n
}

// covers reports whether another index of the schema serves queries for the
// columns.
func (t *Table) covers(columns []string) bool {
	if len(columns) == 1 {
		if c := t.Column(columns[0]); c != nil && (c.Index || c.Unique) {
			return true
		}
	}
	return slices.ContainsFunc(t.Indexes, func(o Index) bool {
		return !o.Advisory && len(o.Columns) >= len(columns) && slices.Equal(o.Columns[:len(columns)], columns)
	})
}

func (t *Table) resolveIndexes() error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("db: index on table %q "+format, append([]any{t.Name}, args...)...)
	}
	var out []Index
	for _, ix := range t.Indexes {
		switch {
		case ix.Advisory && t.covers(ix.Columns):
			continue
		case len(ix.Columns) == 0:
			return fail("must include at least one column")
		case ix.Advisory && ix.Unique:
			return fail("cannot be both unique and advisory")
		case len(ix.Columns) > maxIndexColumns:
			return fail("can include at most %d columns so it works across supported databases", maxIndexColumns)
		}
		physical := make([]string, len(ix.Columns))
		for i, name := range ix.Columns {
			c := t.Column(name)
			switch {
			case c == nil:
				return fail("references unknown column %q", name)
			case slices.Contains(ix.Columns[:i], name):
				return fail("contains column %q more than once", name)
			case !scalar(c.Kind):
				return fail("references column %q, whose type is not portably indexable", name)
			case ix.Unique && c.Nullable:
				return fail("is unique and can only include required columns so its behavior is consistent across databases, but %q is nullable", name)
			}
			physical[i] = c.Physical()
		}
		if ix.Name == "" {
			ix.Name = IndexName(t.Name, physical, ix.Unique)
		} else if !indexNamePattern.MatchString(ix.Name) || len(ix.Name) > maxIndexName {
			return fmt.Errorf("db: index name %q must start with a letter or underscore, contain only letters, numbers and underscores, and have at most %d bytes", ix.Name, maxIndexName)
		}
		i := slices.IndexFunc(out, func(o Index) bool { return strings.EqualFold(o.Name, ix.Name) })
		if i < 0 {
			out = append(out, ix)
		} else if ix.Advisory {
			continue
		} else if out[i].Advisory {
			out[i] = ix
		} else if o := out[i]; o.Unique != ix.Unique || !slices.Equal(o.Columns, ix.Columns) {
			return fmt.Errorf("db: index name %q identifies more than one index on table %q", ix.Name, t.Name)
		}
	}
	t.Indexes = out
	return nil
}
