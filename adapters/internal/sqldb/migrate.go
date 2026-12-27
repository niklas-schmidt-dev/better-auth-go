package sqldb

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// physicalTable merges the tables of the schema that share a physical name.
type physicalTable struct {
	name      string
	id        *db.Column
	columns   []*db.Column // without the id
	indexes   []resolvedIndex
	order     int
	unmanaged bool
}

// resolvedIndex is a table index over physical column names.
type resolvedIndex struct {
	advisory bool
	name     string
	columns  []string
	unique   bool
}

func (t *physicalTable) column(name string) *db.Column {
	if name == t.id.Physical() {
		return t.id
	}
	for _, c := range t.columns {
		if c.Physical() == name {
			return c
		}
	}
	return nil
}

func (c *config) physicalTables() ([]*physicalTable, error) {
	var out []*physicalTable
	for _, t := range c.schema {
		i := slices.IndexFunc(out, func(p *physicalTable) bool { return p.name == t.Name })
		if i < 0 {
			i = len(out)
			order := t.Order
			if order == 0 {
				order = math.MaxInt
			}
			out = append(out, &physicalTable{name: t.Name, id: idColumn(t), order: order})
		}
		p := out[i]
		p.unmanaged = p.unmanaged || t.Unmanaged
		for _, col := range t.Columns {
			if col.Name == "id" {
				continue
			}
			if j := slices.IndexFunc(p.columns, func(o *db.Column) bool { return o.Physical() == col.Physical() }); j >= 0 {
				p.columns[j] = col
				continue
			}
			p.columns = append(p.columns, col)
		}
		for _, index := range t.Indexes {
			if index.Advisory && c.syntax.IndexKeyBytes > 0 {
				continue // would need other column types than existing tables have
			}
			r := resolvedIndex{name: index.Name, unique: index.Unique, advisory: index.Advisory}
			for _, name := range index.Columns {
				col := t.Column(name)
				if col == nil {
					return nil, fmt.Errorf("sqldb: index on table %q references unknown column %q", t.Name, name)
				}
				r.columns = append(r.columns, col.Physical())
			}
			if r.name == "" {
				r.name = db.IndexName(t.Name, r.columns, r.unique)
			}
			p.indexes = append(p.indexes, r)
		}
	}
	return out, nil
}

// indexLength returns the longest declaration of a text column that keeps all
// table indexes it belongs to within the key size of the database.
func (c *config) indexLength(t *physicalTable, column string) int {
	s := c.syntax
	if s.IndexKeyBytes == 0 {
		return 0
	}
	length := 0
	for _, index := range t.indexes {
		if !slices.Contains(index.columns, column) {
			continue
		}
		if length == 0 {
			length = s.IndexTextLength
		}
		text := 0
		for _, name := range index.columns {
			if col := t.column(name); col != nil && col.Kind == db.KindString {
				text++
			}
		}
		if text > 0 {
			budget := max(1, s.IndexKeyBytes-(len(index.columns)-text)*otherKeyBytes)
			length = min(length, budget/s.IndexCharBytes/text)
		}
	}
	return length
}

// otherKeyBytes is the assumed size of a column in an index key that is not
// text.
const otherKeyBytes = 16

// liveTables reads the tables of the schema from the database, by the name the
// configuration uses.
func (c *config) liveTables(ctx context.Context, conn Conn) (map[string]*TableInfo, error) {
	path, err := c.dialect.SearchPath(ctx, conn)
	if err != nil {
		return nil, err
	}
	tables, err := c.dialect.Tables(ctx, conn, c.schemas(path...))
	if err != nil {
		return nil, err
	}
	out := map[string]*TableInfo{}
	for _, t := range c.schema {
		schema, name := c.split(t.Name)
		candidates := path
		if schema != "" {
			candidates = []string{schema}
		}
		for _, schema := range candidates {
			if i := slices.IndexFunc(tables, func(t TableInfo) bool { return t.Name == name && t.Schema == schema }); i >= 0 {
				out[t.Name] = &tables[i]
				break
			}
		}
	}
	return out, nil
}

// schemas returns the schemas that hold configured tables, where defaults are
// those of unqualified names.
func (c *config) schemas(defaults ...string) []string {
	var out []string
	for _, t := range c.schema {
		add := defaults
		if schema, _ := c.split(t.Name); schema != "" {
			add = []string{schema}
		}
		for _, s := range add {
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}

// CheckSchema implements db.SchemaChecker.
func (d *Driver) CheckSchema(ctx context.Context) ([]db.SchemaFinding, error) {
	tables, err := d.physicalTables()
	if err != nil {
		return nil, err
	}
	live, err := d.liveTables(ctx, d.conn)
	if err != nil {
		return nil, d.wrap(ctx, err)
	}
	return compare(tables, live, func(t *physicalTable) bool {
		// A shared table is checked if one of its models is managed.
		return !slices.ContainsFunc(d.schema, func(o *db.Table) bool { return o.Name == t.name && !o.Unmanaged })
	}), nil
}

func compare(tables []*physicalTable, live map[string]*TableInfo, skip func(*physicalTable) bool) []db.SchemaFinding {
	var out []db.SchemaFinding
	for _, t := range tables {
		if skip(t) {
			continue
		}
		info := live[t.name]
		if info == nil {
			out = append(out, db.SchemaFinding{Problem: db.MissingTable, Table: t.name})
			continue
		}
		for _, c := range slices.Concat([]*db.Column{t.id}, t.columns) {
			if info.column(c.Physical()) == nil {
				out = append(out, db.SchemaFinding{Problem: db.MissingColumn, Table: t.name, Column: c.Physical()})
			}
		}
		for _, c := range info.Columns {
			if !c.Nullable && !c.HasDefault && t.column(c.Name) == nil {
				out = append(out, db.SchemaFinding{Problem: db.UnexpectedRequiredColumn, Table: t.name, Column: c.Name})
			}
		}
	}
	return out
}

// PlanMigration implements db.Migrator. The decisions and the statements are
// those of upstream's migration, so either side finds nothing to do in a
// database the other one created.
func (d *Driver) PlanMigration(ctx context.Context) (*db.Migration, error) {
	var m *db.Migration
	// The catalog may be locked by another instance that migrates.
	err := d.retry(ctx, func() (err error) {
		m, err = d.plan(ctx, d.conn)
		return err
	})
	if err != nil {
		return nil, err
	}
	m.Apply = func(ctx context.Context) error {
		if len(m.Unsafe) > 0 {
			return fmt.Errorf("%w: %s", db.ErrUnsafeMigration, strings.Join(m.Unsafe, " "))
		}
		if len(m.Statements) == 0 {
			return nil
		}
		return d.apply(ctx, m.Statements)
	}
	return m, nil
}

// CreateStatements plans the migration of an empty database.
func CreateStatements(d Dialect, o db.OpenOptions, opts Options) ([]string, error) {
	m, err := New(emptyDatabase{d}, nil, o, opts).plan(context.Background(), nil)
	if err != nil {
		return nil, err
	}
	return m.Statements, nil
}

// emptyDatabase answers all questions about the live database without asking it.
type emptyDatabase struct{ Dialect }

func (emptyDatabase) DefaultSchema(context.Context, Conn) (string, error) { return "", nil }
func (emptyDatabase) SearchPath(context.Context, Conn) ([]string, error)  { return nil, nil }

func (emptyDatabase) Tables(context.Context, Conn, []string) ([]TableInfo, error) { return nil, nil }

func (emptyDatabase) Indexes(context.Context, Conn, []string) ([]IndexInfo, error) { return nil, nil }

// apply runs the statements in a transaction. It plans again under a lock,
// because several instances of an application may migrate at the same time.
func (d *Driver) apply(ctx context.Context, statements []string) error {
	return d.atomic(ctx, func(c Conn) (err error) {
		unlock, err := d.dialect.Lock(ctx, c)
		if err != nil {
			return fmt.Errorf("lock for migration: %w", err)
		}
		defer func() { err = errors.Join(err, unlock(context.WithoutCancel(ctx))) }()
		quiet := *d.config // the warnings were already logged
		quiet.log = slog.New(slog.DiscardHandler)
		now, err := quiet.plan(ctx, c)
		if err != nil {
			return err
		}
		if len(now.Statements) == 0 {
			return nil
		}
		if !slices.Equal(now.Statements, statements) {
			return errors.New("sqldb: the database changed after the migration was planned, plan it again")
		}
		for _, s := range statements {
			if _, err := c.Exec(ctx, s, nil); err != nil {
				return fmt.Errorf("migration statement %q: %w", s, err)
			}
		}
		return nil
	})
}

// planner collects the statements of one migration.
type planner struct {
	*config
	ctx    context.Context
	conn   Conn
	tables []*physicalTable
	live   map[string]*TableInfo
	out    *db.Migration
	// deferred indexes run last, when all tables and columns exist.
	deferred  []string
	populated map[string]bool
	// extraCascades is empty unless Syntax.SingleCascade is set.
	extraCascades map[*db.Column]bool
}

func (c *config) plan(ctx context.Context, conn Conn) (*db.Migration, error) {
	tables, err := c.physicalTables()
	if err != nil {
		return nil, err
	}
	def, err := c.dialect.DefaultSchema(ctx, conn)
	if err != nil {
		return nil, err
	}
	schemas := c.schemas(def)
	found, err := c.dialect.Tables(ctx, conn, schemas)
	if err != nil {
		return nil, err
	}
	indexes, err := c.dialect.Indexes(ctx, conn, schemas)
	if err != nil {
		return nil, err
	}
	p := &planner{config: c, ctx: ctx, conn: conn, tables: tables, live: map[string]*TableInfo{}, out: &db.Migration{}, populated: map[string]bool{}}
	if c.syntax.SingleCascade {
		p.extraCascades = extraCascades(c.schema)
	}
	schemaOf := func(name string) (string, string) {
		schema, table := c.split(name)
		if schema == "" {
			schema = def
		}
		return schema, table
	}
	for _, t := range tables {
		schema, name := schemaOf(t.name)
		if i := slices.IndexFunc(found, func(i TableInfo) bool { return !i.Virtual && i.Name == name && i.Schema == schema }); i >= 0 {
			p.live[t.name] = &found[i]
		}
	}
	for _, f := range compare(tables, p.live, func(t *physicalTable) bool { return t.unmanaged }) {
		if f.Problem == db.UnexpectedRequiredColumn {
			p.out.Problems = append(p.out.Problems, f.String())
		}
	}

	var (
		create  []*physicalTable
		added   []string // statements for table indexes
		planned = map[string]resolvedIndex{}
	)
	for _, t := range tables {
		if t.unmanaged {
			continue
		}
		live := p.live[t.name]
		schema, name := schemaOf(t.name)
		for _, index := range t.indexes {
			missing, err := p.indexMissing(t, index, schema, name, indexes, planned)
			if err != nil {
				return nil, err
			}
			if missing {
				if live != nil {
					if err := p.fitsIndexKey(t, index, live); err != nil {
						return nil, err
					}
				}
				added = append(added, p.createIndex(t.name, index, ""))
			}
		}
		if live == nil {
			create = append(create, t)
			continue
		}
		p.compareColumns(t, live)
	}
	create = creationOrder(c.schema, create)
	if c.Schema != "" && len(create) > 0 {
		p.out.Statements = append(p.out.Statements, "create schema if not exists "+c.quoted(c.Schema))
	}
	for _, t := range tables {
		if live := p.live[t.name]; live != nil && !t.unmanaged {
			if err := p.addColumns(t, live); err != nil {
				return nil, err
			}
		}
	}
	for _, t := range create {
		p.createTable(t)
	}
	p.out.Statements = slices.Concat(p.out.Statements, p.deferred, added)
	return p.out, nil
}

// creationOrder sorts tables by their configured order, and moves tables ahead
// that a foreign key of an earlier one needs.
func creationOrder(schema db.Schema, tables []*physicalTable) []*physicalTable {
	slices.SortStableFunc(tables, func(a, b *physicalTable) int { return cmp.Compare(a.order, b.order) })
	out := make([]*physicalTable, 0, len(tables))
	seen := map[*physicalTable]bool{}
	var visit func(t *physicalTable)
	visit = func(t *physicalTable) {
		if seen[t] {
			return
		}
		seen[t] = true
		for _, col := range t.columns {
			if col.Ref == nil {
				continue
			}
			if target := schema.Table(col.Ref.Table); target != nil {
				if i := slices.IndexFunc(tables, func(o *physicalTable) bool { return o.name == target.Name }); i >= 0 {
					visit(tables[i])
				}
			}
		}
		out = append(out, t)
	}
	for _, t := range tables {
		visit(t)
	}
	return out
}

func indexKey(schema, table, index string) string {
	return strings.ToLower(schema + "\x00" + table + "\x00" + index)
}

// indexMissing compares a table index with the live database. An index of the
// same name must have the same definition, since a partial or non-unique one
// would silently give up the guarantee.
func (p *planner) indexMissing(t *physicalTable, index resolvedIndex, schema, table string, live []IndexInfo, planned map[string]resolvedIndex) (bool, error) {
	key := indexKey(schema, table, index.name)
	if index.advisory && slices.ContainsFunc(live, func(l IndexInfo) bool {
		return l.Schema == schema && strings.EqualFold(l.Table, table) && (strings.EqualFold(l.Name, index.name) ||
			l.Full && len(l.Columns) >= len(index.columns) && slices.Equal(l.Columns[:len(index.columns)], index.columns))
	}) {
		return false, nil
	}
	for _, l := range live {
		if indexKey(l.Schema, l.Table, l.Name) != key {
			continue
		}
		if l.Unique != index.unique || !l.Full || !slices.Equal(l.Columns, index.columns) {
			return false, fmt.Errorf("database index %q on table %q does not match the configured fields and uniqueness: rename or replace the existing index, then run the migration again", index.name, t.name)
		}
		return false, nil
	}
	if p.syntax.SharedIndexNames {
		for _, l := range live {
			if strings.EqualFold(l.Name, index.name) && l.Schema == schema && !strings.EqualFold(l.Table, table) {
				return false, fmt.Errorf("database index name %q is already used by table %q: index names must be unique across the schema", index.name, l.Table)
			}
		}
	}
	if other, ok := planned[key]; ok {
		if other.unique != index.unique || !slices.Equal(other.columns, index.columns) {
			return false, fmt.Errorf("database index name %q identifies more than one index on table %q", index.name, t.name)
		}
		return false, nil
	}
	planned[key] = index
	return true, nil
}

// fitsIndexKey refuses an index on existing columns whose values can exceed
// the key size, because the database would reject later inserts.
func (p *planner) fitsIndexKey(t *physicalTable, index resolvedIndex, live *TableInfo) error {
	limit := int64(p.syntax.IndexKeyBytes)
	if limit == 0 {
		return nil
	}
	product := "MySQL"
	if p.dialect.Name() == "mssql" {
		product = "SQL Server"
	}
	var need int64
	for _, name := range index.columns {
		col := t.column(name)
		switch info := live.column(name); {
		case col == nil:
		case col.Kind != db.KindString:
			need += otherKeyBytes
		case info == nil:
			need += int64(p.indexLength(t, name) * p.syntax.IndexCharBytes)
		case info.Bytes == 0:
			return fmt.Errorf("cannot create database index %q on existing table %q because column %q is not bounded for %s: change it to a bounded string column, resolve oversized values, then run the migration again", index.name, t.name, name, product)
		default:
			need += info.Bytes
		}
	}
	if need > limit {
		return fmt.Errorf("cannot create database index %q on existing table %q because its columns can exceed %s's %d-byte index key limit: bound the indexed string columns to the generated schema lengths, resolve oversized values, then run the migration again", index.name, t.name, product, limit)
	}
	return nil
}

// compareColumns reports drift that the migration leaves alone.
func (p *planner) compareColumns(t *physicalTable, live *TableInfo) {
	for _, col := range t.columns {
		info := live.column(col.Physical())
		if info == nil {
			continue
		}
		if !col.Nullable && info.Nullable {
			p.log.WarnContext(p.ctx, fmt.Sprintf("Column %q on table %q stays nullable while the schema declares the field required, so existing rows can still hold null. Backfill every row for this column and enforce NOT NULL to remove the drift.", col.Physical(), t.name))
		}
		kind := col.Kind
		if col.IsID() { // integers and uuids are declared by the id mode
			kind = db.KindString
			if p.ids.Serial() {
				kind = db.KindInt
			}
		}
		if !p.dialect.Accepts(kind, NormalizeType(info.Type)) {
			p.log.WarnContext(p.ctx, fmt.Sprintf("Field %s in table %s has a different type in the database. Expected %s but got %s.", col.Physical(), t.name, columnKind(col), info.Type))
		}
	}
}

// NormalizeType strips the length of a declared type.
func NormalizeType(t string) string {
	t, _, _ = strings.Cut(strings.ToLower(t), "(")
	return strings.TrimSpace(t)
}

func columnKind(c *db.Column) string {
	if len(c.Enum) > 0 {
		return strings.Join(c.Enum, ",")
	}
	return KindName(c.Kind)
}

// KindName returns the name of a kind in the schema of the TypeScript version.
func KindName(k db.Kind) string {
	switch k {
	case db.KindInt, db.KindFloat:
		return "number"
	case db.KindBool:
		return "boolean"
	case db.KindTime:
		return "date"
	case db.KindJSON:
		return "json"
	case db.KindStrings:
		return "string[]"
	case db.KindInts:
		return "number[]"
	}
	return "string"
}

func (c *config) quoted(name string) string { return string(appendIdent(nil, name, c.syntax.Quote)) }

// qualified quotes a table name with its schema.
func (c *config) qualified(table string) string {
	schema, name := c.split(table)
	if schema == "" {
		return c.quoted(name)
	}
	return c.quoted(schema) + "." + c.quoted(name)
}

func (c *config) createIndex(table string, index resolvedIndex, where string) string {
	var b strings.Builder
	b.WriteString("create ")
	if index.unique {
		b.WriteString("unique ")
	}
	b.WriteString("index " + c.quoted(index.name) + " on " + c.qualified(table) + " (")
	for i, name := range index.columns {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(c.quoted(name))
	}
	b.WriteString(")" + where)
	return b.String()
}

// columnIndex creates the index of a single column that is indexed or unique.
func (p *planner) columnIndex(t *physicalTable, col *db.Column) {
	name := col.Physical()
	where := ""
	if col.Unique && col.Nullable && p.syntax.NullsCollide {
		where = " where " + p.quoted(name) + " is not null"
	}
	p.deferred = append(p.deferred, p.createIndex(t.name, resolvedIndex{
		name:    db.IndexName(t.name, []string{name}, col.Unique),
		columns: []string{name},
		unique:  col.Unique,
	}, where))
}

func (p *planner) columnType(t *physicalTable, col *db.Column) string {
	spec := ColumnSpec{Column: col, IDs: p.ids, IndexLength: p.indexLength(t, col.Physical())}
	if col.Ref != nil && !col.IsID() {
		if table, target := p.referenced(col.Ref); target != nil && target.Ref == nil {
			if i := slices.IndexFunc(p.tables, func(o *physicalTable) bool { return o.name == table.Name }); i >= 0 {
				spec.Target = p.columnType(p.tables[i], target)
			}
		}
	}
	return p.dialect.ColumnType(spec)
}

// referenced resolves a foreign key, or returns nil for tables that are not
// part of the schema.
func (c *config) referenced(ref *db.Reference) (*db.Table, *db.Column) {
	t := c.schema.Table(ref.Table)
	if t == nil {
		return nil, nil
	}
	return t, t.Column(ref.Column)
}

// references returns the foreign key clause of a column.
func (p *planner) references(col *db.Column) string {
	ref := col.Ref
	if ref == nil {
		return ""
	}
	// Tables outside the schema are referenced by the name that was given.
	table, column := ref.Table, ref.Column
	if t, c := p.referenced(ref); t != nil {
		table = t.Name
		if c != nil {
			column = c.Physical()
		}
	}
	action := p.onDelete(ref.OnDelete)
	if p.extraCascades[col] {
		if ref.OnDelete == db.SetNull {
			// No other way clears it, and "no action" would forbid the deletion.
			return ""
		}
		action = "no action"
	}
	return " references " + p.qualified(table) + " (" + p.quoted(column) + ") on delete " + action
}

func (p *planner) onDelete(a db.OnDelete) string {
	switch a {
	case db.NoAction:
		return "no action"
	case db.Restrict:
		if p.syntax.NoRestrict {
			return "no action"
		}
		return "restrict"
	case db.SetNull:
		return "set null"
	case db.SetDefault:
		return "set default"
	}
	return "cascade"
}

// timeDefault reports whether a column is declared with the current time as
// its default.
func (p *planner) timeDefault(col *db.Column) bool {
	return col.Kind == db.KindTime && col.Default != nil && !col.DefaultConst && p.syntax.Now != ""
}

func notNull(col *db.Column) string {
	if col.Nullable {
		return ""
	}
	return " not null"
}

func (p *planner) createTable(t *physicalTable) {
	var b strings.Builder
	b.WriteString("create table " + p.qualified(t.name) + " (" + p.quoted(t.id.Physical()) + " " + p.dialect.PrimaryKey(p.ids))
	for _, col := range t.columns {
		b.WriteString(", " + p.quoted(col.Physical()) + " " + p.columnType(t, col))
		if p.timeDefault(col) {
			b.WriteString(" default " + p.syntax.Now)
		}
		b.WriteString(notNull(col))
		// A database that treats NULLs as duplicates gets a filtered index.
		inline := col.Unique && !(col.Nullable && p.syntax.NullsCollide)
		if inline {
			b.WriteString(" unique")
		}
		b.WriteString(p.references(col))
		if (col.Index || col.Unique) && !inline {
			p.columnIndex(t, col)
		}
	}
	b.WriteString(")")
	p.out.Statements = append(p.out.Statements, b.String())
}

func (p *planner) addColumns(t *physicalTable, live *TableInfo) error {
	for _, col := range t.columns {
		name := col.Physical()
		if live.column(name) != nil {
			continue
		}
		literal, hasLiteral := p.literalDefault(t, col)
		if !col.Nullable && !p.timeDefault(col) && !hasLiteral {
			populated, err := p.hasRows(t.name)
			if err != nil {
				return err
			}
			if populated {
				detail := ""
				if col.Kind == db.KindString && len(col.Enum) == 0 {
					detail = " For a text column, every existing row ends up with the same empty string."
				}
				p.out.Unsafe = append(p.out.Unsafe, fmt.Sprintf("Cannot add required column %q to populated table %q: the schema declares no default value, so existing rows have no value to backfill. MySQL accepts this statement instead of rejecting it and fills every existing row with an implicit default for the column type, reporting a successful migration over corrupted data.%s Add the column as nullable, backfill a correct value for every row, then make it NOT NULL.", name, t.name, detail))
			}
		}
		// The unique constraint is always a separate index here, since SQLite
		// cannot add a unique column.
		if col.Index || col.Unique {
			p.columnIndex(t, col)
			if col.Unique && !col.Nullable && col.DefaultConst {
				p.log.WarnContext(p.ctx, fmt.Sprintf("Adding unique column %q to existing table %q backfills every existing row with its default value. If the table has more than one row, creating the unique index %q will fail; backfill distinct values manually, then re-run the migration or create the index yourself.", name, t.name, db.IndexName(t.name, []string{name}, true)))
			}
		}
		s := "alter table " + p.qualified(t.name) + p.syntax.AddColumn + p.quoted(name) + " " + p.columnType(t, col)
		switch {
		case p.timeDefault(col):
			s += " default " + p.syntax.Now
		case hasLiteral:
			s += " default " + literal
		}
		p.out.Statements = append(p.out.Statements, s+notNull(col)+p.references(col))
	}
	return nil
}

// literalDefault returns the constant default of a new column. Nullable unique
// columns get none, because NULL is the only value all existing rows can share.
func (p *planner) literalDefault(t *physicalTable, col *db.Column) (string, bool) {
	if !col.DefaultConst || col.Default == nil || col.Unique && col.Nullable {
		return "", false
	}
	switch v := col.Default().(type) {
	case string:
		s := "'" + strings.ReplaceAll(v, "'", "''") + "'"
		if p.syntax.TextDefaultParens {
			s = "'" + strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), "'", "''") + "'"
			if p.columnType(t, col) == "text" {
				s = "(" + s + ")"
			}
		}
		return s, col.Kind == db.KindString
	case bool:
		if p.syntax.BoolLiterals {
			return strconv.FormatBool(v), true
		}
		if v {
			return "1", true
		}
		return "0", true
	case int64:
		return strconv.FormatInt(v, 10), true
	case int:
		return strconv.Itoa(v), true
	case float64:
		return strconv.FormatFloat(v, 'g', -1, 64), true
	}
	return "", false
}

func (p *planner) hasRows(table string) (bool, error) {
	if known, ok := p.populated[table]; ok {
		return known, nil
	}
	query := "select 1 from " + p.qualified(table) + " limit 1"
	if p.syntax.Top {
		query = "select top (1) 1 from " + p.qualified(table)
	}
	rows, err := p.conn.Query(p.ctx, query, nil, countColumn)
	if err != nil {
		return false, err
	}
	res, err := buffer(rows, countColumn)
	if err != nil {
		return false, err
	}
	p.populated[table] = res.len() > 0
	return res.len() > 0, nil
}
