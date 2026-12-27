package sqldb

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// builder writes one statement. Identifiers are always quoted and values
// always bound.
type builder struct {
	*config
	b     []byte
	args  []any
	table *db.Table
	alias string // qualifies columns, for joins
	// uuids holds the columns with a native uuid type. It is nil unless ids
	// are UUIDs and the database has such a type.
	uuids map[columnKey]bool
	err   error
}

func (c *config) statement(t *db.Table) *builder {
	b := &builder{config: c, b: make([]byte, 0, 512), table: t}
	if c.NativeUUID && c.ids.UUID() {
		b.uuids = noUUIDs
		if live := c.uuids.Load(); live != nil {
			b.uuids = live.columns
		}
	}
	return b
}

func (b *builder) str(s ...string) *builder {
	for _, s := range s {
		b.b = append(b.b, s...)
	}
	return b
}

func (b *builder) ident(name string) *builder {
	b.b = appendIdent(b.b, name, b.syntax.Quote)
	return b
}

func appendIdent(b []byte, name string, quote byte) []byte {
	b = append(b, quote)
	for i := range len(name) {
		if name[i] == quote {
			b = append(b, quote)
		}
		b = append(b, name[i])
	}
	return append(b, quote)
}

func (b *builder) tableName(name string) *builder {
	schema, name := b.split(name)
	if schema != "" {
		b.ident(schema).str(".")
	}
	return b.ident(name)
}

func (b *builder) column(c *db.Column) *builder {
	if b.alias != "" {
		b.str(b.alias, ".")
	}
	return b.ident(c.Physical())
}

// columns writes the list of columns to read, each after prefix.
func (b *builder) columns(cols []*db.Column, prefix string) *builder {
	for i, c := range cols {
		if i > 0 {
			b.str(", ")
		}
		if c.Kind == db.KindTime {
			b.str(b.syntax.TimeOperator)
		}
		b.str(prefix).column(c)
	}
	return b
}

// arg binds v as a value of column c.
func (b *builder) arg(c *db.Column, v any) *builder {
	bound, err := b.bind(c, v)
	if err != nil && b.err == nil {
		b.err = fmt.Errorf("column %s: %w", c.Physical(), err)
	}
	return b.bound(bound)
}

// bound adds an argument that is already in the form of the driver.
func (b *builder) bound(v any) *builder {
	b.args = append(b.args, v)
	b.b = b.syntax.Param(b.b, len(b.args))
	return b
}

// isDocument reports whether values of the kind are stored as JSON.
func isDocument(k db.Kind) bool {
	return k == db.KindJSON || k == db.KindStrings || k == db.KindInts
}

func (c *config) bind(col *db.Column, v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	switch {
	case isDocument(col.Kind):
		doc, err := json.Marshal(v)
		return string(doc), err
	case col.Kind == db.KindTime, col.Kind == db.KindBool:
		return c.dialect.Bind(v), nil
	}
	return v, nil
}

func (b *builder) where(conds []db.Cond) *builder {
	if len(conds) == 0 {
		return b
	}
	return b.str(" WHERE ").join(conds, " AND ")
}

func (b *builder) join(conds []db.Cond, op string) *builder {
	for i := range conds {
		if i > 0 {
			b.str(op)
		}
		b.cond(&conds[i])
	}
	return b
}

const (
	always = "1 = 1"
	never  = "1 = 0"
)

func (b *builder) cond(c *db.Cond) {
	if c.Column == nil {
		switch {
		case len(c.Group) > 0 && c.Or:
			b.str("(").join(c.Group, " OR ").str(")")
		case len(c.Group) > 0:
			b.str("(").join(c.Group, " AND ").str(")")
		case c.Or:
			b.str(never)
		default:
			b.str(always)
		}
		return
	}
	switch c.Op {
	case db.OpIn, db.OpNotIn:
		b.in(c)
		return
	case db.OpContains, db.OpHasPrefix, db.OpHasSuffix:
		b.like(c)
		return
	}
	if c.Value == nil {
		switch c.Op {
		case db.OpEq:
			b.column(c.Column).str(" IS NULL")
		case db.OpNe:
			b.column(c.Column).str(" IS NOT NULL")
		default:
			b.str(never)
		}
		return
	}
	if b.malformed(c.Column, c.Value) {
		if c.Op == db.OpNe {
			b.column(c.Column).str(" IS NOT NULL")
		} else {
			b.str(never)
		}
		return
	}
	var op string
	switch c.Op {
	case db.OpEq:
		op = " = "
	case db.OpNe:
		op = " <> "
	case db.OpLt:
		op = " < "
	case db.OpLte:
		op = " <= "
	case db.OpGt:
		op = " > "
	case db.OpGte:
		op = " >= "
	default:
		b.err = fmt.Errorf("unknown operator %d", c.Op)
		return
	}
	if s, ok := c.Value.(string); ok && c.Fold {
		b.lower(c.Column).str(op, "LOWER(").bound(s).str(")")
		return
	}
	b.column(c.Column).str(op).operand(c.Column, c.Value)
}

// operand binds the right side of a comparison.
func (b *builder) operand(c *db.Column, v any) *builder {
	if s, ok := v.(string); ok && b.syntax.CastASCII && c.Kind == db.KindString && FitsVarchar(s) {
		return b.str("CAST(").bound(v).str(" AS varchar(8000))")
	}
	return b.arg(c, v)
}

// text writes a column as an operand of text functions.
func (b *builder) text(c *db.Column) *builder {
	if b.uuids != nil && c.IsID() {
		return b.str("CAST(").column(c).str(" AS text)")
	}
	return b.column(c)
}

func (b *builder) lower(c *db.Column) *builder { return b.str("LOWER(").text(c).str(")") }

func (b *builder) in(c *db.Cond) {
	list, ok := c.Value.([]any)
	if !ok {
		b.err = fmt.Errorf("column %s: list has type %T, want []any", c.Column.Physical(), c.Value)
		return
	}
	not := c.Op == db.OpNotIn
	if b.isUUID(c.Column) {
		list = slices.DeleteFunc(slices.Clone(list), func(v any) bool { return b.malformed(c.Column, v) })
		if len(list) == 0 && not && len(c.Value.([]any)) > 0 {
			b.column(c.Column).str(" IS NOT NULL")
			return
		}
	}
	if isDocument(c.Column.Kind) {
		list = slices.Clone(list)
		for i, v := range list {
			if list[i], b.err = b.bind(c.Column, v); b.err != nil {
				return
			}
		}
	}
	switch {
	case len(list) == 0 && not:
		b.str(always)
		return
	case len(list) == 0:
		b.str(never)
		return
	case b.syntax.ArrayIn && !c.Fold:
		op := " = ANY("
		if not {
			op = " <> ALL("
		}
		b.column(c.Column).str(op).bound(arrayLiteral(list)).str(")")
		return
	}
	if c.Fold {
		b.lower(c.Column)
	} else {
		b.column(c.Column)
	}
	if not {
		b.str(" NOT")
	}
	b.str(" IN (")
	if b.syntax.JSONRows != nil && len(b.args)+len(list) > b.syntax.MaxArgs-spareArgs {
		b.jsonList(c, list)
		b.str(")")
		return
	}
	for i, v := range list {
		if i > 0 {
			b.str(", ")
		}
		switch {
		case c.Fold:
			b.str("LOWER(").bound(v).str(")")
		case isDocument(c.Column.Kind):
			b.bound(v)
		default:
			b.operand(c.Column, v)
		}
	}
	b.str(")")
}

// spareArgs is the room that a list leaves for the arguments after it.
const spareArgs = 100

// jsonList writes a subquery that reads the list from a single argument.
func (b *builder) jsonList(c *db.Cond, list []any) {
	values := list
	if !isDocument(c.Column.Kind) { // which are bound already
		values = make([]any, len(list))
		for i, v := range list {
			if values[i], b.err = b.bind(c.Column, v); b.err != nil {
				return
			}
		}
	}
	doc, err := json.Marshal(values, jsontext.AllowInvalidUTF8(true))
	if err != nil {
		b.err = fmt.Errorf("column %s: %w", c.Column.Physical(), err)
		return
	}
	value := "value"
	if c.Fold {
		value = "LOWER(value)"
	}
	b.args = append(b.args, string(doc))
	param := string(b.syntax.Param(nil, len(b.args)))
	// There is no NULL, but SQL Server has to know that. Otherwise it compares every
	// row with every value for NOT IN.
	b.str("SELECT ", value, " FROM ", b.syntax.JSONRows(param, values), " WHERE value IS NOT NULL")
}

// arrayLiteral formats a list as PostgreSQL array text, which the server
// parses with the element type of the column.
func arrayLiteral(list []any) string {
	b := []byte{'{'}
	for i, v := range list {
		if i > 0 {
			b = append(b, ',')
		}
		switch v := v.(type) {
		case string:
			b = append(b, '"')
			for i := range len(v) {
				if v[i] == '"' || v[i] == '\\' {
					b = append(b, '\\')
				}
				b = append(b, v[i])
			}
			b = append(b, '"')
		case int64:
			b = strconv.AppendInt(b, v, 10)
		case float64:
			b = strconv.AppendFloat(b, v, 'g', -1, 64)
		case bool:
			b = strconv.AppendBool(b, v)
		case time.Time:
			b = append(b, '"')
			b = UTC(v).AppendFormat(b, ISO)
			b = append(b, '"')
		default:
			b = fmt.Appendf(b, "%q", fmt.Sprint(v))
		}
	}
	return string(append(b, '}'))
}

// LIKE patterns are escaped with a character that is neither special in
// string literals nor changed by LOWER.
const likeEscape = " ESCAPE '!'"

var (
	likeEscaper      = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")
	likeClassEscaper = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_", "[", "![")
)

func (b *builder) like(c *db.Cond) {
	if c.Value == nil {
		b.str(never)
		return
	}
	s, ok := c.Value.(string)
	if !ok {
		s = fmt.Sprint(c.Value)
	}
	if b.syntax.LikeClass {
		s = likeClassEscaper.Replace(s)
	} else {
		s = likeEscaper.Replace(s)
	}
	if c.Op != db.OpHasPrefix {
		s = "%" + s
	}
	if c.Op != db.OpHasSuffix {
		s += "%"
	}
	switch {
	case !c.Fold:
		b.text(c.Column).str(" LIKE ").bound(s)
	case b.syntax.ILike:
		b.text(c.Column).str(" ILIKE ").bound(s)
	default:
		b.lower(c.Column).str(" LIKE LOWER(").bound(s).str(")")
	}
	b.str(likeEscape)
}

// isUUID reports whether the column has the native uuid type, which rejects
// other text.
func (b *builder) isUUID(c *db.Column) bool {
	return b.uuids != nil && c.IsID() && b.uuids[columnKey{b.table.Name, c.Physical()}]
}

func (b *builder) malformed(c *db.Column, v any) bool {
	s, ok := v.(string)
	return ok && !validUUID(s) && b.isUUID(c)
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	_, err := uuid.Parse(s)
	return err == nil
}

// limit writes the row limit and offset at the end of a query. The limit is part
// of the text: SQLite would compile a statement with a bound one twice, and a
// planner that knows the number picks a better plan. There are few different
// ones, unlike offsets.
func (b *builder) limit(limit, offset int) *builder {
	s := b.syntax
	if s.Top {
		if offset > 0 {
			b.str(" OFFSET ").bound(int64(offset)).str(" ROWS")
			if limit > 0 {
				b.str(" FETCH NEXT ").int(limit).str(" ROWS ONLY")
			}
		}
		return b
	}
	if limit > 0 {
		b.str(" LIMIT ").int(limit)
	} else if offset > 0 {
		b.str(s.NoLimit)
	}
	if offset > 0 {
		b.str(" OFFSET ").bound(int64(offset))
	}
	return b
}

func (b *builder) int(n int) *builder {
	b.b = strconv.AppendInt(b.b, int64(n), 10)
	return b
}

func (b *builder) selectRows(q *db.Select) *builder {
	b.str("SELECT ")
	if b.syntax.Top && q.Limit > 0 && q.Offset == 0 {
		b.str("TOP (").int(q.Limit).str(") ")
	}
	base := ""
	if q.Join != nil {
		base = "t"
	}
	b.alias = base
	b.columns(q.Columns, "")
	if j := q.Join; j != nil {
		b.alias = "j"
		if len(q.Columns) > 0 && len(j.Columns) > 0 {
			b.str(", ")
		}
		b.columns(j.Columns, "")
		b.str(" FROM ").tableName(q.Table.Name).str(" AS t INNER JOIN ").tableName(j.Table.Name).str(" AS j ON ")
		b.column(j.Right).str(" = ")
		b.alias = base
		b.column(j.Left)
		if len(j.Where) > 0 {
			b.alias, b.table = "j", j.Table
			b.str(" AND ").join(j.Where, " AND ")
			b.alias, b.table = base, q.Table
		}
	} else {
		b.str(" FROM ").tableName(q.Table.Name)
	}
	b.where(q.Where)
	for i, o := range q.OrderBy {
		if i == 0 {
			b.str(" ORDER BY ")
		} else {
			b.str(", ")
		}
		b.column(o.Column)
		if o.Desc {
			b.str(" DESC")
		}
	}
	if b.syntax.Top && q.Offset > 0 && len(q.OrderBy) == 0 {
		b.str(" ORDER BY ").column(idColumn(q.Table)) // OFFSET requires an order
	}
	return b.limit(q.Limit, q.Offset)
}

// returning writes the clause that reads back written rows. Row is the
// pseudo-table of an OUTPUT clause, whose place is before VALUES or WHERE.
func (b *builder) returning(style Returning, cols []*db.Column, row string) *builder {
	if len(cols) == 0 || b.syntax.Returning != style {
		return b
	}
	if style == OutputClause {
		return b.str(" OUTPUT ").columns(cols, row)
	}
	return b.str(" RETURNING ").columns(cols, "")
}

func (b *builder) insert(q *db.Insert, returning []*db.Column) *builder {
	b.str("INSERT INTO ").tableName(q.Table.Name)
	if len(q.Values) == 0 {
		b.returning(OutputClause, returning, "inserted.")
		return b.str(b.syntax.EmptyInsert).returning(ReturningClause, returning, "")
	}
	b.str(" (")
	for i, a := range q.Values {
		if i > 0 {
			b.str(", ")
		}
		b.column(a.Column)
	}
	b.str(")").returning(OutputClause, returning, "inserted.").str(" VALUES (")
	for i, a := range q.Values {
		if i > 0 {
			b.str(", ")
		}
		b.arg(a.Column, a.Value)
	}
	return b.str(")").returning(ReturningClause, returning, "")
}

func (b *builder) set(assigns []db.Assign) *builder {
	b.str(" SET ")
	for i, a := range assigns {
		if i > 0 {
			b.str(", ")
		}
		b.column(a.Column).str(" = ")
		if a.Add {
			b.str("COALESCE(").column(a.Column).str(", 0) + ")
		}
		b.arg(a.Column, a.Value)
	}
	return b
}

// update writes an update of all matching rows, or of one if one is set.
func (b *builder) update(t *db.Table, set []db.Assign, where []db.Cond, one bool, returning []*db.Column) *builder {
	b.str("UPDATE ")
	if one && b.syntax.Top {
		b.str("TOP (1) ")
	}
	b.tableName(t.Name).set(set).returning(OutputClause, returning, "inserted.")
	return b.target(t, where, one).returning(ReturningClause, returning, "")
}

func (b *builder) delete(t *db.Table, where []db.Cond, one bool, returning []*db.Column) *builder {
	b.str("DELETE ")
	if one && b.syntax.Top {
		b.str("TOP (1) ")
	}
	b.str("FROM ").tableName(t.Name).returning(OutputClause, returning, "deleted.")
	return b.target(t, where, one).returning(ReturningClause, returning, "")
}

// target writes the predicate of a write. For a single row on databases
// without TOP it goes through a subquery that picks and locks the row. The
// subquery waits for concurrent writers and checks the predicate again on the
// row they leave behind, so a row that another caller consumed is not found.
// Skipping locked rows instead would report a miss when that caller rolls
// back, or when the lock belongs to an unrelated foreign key check.
func (b *builder) target(t *db.Table, where []db.Cond, one bool) *builder {
	if !one || b.syntax.Top || pinned(where) {
		return b.where(where)
	}
	id := idColumn(t)
	return b.str(" WHERE ").column(id).str(" = (SELECT ").column(id).str(" FROM ").tableName(t.Name).
		where(where).str(" LIMIT 1", b.syntax.ForUpdate, ")")
}

// pinned reports whether the conditions match one row at most.
func pinned(where []db.Cond) bool {
	return slices.ContainsFunc(where, func(c db.Cond) bool {
		return c.Column != nil && c.Column.Name == "id" && c.Op == db.OpEq && c.Value != nil && !c.Fold
	})
}

// identityInsert allows an explicit id for the insert in b.
func (b *builder) identityInsert(t *db.Table) *builder {
	stmt := b.b
	b.b = nil
	b.str("SET IDENTITY_INSERT ").tableName(t.Name).str(" ON; ").str(string(stmt)).
		str("; SET IDENTITY_INSERT ").tableName(t.Name).str(" OFF")
	return b
}

func idColumn(t *db.Table) *db.Column {
	if c := t.Column("id"); c != nil {
		return c
	}
	return defaultID
}

var defaultID = &db.Column{Name: "id", Kind: db.KindString}
