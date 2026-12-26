// Package listing translates the filters and the sort order that clients send to
// endpoints with lists. Clients send the members filterField, filterOperator,
// filterValue, sortBy and sortDirection.
package listing

import (
	"slices"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

var operators = map[string]db.Op{
	"": db.OpEq, "eq": db.OpEq, "ne": db.OpNe, "lt": db.OpLt, "lte": db.OpLte, "gt": db.OpGt, "gte": db.OpGte,
	"in": db.OpIn, "not_in": db.OpNotIn, "contains": db.OpContains, "starts_with": db.OpHasPrefix, "ends_with": db.OpHasSuffix,
}

// Column returns the column with a name, or nil. A hidden one counts as missing:
// which rows match, and in which order they come, would reveal what is in it.
func Column(columns []*db.Column, name string) *db.Column {
	i := slices.IndexFunc(columns, func(c *db.Column) bool { return c.Name == name })
	if i < 0 || columns[i].Hidden {
		return nil
	}
	return columns[i]
}

// Compare returns the condition for a column. The operator has to be one that the
// check of the input admits, and "" stands for "eq". A single value for "not_in" is
// a list of one.
func Compare(c *db.Column, operator string, value any) db.Query {
	op := operators[operator]
	if _, list := value.([]any); op == db.OpNotIn && !list {
		value = []any{value}
	}
	return db.Compare(op, c.Name, value)
}

// Sort returns the order by a column. It is ascending unless direction is "desc".
func Sort(c *db.Column, direction string) db.Query {
	if direction == "desc" {
		return db.OrderByDesc(c.Name)
	}
	return db.OrderBy(c.Name)
}
