package mongodb

import (
	"fmt"
	"regexp"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// nothing is a filter that matches no document and costs no scan.
var nothing = bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: bson.A{}}}}}

// filter translates conditions. The prefix leads to the document that holds
// the columns.
//
// The server treats null and a missing field as one value that equals itself
// and differs from every other one. In SQL neither holds, so negations exclude
// null explicitly.
func (c *config) filter(prefix string, conds []db.Cond, or bool) (bson.D, error) {
	parts := make([]bson.D, len(conds))
	for i := range conds {
		var err error
		if conds[i].Column == nil {
			parts[i], err = c.filter(prefix, conds[i].Group, conds[i].Or)
		} else {
			parts[i], err = c.condition(prefix, &conds[i])
		}
		if err != nil {
			return nil, err
		}
	}
	switch {
	case len(parts) == 1:
		return parts[0], nil
	case len(parts) == 0 && or:
		return nothing, nil
	case len(parts) == 0:
		return bson.D{}, nil
	case or:
		return bson.D{{Key: "$or", Value: parts}}, nil
	}
	return bson.D{{Key: "$and", Value: parts}}, nil
}

func (c *config) condition(prefix string, cond *db.Cond) (bson.D, error) {
	col, name := cond.Column, prefix+field(cond.Column)
	compare := func(op string, v any) bson.D { return bson.D{{Key: name, Value: bson.D{{Key: op, Value: v}}}} }

	if cond.Op == db.OpIn || cond.Op == db.OpNotIn {
		list, ok := cond.Value.([]any)
		if !ok {
			return nil, fmt.Errorf("mongodb: column %s: list expected", col.Physical())
		}
		values := make(bson.A, len(list), len(list)+1)
		for i, v := range list {
			var err error
			if values[i], err = c.operand(cond, v); err != nil {
				return nil, err
			}
		}
		switch {
		case cond.Op == db.OpIn:
			return compare("$in", values), nil
		case len(list) == 0:
			return bson.D{}, nil
		}
		return compare("$nin", append(values, nil)), nil
	}

	if cond.Value == nil {
		null := bson.A{nil}
		if col.Kind == db.KindJSON {
			null = append(null, "null") // see decodeJSON
		}
		switch cond.Op {
		case db.OpEq:
			return compare("$in", null), nil
		case db.OpNe:
			return compare("$nin", null), nil
		}
		return nothing, nil
	}

	switch cond.Op {
	case db.OpContains, db.OpHasPrefix, db.OpHasSuffix:
		s, ok := cond.Value.(string)
		if !ok {
			return nil, fmt.Errorf("mongodb: column %s: string expected", col.Physical())
		}
		pattern := quote(s)
		switch cond.Op {
		case db.OpHasPrefix:
			pattern = "^" + pattern
		case db.OpHasSuffix:
			pattern += `\z`
		}
		return bson.D{{Key: name, Value: regex(pattern, cond.Fold)}}, nil
	}

	v, err := c.operand(cond, cond.Value)
	if err != nil {
		return nil, err
	}
	switch cond.Op {
	case db.OpEq:
		return bson.D{{Key: name, Value: v}}, nil
	case db.OpNe:
		return compare("$nin", bson.A{v, nil}), nil
	case db.OpLt:
		return compare("$lt", v), nil
	case db.OpLte:
		return compare("$lte", v), nil
	case db.OpGt:
		return compare("$gt", v), nil
	case db.OpGte:
		return compare("$gte", v), nil
	}
	return nil, fmt.Errorf("mongodb: unknown operator %d", cond.Op)
}

// operand returns the value to compare with. For a case-insensitive test of
// equality that is a pattern, which the operators for equality and lists
// accept in place of a value.
func (c *config) operand(cond *db.Cond, v any) (any, error) {
	if cond.Fold && !cond.Column.IsID() {
		switch cond.Op {
		case db.OpEq, db.OpNe, db.OpIn, db.OpNotIn:
			if s, ok := v.(string); ok {
				return regex("^"+quote(s)+`\z`, true), nil
			}
		}
	}
	return c.encode(cond.Column, v)
}

func regex(pattern string, fold bool) bson.Regex {
	r := bson.Regex{Pattern: pattern}
	if fold {
		r.Options = "i"
	}
	return r
}

// quote returns a pattern that matches the text literally. Patterns end at a
// null byte.
func quote(s string) string { return strings.ReplaceAll(regexp.QuoteMeta(s), "\x00", `\x00`) }
