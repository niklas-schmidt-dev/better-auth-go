package sqldb

import (
	"maps"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// extraCascades returns the foreign keys that must not cascade in a database which
// lets a deletion reach each table in one way only.
//
// Such a key is redundant for deletions: the table is already cleared through
// another one, for example the grants of a group member through the membership
// when the user is deleted. One that would be set to null instead gets no
// constraint, so that the row it names can still be deleted alone.
func extraCascades(schema db.Schema) map[*db.Column]bool {
	extra := map[*db.Column]bool{}
	// below holds the tables a deletion in a table reaches, itself included.
	below := map[string]map[string]bool{}
	for _, t := range schema {
		below[t.Name] = map[string]bool{t.Name: true}
	}
	for _, t := range schema {
		for _, col := range t.Columns {
			if col.Ref == nil || col.Ref.OnDelete == db.NoAction || col.Ref.OnDelete == db.Restrict {
				continue
			}
			parent := schema.Table(col.Ref.Table)
			if parent == nil {
				continue
			}
			if t.Name == parent.Name || reachedTwice(below, parent.Name, t.Name) {
				extra[col] = true
				continue
			}
			for _, reached := range below {
				if reached[parent.Name] {
					maps.Copy(reached, below[t.Name])
				}
			}
		}
	}
	return extra
}

// reachedTwice reports whether a key from child to parent would add a second way
// from any table to another.
func reachedTwice(below map[string]map[string]bool, parent, child string) bool {
	for _, reached := range below {
		if !reached[parent] {
			continue
		}
		for t := range below[child] {
			if reached[t] {
				return true
			}
		}
	}
	return false
}
