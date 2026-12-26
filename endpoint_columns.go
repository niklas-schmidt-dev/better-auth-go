package betterauth

import (
	"reflect"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// InputColumns lets an endpoint take values for columns that an application has
// added to a table of a plugin. The input type has a map tagged ",embed" for
// them, which then receives nothing else. Read-only columns are left out.
//
// The values are checked for their type like all input. db.ParseCreate and
// db.ParseUpdate convert them for the database.
type InputColumns struct {
	// Path is the member of the body that holds the map, or "" for the body.
	Path    string
	Columns []*db.Column
	// Partial makes all of them optional, for updates. Otherwise a column must be
	// given unless it is nullable or optional.
	Partial bool
}

func (c InputColumns) option() bind.Option {
	var members []bind.Member
	for _, col := range c.Columns {
		if !col.ReadOnly {
			members = append(members, bind.Member{
				Name: col.Name, Type: inputType(col), Nullable: col.Nullable, Optional: c.Partial || col.Optional,
			})
		}
	}
	return bind.Members(c.Path, members...)
}

func inputType(c *db.Column) reflect.Type {
	switch c.Kind {
	case db.KindString:
		return reflect.TypeFor[string]()
	case db.KindInt, db.KindFloat:
		return reflect.TypeFor[float64]()
	case db.KindBool:
		return reflect.TypeFor[bool]()
	case db.KindTime:
		return reflect.TypeFor[time.Time]()
	case db.KindStrings:
		return reflect.TypeFor[[]string]()
	case db.KindInts:
		return reflect.TypeFor[[]float64]()
	}
	return reflect.TypeFor[any]()
}

func (s *Spec) bindOptions() []bind.Option {
	options := []bind.Option{bind.Optional(s.Optional...)}
	for _, c := range s.Columns {
		options = append(options, c.option())
	}
	return options
}
