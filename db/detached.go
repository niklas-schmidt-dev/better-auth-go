package db

import "uuid"

// New returns an id for a record of the table that is kept outside the
// database. Strategies that leave ids to the database yield a random one.
func (i IDs) New(table string) string {
	switch i.mode {
	case idUUID:
		return uuid.NewV4().String()
	case idCustom:
		if id := i.generate(table); id != "" {
			return id
		}
	}
	return randomID()
}

// Restore gives values that were read from JSON the Go types of their columns
// back, in place: times are strings there and all numbers float64. A value that
// does not fit its column stays as it is.
func (v Values) Restore(columns []*Column) {
	for _, c := range columns {
		x, ok := v[c.Name]
		if !ok || x == nil || c.Decode != nil || c.IsID() || c.Kind == KindString || c.Kind == KindJSON {
			continue
		}
		if y, err := c.Kind.normalize(x); err == nil {
			v[c.Name] = y
		}
	}
}

// Random reports whether ids are random strings generated here, the default.
func (i IDs) Random() bool { return i.mode == idRandom }
