// Package rowlock makes transactions wait for each other at a row that they have in
// common, such as the organization whose members they count. Counting alone is not
// enough: no transaction sees the rows that others are about to commit.
package rowlock

import (
	"context"
	"maps"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// attempts is how often a row may change between reading and locking it.
const attempts = 5

// User locks the row of a user, see [Lock]. A user from a session does not do,
// since sessions leave out columns.
func User(ctx context.Context, conn *db.Conn, u *betterauth.User) error {
	return Lock(ctx, conn, u.ID, u, func(u *betterauth.User) db.Values {
		values := db.Values{"createdAt": u.CreatedAt, "updatedAt": u.UpdatedAt}
		maps.Copy(values, u.Extra)
		return values
	})
}

// Lock keeps others who lock the same row waiting until the transaction of ctx
// ends. On a database without transactions it has no effect. The error is
// db.ErrNotFound if the row is gone.
//
// Call it before the transaction reads anything, since some databases show it the
// state at its first read from then on. For the same reason v is what the caller has
// read before the transaction, a complete row. columns returns its values.
//
// What locks a row on every database is to write it. So this writes values that the
// row has already: createdAt, which never changes, and the columns that every update
// would otherwise set.
func Lock[T db.Model](ctx context.Context, conn *db.Conn, id string, v *T, columns func(*T) db.Values) error {
	table, err := conn.Table[T]()
	if err != nil {
		return err
	}
	for range attempts {
		values := columns(v)
		set, where := db.Patch{"createdAt": values["createdAt"]}, []db.Query{db.Eq("id", id)}
		for _, c := range table.Columns {
			if c.OnUpdate == nil {
				continue
			}
			set[c.Name] = values[c.Name]
			// A later change must not be undone.
			switch t := values[c.Name].(type) {
			case nil:
				where = append(where, db.Eq(c.Name, nil))
			case time.Time: // stored with a higher precision than read, maybe
				where = append(where, db.Lt(c.Name, t.Add(time.Millisecond)))
			}
		}
		if n, err := conn.UpdateAll[T](ctx, set, where...); n > 0 || err != nil {
			return err
		}
		if v, err = conn.First[T](ctx, db.Eq("id", id)); err != nil {
			return err
		}
	}
	return db.ErrTxConflict
}
