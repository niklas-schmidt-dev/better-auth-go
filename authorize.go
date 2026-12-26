package betterauth

import (
	"context"
	"errors"
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Owned loads the row with the id for an operation that only its owner may
// perform. The endpoint needs session middleware such as [RequireSession]. The
// error is 401 without a session, 404 if there is no such row and 403 if
// ownerID returns another user than the current one.
//
//	key, err := betterauth.Owned(ctx, r, in.ID, func(k *Passkey) string { return k.UserID })
func Owned[T db.Model](ctx context.Context, r *Request, id string, ownerID func(*T) string) (*T, error) {
	s := r.Session()
	if s == nil || s.User.ID == "" {
		return nil, Status(http.StatusUnauthorized, "")
	}
	row, err := r.auth.conn.First[T](ctx, db.Eq("id", id))
	switch {
	case errors.Is(err, db.ErrNotFound):
		return nil, Status(http.StatusNotFound, "")
	case err != nil:
		return nil, err
	case ownerID(row) != s.User.ID:
		return nil, Status(http.StatusForbidden, "")
	}
	return row, nil
}
