package betterauth

import (
	"context"
	"errors"
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Owned loads the row with the id if it belongs to the current user. The error is
// 404 if there is no such row, 403 if owner returns another user, and 401 without
// a session. The endpoint needs session middleware such as [NeedSession].
//
//	key, err := r.Owned(ctx, in.ID, func(k *Passkey) string { return k.UserID })
func (r *Request) Owned[T db.Model](ctx context.Context, id string, owner func(row *T) string) (*T, error) {
	s := r.Session()
	if s == nil || s.User.ID == "" {
		return nil, StatusError(http.StatusUnauthorized, "")
	}
	row, err := r.auth.conn.First[T](ctx, db.Eq("id", id))
	switch {
	case errors.Is(err, db.ErrNotFound):
		return nil, StatusError(http.StatusNotFound, "")
	case err != nil:
		return nil, err
	case owner(row) != s.User.ID:
		return nil, StatusError(http.StatusForbidden, "")
	}
	return row, nil
}
