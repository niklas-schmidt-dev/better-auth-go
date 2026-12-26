package scim

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// scopedKey condenses values that directories choose, which may be long, into a
// key of a fixed size for a unique index. The parts cannot run into each other.
func scopedKey(parts ...string) string {
	list := make([]any, len(parts))
	for i, p := range parts {
		list[i] = p
	}
	text, _ := jsonx.Stringify(list) // strings always encode
	return secret.HashBase64URL(string(text))
}

func connectionKey(connection string) string { return scopedKey("scim-connection", connection) }

func userNameKey(connection, userName string) string {
	return scopedKey("scim-user-name", connection, js.ToLower(userName))
}

func userExternalKey(connection, externalID string) *string {
	return optionalKey("scim-user-external-id", connection, externalID)
}

func connectionUserKey(connection, userID string) string {
	return scopedKey("scim-user", connection, userID)
}

func groupNameKey(connection, displayName string) string {
	return scopedKey("scim-group-display-name", connection, js.ToLower(displayName))
}

func groupExternalKey(connection, externalID string) *string {
	return optionalKey("scim-group-external-id", connection, externalID)
}

func memberKey(connection, groupID, scimUserID string) string {
	return scopedKey("scim-group-member", connection, groupID, scimUserID)
}

func optionalKey(kind, connection, externalID string) *string {
	if externalID == "" {
		return nil
	}
	return new(scopedKey(kind, connection, externalID))
}

// orderKey sorts resources by the time of their creation. The random part only
// decides between servers that create two in the same nanosecond.
func orderKey() string {
	t := time.Now()
	return fmt.Sprintf("%015d:%06d%s", t.UnixMilli(), t.Nanosecond()%int(time.Millisecond), secret.RandomStringFrom(10, secret.Alphanumeric))
}

// emailToken stands for an address in the index columns of a UserRow.
func emailToken(address string) string {
	return scopedKey("scim-email-value", js.ToLower(js.TrimSpace(address)))
}

// emailIndex lists the tokens of addresses between bars, so that a query finds
// one with "contains". An empty type means all of them.
func emailIndex(emails []Email, typ string) string {
	var tokens []string
	for _, e := range emails {
		if typ == "" || e.Type == typ {
			tokens = append(tokens, emailToken(e.Value))
		}
	}
	slices.Sort(tokens)
	return "|" + strings.Join(slices.Compact(tokens), "|") + "|"
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func pointer(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// unique returns the values without repetitions, in their order.
func unique[T comparable](values []T) []T {
	seen := make(map[T]bool, len(values))
	out := make([]T, 0, len(values))
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// chunkSize keeps the lists of a query below the limits of all databases, of
// which 999 bound values in older versions of SQLite is the lowest.
const chunkSize = 500

// findIn returns all rows whose column has one of the values, in several queries
// if there are many.
func findIn[T db.Model](ctx context.Context, conn *db.Conn, column string, values []string, where ...db.Query) ([]T, error) {
	var out []T
	for chunk := range slices.Chunk(values, chunkSize) {
		rows, err := conn.Find[T](ctx, append([]db.Query{db.In(column, chunk), db.NoLimit()}, where...)...)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// deleteIn removes all rows whose column has one of the values.
func deleteIn[T db.Model](ctx context.Context, conn *db.Conn, column string, values []string, where ...db.Query) error {
	for chunk := range slices.Chunk(values, chunkSize) {
		if _, err := conn.Delete[T](ctx, append([]db.Query{db.In(column, chunk)}, where...)...); err != nil {
			return err
		}
	}
	return nil
}
