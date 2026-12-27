package betterauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Accounts manages the accounts linked to users. Lookups return db.ErrNotFound
// if there is none. All methods join the transaction of ctx and run database
// hooks. Tokens are stored as they are given; encrypting them is up to the
// caller.
type Accounts struct {
	a       *Auth
	w       writer[Account]
	columns []*db.Column // without a field in Account
}

func newAccounts(a *Auth) *Accounts {
	return &Accounts{a, newWriter(a, func(h *DatabaseHooks) Hooks[Account] { return h.Account }), extraColumns[Account](a.schema.Table("account"))}
}

// AccountKey identifies an external account.
type AccountKey struct {
	ProviderID string
	AccountID  string
}

// Create stores an account for an existing user.
func (s *Accounts) Create(ctx context.Context, acc *Account) error {
	if acc.Extra == nil && len(s.columns) > 0 {
		acc.Extra = db.Values{} // so that hooks can set columns
	}
	t := now()
	if acc.CreatedAt.IsZero() {
		acc.CreatedAt = t
	}
	if acc.UpdatedAt.IsZero() {
		acc.UpdatedAt = t
	}
	return s.w.create(ctx, acc, func(ctx context.Context) error { return s.a.conn.InsertWithID(ctx, acc) })
}

// identityID returns the id for the account of an external identity that is not
// stored yet. It follows from the identity, so that of two servers that store it
// at the same time only one succeeds; the other gets db.ErrUnique. It is "", which
// lets the database layer choose, if the ids are not strings that this server
// generates, or if a row that has moved on to another identity uses it.
func (s *Accounts) identityID(ctx context.Context, key AccountKey) (string, error) {
	if ids := s.a.config.Advanced.IDs; !ids.Random() && !ids.UUID() {
		return "", nil
	}
	sum := sha256.Sum256([]byte("account:" + strconv.Itoa(len(key.ProviderID)) + ":" + key.ProviderID + ":" + key.AccountID))
	id, err := s.a.conn.DeterministicID[Account](sum[:24]) // as long as a random one
	if err != nil {
		return "", err
	}
	row, err := s.a.conn.First[Account](ctx, db.Eq("id", id))
	if errors.Is(err, db.ErrNotFound) {
		return id, nil
	}
	if err != nil {
		return "", err
	}
	if row.ProviderID != key.ProviderID || row.AccountID != key.AccountID {
		return "", nil
	}
	return id, nil
}

// ByUser returns the accounts of a user.
func (s *Accounts) ByUser(ctx context.Context, userID string) ([]Account, error) {
	return s.a.conn.Find[Account](ctx, db.Eq("userId", userID), db.NoLimit())
}

func credentialOf(userID string) []db.Query {
	return []db.Query{db.Eq("userId", userID), db.Eq("providerId", CredentialProvider), db.Eq("accountId", userID)}
}

// Credential returns the password account of a user.
func (s *Accounts) Credential(ctx context.Context, userID string) (*Account, error) {
	return s.a.conn.First[Account](ctx, credentialOf(userID)...)
}

// HasPassword reports whether a user can sign in with a password.
func (s *Accounts) HasPassword(ctx context.Context, userID string) (bool, error) {
	hash, err := s.a.passwordHash(ctx, userID)
	return hash != "", err
}

// ByKey returns the account of an external identity. Several accounts with the
// same key are an error, since any choice could sign in the wrong user.
func (s *Accounts) ByKey(ctx context.Context, key AccountKey) (*Account, error) {
	accounts, err := s.a.conn.Find[Account](ctx, db.Eq("providerId", key.ProviderID), db.Eq("accountId", key.AccountID), db.NoLimit())
	if err != nil {
		return nil, err
	}
	// The equality of the database may be looser: many collations ignore case,
	// which providers use to tell users apart.
	accounts = slices.DeleteFunc(accounts, func(a Account) bool { return a.ProviderID != key.ProviderID || a.AccountID != key.AccountID })
	switch {
	case len(accounts) == 0:
		return nil, db.ErrNotFound
	case len(accounts) > 1:
		return nil, fmt.Errorf("betterauth: several accounts match the same accountId for provider %q; resolve duplicate account identities before continuing", key.ProviderID)
	}
	return &accounts[0], nil
}

// Owner returns the account of an external identity and its user. The user is
// nil if the account is orphaned.
func (s *Accounts) Owner(ctx context.Context, key AccountKey) (*Account, *User, error) {
	acc, err := s.ByKey(ctx, key)
	if err != nil {
		return nil, nil, err
	}
	u, err := s.a.Users.Get(ctx, acc.UserID)
	if errors.Is(err, db.ErrNotFound) {
		return acc, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return acc, u, nil
}

// Update changes an account. The conditions in guard are checked atomically with
// the write; if they do not hold the error is db.ErrNotFound, as for an unknown
// id.
func (s *Accounts) Update(ctx context.Context, id string, set db.Patch, guard ...db.Query) (*Account, error) {
	load := func(ctx context.Context) (*Account, error) { return s.a.conn.First[Account](ctx, db.Eq("id", id)) }
	return s.w.update(ctx, set, load, func(ctx context.Context, set db.Patch) (*Account, error) {
		return s.a.conn.Update[Account](ctx, set, append([]db.Query{db.Eq("id", id)}, guard...)...)
	})
}

// SetPassword stores the hash in the password account of a user, or returns
// db.ErrNotFound if there is none.
func (s *Accounts) SetPassword(ctx context.Context, userID, hash string) error {
	set, err := s.w.beforeUpdate(ctx, db.Patch{"password": hash}, func(ctx context.Context) (*Account, error) { return s.Credential(ctx, userID) })
	if err != nil {
		return err
	}
	where := credentialOf(userID)
	n, err := s.a.conn.UpdateAll[Account](ctx, set, where...)
	if err != nil {
		return err
	}
	if n == 0 {
		return db.ErrNotFound
	}
	if !s.w.hasUpdateHooks() {
		return nil
	}
	changed, err := s.a.conn.Find[Account](ctx, where...)
	if err != nil {
		return err
	}
	for i := range changed {
		if err := s.w.afterUpdate(ctx, &changed[i]); err != nil {
			return err
		}
	}
	return nil
}

// Delete removes an account. A missing one is not an error.
func (s *Accounts) Delete(ctx context.Context, id string) error {
	return canceled(s.w.deleteRows(ctx, db.Eq("id", id)))
}

// DeleteByUser removes all accounts of a user.
func (s *Accounts) DeleteByUser(ctx context.Context, userID string) error {
	return canceled(s.w.deleteRows(ctx, db.Eq("userId", userID)))
}
