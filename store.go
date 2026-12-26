package betterauth

import (
	"context"
	"errors"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// ErrCancelWrite is returned by a before hook to skip a write without an error.
var ErrCancelWrite = errors.New("betterauth: write canceled by hook")

// Users manages users. Lookups return db.ErrNotFound if there is none. All
// methods join the transaction of ctx and run database hooks.
type Users struct{ a *Auth }

// Accounts manages the accounts linked to users.
type Accounts struct{ a *Auth }

// Sessions manages sessions, in the database, secondary storage or both,
// depending on the configuration.
type Sessions struct{ a *Auth }

// Verifications manages short-lived values. Identifiers are plain here and
// stored as VerificationConfig.Identifiers says.
type Verifications struct{ a *Auth }

// AccountKey identifies an external account.
type AccountKey struct {
	ProviderID string
	AccountID  string
}

// CreateSession describes a new session.
type CreateSession struct {
	UserID string
	// Temporary ends the session with the browser, after at most a day.
	Temporary bool
	// Customize may change the session before it is stored, for example to set
	// Extra columns. The token and expiry it sets are kept.
	Customize func(s *Session)
}

// Reservation is a value that only the first caller can claim.
type Reservation struct {
	Identifier string
	Value      string
	ExpiresAt  time.Time
}

var errUnimplemented = errors.New("betterauth: not implemented yet")

// Create checks UserConfig.Validate and stores a user with a new id.
func (s *Users) Create(ctx context.Context, u *User, src ProvisioningSource) error {
	return errUnimplemented
}

// CreateWithAccount stores a user and its first account together.
func (s *Users) CreateWithAccount(ctx context.Context, u *User, acc *Account, src ProvisioningSource) error {
	return errUnimplemented
}

// Get returns a user by id.
func (s *Users) Get(ctx context.Context, id string) (*User, error) { return nil, errUnimplemented }

// ByEmail returns a user by address, ignoring case.
func (s *Users) ByEmail(ctx context.Context, email string) (*User, error) {
	return nil, errUnimplemented
}

// ByEmailWithAccounts also returns the user's accounts.
func (s *Users) ByEmailWithAccounts(ctx context.Context, email string) (*User, []Account, error) {
	return nil, nil, errUnimplemented
}

// Update changes a user and refreshes the copies in cached sessions.
func (s *Users) Update(ctx context.Context, id string, set db.Patch) (*User, error) {
	return nil, errUnimplemented
}

// Delete removes a user with all sessions and accounts.
func (s *Users) Delete(ctx context.Context, id string) error { return errUnimplemented }

// Link stores an account for an existing user.
func (s *Accounts) Link(ctx context.Context, acc *Account) error { return errUnimplemented }

// ByUser returns the accounts of a user.
func (s *Accounts) ByUser(ctx context.Context, userID string) ([]Account, error) {
	return nil, errUnimplemented
}

// Credential returns the password account of a user.
func (s *Accounts) Credential(ctx context.Context, userID string) (*Account, error) {
	return nil, errUnimplemented
}

// ByKey returns the account of an external identity.
func (s *Accounts) ByKey(ctx context.Context, key AccountKey) (*Account, error) {
	return nil, errUnimplemented
}

// Owner returns the account of an external identity and its user. The user is
// nil if the account is orphaned.
func (s *Accounts) Owner(ctx context.Context, key AccountKey) (*Account, *User, error) {
	return nil, nil, errUnimplemented
}

// Update changes an account.
func (s *Accounts) Update(ctx context.Context, id string, set db.Patch) (*Account, error) {
	return nil, errUnimplemented
}

// SetPassword stores the hash in the password account of a user.
func (s *Accounts) SetPassword(ctx context.Context, userID, hash string) error {
	return errUnimplemented
}

// Delete removes an account.
func (s *Accounts) Delete(ctx context.Context, id string) error { return errUnimplemented }

// DeleteByUser removes all accounts of a user.
func (s *Accounts) DeleteByUser(ctx context.Context, userID string) error { return errUnimplemented }

// Create stores a new session. The client address and user agent come from the
// request in ctx.
func (s *Sessions) Create(ctx context.Context, in CreateSession) (*Session, error) {
	return nil, errUnimplemented
}

// Get returns the session with a token and its user, also if it has expired.
func (s *Sessions) Get(ctx context.Context, token string) (*SessionUser, error) {
	return nil, errUnimplemented
}

// GetMany returns those of the sessions that exist and have not expired.
func (s *Sessions) GetMany(ctx context.Context, tokens []string) ([]SessionUser, error) {
	return nil, errUnimplemented
}

// ByUser returns the sessions of a user, optionally only those that have not
// expired.
func (s *Sessions) ByUser(ctx context.Context, userID string, activeOnly bool) ([]Session, error) {
	return nil, errUnimplemented
}

// Update changes a session.
func (s *Sessions) Update(ctx context.Context, token string, set db.Patch) (*Session, error) {
	return nil, errUnimplemented
}

// Delete ends sessions.
func (s *Sessions) Delete(ctx context.Context, tokens ...string) error { return errUnimplemented }

// DeleteByUser ends all sessions of a user.
func (s *Sessions) DeleteByUser(ctx context.Context, userID string) error { return errUnimplemented }

// Create stores a value.
func (s *Verifications) Create(ctx context.Context, v *Verification) error { return errUnimplemented }

// Get returns the newest value for an identifier, also if it has expired.
func (s *Verifications) Get(ctx context.Context, identifier string) (*Verification, error) {
	return nil, errUnimplemented
}

// Take removes and returns a value that has not expired. Of concurrent callers
// only one receives it. Use it for every single-use token.
func (s *Verifications) Take(ctx context.Context, identifier string) (*Verification, error) {
	return nil, errUnimplemented
}

// Reserve claims an identifier until it expires and reports whether this caller
// was the first.
func (s *Verifications) Reserve(ctx context.Context, r Reservation) (bool, error) {
	return false, errUnimplemented
}

// Update changes the value of an identifier.
func (s *Verifications) Update(ctx context.Context, identifier string, set db.Patch) (*Verification, error) {
	return nil, errUnimplemented
}

// Delete removes the values of an identifier.
func (s *Verifications) Delete(ctx context.Context, identifier string) error {
	return errUnimplemented
}
