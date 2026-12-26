package betterauth

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Users manages users. Lookups return db.ErrNotFound if there is none. All
// methods join the transaction of ctx and run database hooks.
type Users struct {
	a       *Auth
	w       writer[User]
	columns []*db.Column // without a field in User
}

func newUsers(a *Auth) *Users {
	return &Users{a, newWriter(a, func(h *DatabaseHooks) Hooks[User] { return h.User }), extraColumns[User](a.schema.Table("user"))}
}

// Validate asks UserConfig.Validate whether a user may be created, linked or
// signed in. A refusal is an [*Error] with status 403. Create, Approve and
// CreateWithAccount call it themselves.
func (s *Users) Validate(ctx context.Context, u *User, src ProvisioningSource) error {
	validate := s.a.config.User.Validate
	if validate == nil {
		return nil
	}
	refuse := func(code, message string) *Error {
		return &Error{Status: http.StatusForbidden, Code: code, Message: message}
	}
	switch {
	case src.Method == "":
		return refuse("validation_source_missing", "User validation source is required")
	case src.Method == MethodOAuth && src.ProviderID == "":
		return refuse("validation_source_missing", "OAuth user validation source requires oauth.providerId")
	case (src.Method == MethodOIDC || src.Method == MethodSAML) && src.ProviderID == "":
		return refuse("validation_source_missing", "SSO user validation source requires sso.providerId")
	}
	err := validate(ctx, Provisioning{User: u, ProvisioningSource: src})
	if err == nil {
		return nil
	}
	if r, ok := errors.AsType[*Rejection](err); ok {
		message := r.Description
		if message == "" {
			message = r.Reason
		}
		return refuse(r.Reason, message)
	}
	s.a.log.ErrorContext(ctx, "User.Validate failed", "error", err)
	return refuse("validation_failed", "User validation failed").Because(err)
}

// Check asks plugins whether u may still act, for credentials that start no
// session and therefore pass no hook of one: API keys, refresh tokens. A refusal is
// an [*Error].
func (s *Users) Check(ctx context.Context, u *User) error {
	for _, f := range s.a.checkUser {
		if err := f(ctx, u); err != nil {
			return err
		}
	}
	return nil
}

// HasChecks reports whether [Users.Check] can refuse anybody. If not, a caller who only
// knows the id of a user need not load the row.
func (s *Users) HasChecks() bool { return len(s.a.checkUser) > 0 }

// Create checks UserConfig.Validate and stores a user. It gets a new id unless
// it brings one. See [Users.Approve] for a Create in a transaction.
func (s *Users) Create(ctx context.Context, u *User, src ProvisioningSource) error {
	if !src.approved {
		if _, err := s.Approve(ctx, u, src); err != nil {
			return err
		}
	}
	s.prepare(u)
	src.Action, src.approved = ActionCreateUser, false
	return s.insert(withSource(ctx, src), u)
}

// Approve checks UserConfig.Validate for a new user. [Users.Create] does not
// check it again if it gets the returned source. Call it before a transaction,
// because the function may take its time to ask another service, and nobody else
// should have to wait for the database connection meanwhile.
func (s *Users) Approve(ctx context.Context, u *User, src ProvisioningSource) (ProvisioningSource, error) {
	s.prepare(u)
	src.Action = ActionCreateUser
	err := s.Validate(ctx, u, src)
	src.approved = err == nil
	return src, err
}

func (s *Users) prepare(u *User) {
	u.Email = js.ToLower(u.Email)
	if u.Extra == nil && len(s.columns) > 0 {
		u.Extra = db.Values{} // so that hooks can set columns
	}
	t := now()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = t
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = t
	}
}

func (s *Users) insert(ctx context.Context, u *User) error {
	return s.w.create(ctx, u, func(ctx context.Context) error { return s.a.conn.InsertWithID(ctx, u) })
}

// CreateWithAccount stores a user and its first account together. If a hook
// cancels one of them, neither is stored and the error is [ErrCancelWrite].
func (s *Users) CreateWithAccount(ctx context.Context, u *User, acc *Account, src ProvisioningSource) error {
	src, err := s.Approve(ctx, u, src)
	if err != nil {
		return err
	}
	user, account := *u, *acc
	return s.a.conn.InTx(ctx, func(ctx context.Context) error {
		*u, *acc = user, account // an earlier attempt may have changed them
		if err := s.Create(ctx, u, src); err != nil {
			return err
		}
		acc.UserID = u.ID
		return s.a.Accounts.Create(ctx, acc)
	})
}

// Get returns a user by id.
func (s *Users) Get(ctx context.Context, id string) (*User, error) {
	if id == "" {
		return nil, db.ErrNotFound
	}
	return s.a.conn.First[User](ctx, db.Eq("id", id))
}

// ByEmail returns a user by address, ignoring case.
func (s *Users) ByEmail(ctx context.Context, email string) (*User, error) {
	u, err := s.a.conn.First[User](ctx, db.Eq("email", js.ToLower(email)))
	if err != nil {
		return nil, err
	}
	// The equality of the database may be looser: collations that ignore
	// accents match look-alike addresses, which belong to somebody else.
	if !sameEmail(u.Email, email) {
		return nil, db.ErrNotFound
	}
	return u, nil
}

func sameEmail(a, b string) bool {
	return a == b || js.ToLower(norm.NFC.String(a)) == js.ToLower(norm.NFC.String(b))
}

// ByEmailWithAccounts also returns the user's accounts.
func (s *Users) ByEmailWithAccounts(ctx context.Context, email string) (*User, []Account, error) {
	u, err := s.ByEmail(ctx, email)
	if err != nil {
		return nil, nil, err
	}
	accounts, err := s.a.Accounts.ByUser(ctx, u.ID)
	if err != nil {
		return nil, nil, err
	}
	return u, accounts, nil
}

// Update changes a user and refreshes the copies in cached sessions. The
// conditions in guard are checked atomically with the write; if they do not
// hold the error is db.ErrNotFound, as for an unknown id.
func (s *Users) Update(ctx context.Context, id string, set db.Patch, guard ...db.Query) (*User, error) {
	if email, ok := set["email"].(string); ok && email != "" {
		set = maps.Clone(set)
		set["email"] = js.ToLower(email)
	}
	load := func(ctx context.Context) (*User, error) { return s.a.conn.First[User](ctx, db.Eq("id", id)) }
	u, err := s.w.update(ctx, set, load, func(ctx context.Context, set db.Patch) (*User, error) {
		return s.a.conn.Update[User](ctx, set, append([]db.Query{db.Eq("id", id)}, guard...)...)
	})
	if u == nil {
		return nil, err
	}
	c := *u
	refresh := s.a.logged("refresh the user in cached sessions", func(ctx context.Context) error {
		return s.a.Sessions.refreshUser(ctx, &c)
	})
	return u, errors.Join(err, db.AfterCommitAlways(ctx, refresh))
}

// Delete removes a user with all sessions and accounts, or nothing if one of
// them cannot be removed.
func (s *Users) Delete(ctx context.Context, id string) error {
	// Sessions that hooks create for the user while it is deleted are not in
	// the first list, so revoking reads it again.
	cached, err := s.a.Sessions.references(ctx, id)
	if err != nil {
		return err
	}
	where := []db.Query{db.Eq("id", id)}
	return s.a.conn.InTx(ctx, func(ctx context.Context) error {
		return canceled(s.w.delete(ctx, where, func(ctx context.Context) error {
			if err := canceled(s.a.Sessions.deleteStored(ctx, id, cached)); err != nil {
				return err
			}
			if err := s.a.Accounts.DeleteByUser(ctx, id); err != nil {
				return err
			}
			if _, err := s.a.conn.Delete[User](ctx, where...); err != nil {
				return err
			}
			// A row-level policy or trigger can skip the deletion silently.
			switch _, err := s.Get(ctx, id); {
			case err == nil:
				return ErrFailedToDeleteUser.WithStatus(http.StatusBadRequest)
			case !errors.Is(err, db.ErrNotFound):
				return err
			}
			return s.a.Sessions.revokeCached(ctx, id, cached)
		}))
	})
}

const (
	claimLockTTL  = 5 * time.Second
	claimLockWait = 2 * time.Second
	claimLockPoll = 250 * time.Millisecond
)

// ClaimEmail marks the address of u as verified after its owner has proved
// control of it. If it was not verified before, whoever registered the user may
// not be the owner, so all accounts and sessions from that time are removed, and
// plugins remove other credentials, see [Registry.OnClaim].
//
// These steps are no transaction, so that nobody can sign in with something that is
// about to go. If one fails the address stays unverified and the next claim
// continues.
//
// u is the user as it was found by the proved address. If the address has changed
// since, the error is db.ErrNotFound.
func (s *Users) ClaimEmail(ctx context.Context, u *User) (*User, error) {
	id, email := u.ID, u.Email
	lock := "revoke-unproven-account-access:" + id
	first, err := s.a.Verifications.Reserve(ctx, Reservation{Identifier: lock, Value: id, ExpiresAt: time.Now().Add(claimLockTTL)})
	if err != nil {
		return nil, err
	}
	if !first {
		if err := s.a.Verifications.waitForRelease(ctx, lock); err != nil {
			return nil, err
		}
		return s.Get(ctx, id)
	}
	defer func() {
		if err := s.a.Verifications.Delete(context.WithoutCancel(ctx), lock); err != nil {
			s.a.log.WarnContext(ctx, "failed to release the lock of a user", "error", err)
		}
	}()
	if u, err = s.Get(ctx, id); err != nil {
		return nil, err
	}
	if u.Email != email {
		return nil, db.ErrNotFound
	}
	if u.EmailVerified {
		return u, nil
	}
	accounts, err := s.a.Accounts.ByUser(ctx, id)
	if err != nil {
		return nil, err
	}
	for i := range accounts {
		if err := s.a.Accounts.Delete(ctx, accounts[i].ID); err != nil {
			return nil, err
		}
	}
	if err := s.a.Sessions.DeleteByUser(ctx, id); err != nil {
		return nil, err
	}
	change := &Update[User]{Set: db.Patch{"emailVerified": true}, row: u}
	for _, f := range s.a.onClaim {
		if err := f(ctx, change); err != nil {
			return nil, err
		}
	}
	if len(s.a.onClaim) > 0 {
		// What the plugins have removed may have started another one until now.
		if err := s.a.Sessions.DeleteByUser(ctx, id); err != nil {
			return nil, err
		}
	}
	// The guard is for a user who changes the address at the same time.
	return s.Update(ctx, id, change.Set, db.Eq("email", email))
}
