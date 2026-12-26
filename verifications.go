package betterauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/keylock"
)

// Verifications manages short-lived values. Identifiers are plain here and
// stored as VerificationConfig.Identifiers says; only database hooks see the
// stored form. Lookups return db.ErrNotFound if there is no value.
type Verifications struct {
	a *Auth
	w writer[Verification]

	columns  []*db.Column
	stored   bool // in the database
	cleanAt  atomic.Int64
	takeLock keylock.Lock
}

func newVerifications(a *Auth) *Verifications {
	return &Verifications{
		a: a, w: newWriter(a, func(h *DatabaseHooks) Hooks[Verification] { return h.Verification }),
		columns: a.verificationColumns,
		stored:  a.kv == nil || a.config.Verification.StoreInDatabase,
	}
}

// Reservation is a value that only the first caller can claim.
type Reservation struct {
	Identifier string
	Value      string
	ExpiresAt  time.Time
}

const cleanupInterval = time.Minute

func verificationKey(stored string) string { return "verification:" + stored }

// storedAs returns the form in which an identifier is stored.
func (s *Verifications) storedAs(ctx context.Context, identifier string) (string, error) {
	rules := s.a.config.Verification.Identifiers
	how, longest := rules[""], 0
	for prefix, rule := range rules {
		if len(prefix) > longest && strings.HasPrefix(identifier, prefix) {
			how, longest = rule, len(prefix)
		}
	}
	if how == nil {
		return identifier, nil
	}
	return how.Seal(ctx, s.a.keys, identifier)
}

// candidates returns the stored forms to look for. Values from before hashing
// was turned on have the plain one.
func (s *Verifications) candidates(ctx context.Context, identifier string) ([]string, error) {
	stored, err := s.storedAs(ctx, identifier)
	if err != nil {
		return nil, err
	}
	if stored == identifier {
		return []string{stored}, nil
	}
	return []string{stored, identifier}, nil
}

// Create stores a value.
func (s *Verifications) Create(ctx context.Context, v *Verification) error {
	return s.create(ctx, v, "")
}

func (s *Verifications) create(ctx context.Context, v *Verification, id string) error {
	identifier := v.Identifier
	stored, err := s.storedAs(ctx, identifier)
	if err != nil {
		return err
	}
	t := now()
	if v.CreatedAt.IsZero() {
		v.CreatedAt = t
	}
	if v.UpdatedAt.IsZero() {
		v.UpdatedAt = t
	}
	if id != "" {
		v.ID = id
	}
	v.Identifier = stored
	defer func() { v.Identifier = identifier }()
	return s.w.create(ctx, v, func(ctx context.Context) error {
		if s.stored {
			if err := s.a.conn.InsertWithID(ctx, v); err != nil {
				return err
			}
		} else if v.ID == "" {
			v.ID = s.a.config.Advanced.IDs.New("verification")
		}
		if s.a.kv == nil {
			return nil
		}
		return s.cache(ctx, v)
	})
}

// cache writes a value under its stored identifier.
func (s *Verifications) cache(ctx context.Context, v *Verification) error {
	ttl := secondsUntil(v.ExpiresAt, time.Now())
	if ttl <= 0 {
		return nil
	}
	raw, err := jsonx.Marshal(v)
	if err != nil {
		return err
	}
	return s.a.kv.Set(ctx, verificationKey(v.Identifier), string(raw), ttl)
}

func (s *Verifications) decode(ctx context.Context, raw string) *Verification {
	v := &Verification{}
	if err := jsonx.Unmarshal([]byte(raw), v); err != nil || v.ExpiresAt.IsZero() {
		s.a.log.ErrorContext(ctx, "secondary storage holds a malformed verification value")
		return nil
	}
	v.Extra.Restore(s.columns)
	return v
}

func (s *Verifications) cached(ctx context.Context, stored string) (*Verification, error) {
	raw, ok, err := s.a.kv.Get(ctx, verificationKey(stored))
	if !ok || err != nil {
		return nil, err
	}
	return s.decode(ctx, raw), nil
}

// CreateOrGet stores a value, or returns the one that a concurrent call for the
// same identifier has stored first. The guarantee needs ids that this server
// generates; with others both values are stored. Do not call it inside a
// transaction, which some databases abort when an insert fails.
func (s *Verifications) CreateOrGet(ctx context.Context, v *Verification) (*Verification, error) {
	id := ""
	if ids := s.a.config.Advanced.IDs; s.stored && (ids.Random() || ids.UUID()) {
		stored, err := s.storedAs(ctx, v.Identifier)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256([]byte("verification:" + stored))
		// 24 bytes make 32 characters, which fit any id column.
		if id, err = s.a.conn.DeterministicID[Verification](sum[:24]); err != nil {
			return nil, err
		}
	}
	err := s.create(ctx, v, id)
	if err == nil {
		return v, nil
	}
	if errors.Is(err, db.ErrUnique) {
		if first, getErr := s.Get(ctx, v.Identifier); getErr == nil {
			return first, nil
		}
	}
	return nil, err
}

// Restore puts back a value that [Verifications.Take] removed, such as a code
// after a wrong attempt. If a new value was issued in the meantime that one
// stays, and is returned.
func (s *Verifications) Restore(ctx context.Context, v *Verification) (*Verification, error) {
	issued, plain, err := s.find(ctx, v.Identifier)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return nil, err
	}
	if err == nil && !plain && issued.ExpiresAt.After(time.Now()) {
		issued.Identifier = v.Identifier
		return issued, nil
	}
	return s.CreateOrGet(ctx, v)
}

// Get returns the newest value for an identifier, also if it has expired. It
// removes expired values as a side effect.
func (s *Verifications) Get(ctx context.Context, identifier string) (*Verification, error) {
	v, _, err := s.find(ctx, identifier)
	if err != nil {
		return nil, err
	}
	v.Identifier = identifier
	return v, nil
}

// find also reports whether the value has the plain identifier although new
// ones are hashed.
func (s *Verifications) find(ctx context.Context, identifier string) (v *Verification, plain bool, err error) {
	candidates, err := s.candidates(ctx, identifier)
	if err != nil {
		return nil, false, err
	}
	if s.a.kv != nil {
		for i, stored := range candidates {
			if v, err := s.cached(ctx, stored); v != nil || err != nil {
				return v, i > 0, err
			}
		}
		if !s.stored {
			return nil, false, db.ErrNotFound
		}
	}
	for i, stored := range candidates {
		v, err = s.a.conn.First[Verification](ctx, db.Eq("identifier", stored), db.OrderByDesc("createdAt"))
		plain = i > 0
		if !errors.Is(err, db.ErrNotFound) {
			break
		}
	}
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return nil, false, err
	}
	s.cleanup(ctx, v)
	return v, plain, err
}

// cleanup removes expired values, at most once a minute. If a lookup has found
// one it removes at least that, since not every caller checks the expiry.
//
// The caller does not depend on it, so it waits for the transaction of ctx, and
// failures are only logged.
func (s *Verifications) cleanup(ctx context.Context, found *Verification) {
	if s.a.config.Verification.DisableCleanup {
		return
	}
	t := time.Now()
	where := []db.Query{db.Lt("expiresAt", t)}
	if next := s.cleanAt.Load(); t.UnixNano() < next || !s.cleanAt.CompareAndSwap(next, t.Add(cleanupInterval).UnixNano()) {
		if found == nil || !found.ExpiresAt.Before(t) {
			return
		}
		where = append(where, db.Eq("identifier", found.Identifier))
	}
	report := func(err error) {
		if err != nil {
			s.a.log.ErrorContext(ctx, "failed to remove expired verification values", "error", err)
		}
	}
	report(db.AfterCommitAlways(ctx, func(ctx context.Context) error {
		report(canceled(s.w.deleteRows(ctx, where...)))
		return nil
	}))
}

// Take removes and returns a value that has not expired, or db.ErrNotFound. Of
// concurrent callers only one receives it, and older values of the identifier
// are gone as well. Use it for every single-use token.
func (s *Verifications) Take(ctx context.Context, identifier string) (*Verification, error) {
	candidates, err := s.candidates(ctx, identifier)
	if err != nil {
		return nil, err
	}
	var v *Verification
	taken := ""
	for _, stored := range candidates {
		if s.stored {
			v, err = s.takeRow(ctx, stored)
		} else {
			v, err = s.takeCached(ctx, stored)
		}
		if err != nil {
			return nil, err
		}
		if v != nil {
			taken = stored
			break
		}
	}
	if v == nil {
		return nil, db.ErrNotFound
	}
	if s.a.kv != nil {
		for _, stored := range candidates {
			if stored == taken && !s.stored {
				continue // what is there now was issued after the value was taken
			}
			if err := s.a.kv.Delete(ctx, verificationKey(stored)); err != nil {
				return nil, err
			}
		}
	}
	if s.stored {
		s.cleanup(ctx, nil) // a flow may take its values without a lookup
	}
	if v.ExpiresAt.Before(time.Now()) {
		return nil, db.ErrNotFound
	}
	v.Identifier = identifier
	return v, nil
}

func (s *Verifications) takeCached(ctx context.Context, stored string) (*Verification, error) {
	raw, ok, err := s.a.kv.GetAndDelete(ctx, verificationKey(stored))
	if !ok || err != nil {
		return nil, err
	}
	return s.decode(ctx, raw), nil
}

// takeRow returns nil if there is no row or another caller was faster.
func (s *Verifications) takeRow(ctx context.Context, stored string) (*Verification, error) {
	if s.w.hasDeleteHooks() && !db.InTransaction(ctx) {
		// Keeps before hooks from running for a caller that loses. Inside a
		// transaction waiting could deadlock.
		unlock, err := s.takeLock.Acquire(ctx, stored)
		if err != nil {
			return nil, err
		}
		defer unlock()
	}
	same := db.Eq("identifier", stored)
	var taken *Verification
	take := func(ctx context.Context) error {
		taken = nil
		rows, err := s.a.conn.Find[Verification](ctx, same, db.OrderByDesc("createdAt"), db.Limit(2))
		if err != nil || len(rows) == 0 {
			return err
		}
		latest := &rows[0]
		if err := s.w.beforeDelete(ctx, latest); err != nil {
			return canceled(err)
		}
		if len(rows) > 1 {
			// Older rows go first, so that none is left for another caller. A
			// row that is newer than the one read here stays.
			if _, err := s.a.conn.Delete[Verification](ctx, same, db.Ne("id", latest.ID), db.Lte("createdAt", latest.CreatedAt)); err != nil {
				return err
			}
		}
		taken, err = s.a.conn.Take[Verification](ctx, db.Eq("id", latest.ID))
		if errors.Is(err, db.ErrNotFound) {
			taken = nil
			return nil
		}
		if err != nil {
			return err
		}
		return s.w.afterDelete(ctx, taken)
	}
	if err := s.a.conn.InTx(ctx, take); err != nil {
		return nil, err
	}
	return taken, nil
}

// Reserve claims an identifier until it expires and reports whether this caller
// was the first. Use it for values that must not be accepted twice, such as the
// id of an assertion.
//
// It does not join the transaction of ctx: a claim stays when the work around
// it is rolled back. With db.SerialIDs every claim succeeds.
func (s *Verifications) Reserve(ctx context.Context, r Reservation) (bool, error) {
	stored, err := s.storedAs(ctx, r.Identifier)
	if err != nil {
		return false, err
	}
	ctx = db.WithoutTx(ctx)
	t := now()
	v := &Verification{Identifier: stored, Value: r.Value, ExpiresAt: r.ExpiresAt, CreatedAt: t, UpdatedAt: t}
	if !s.stored {
		ttl := secondsUntil(r.ExpiresAt, time.Now())
		if ttl <= 0 {
			return true, nil
		}
		n, err := s.a.kv.Increment(ctx, "reserved:"+stored, ttl)
		if err != nil || n != 1 {
			return false, err
		}
		v.ID = s.a.config.Advanced.IDs.New("verification")
		return true, s.cache(ctx, v)
	}
	sum := sha256.Sum256([]byte("reserve:" + r.Identifier))
	if v.ID, err = s.a.conn.DeterministicID[Verification](sum[:]); err != nil {
		return false, err
	}
	for range 2 {
		if err = s.a.conn.InsertWithID(ctx, v); err == nil {
			if s.a.kv != nil {
				return true, s.cache(ctx, v)
			}
			return true, nil
		}
		if !errors.Is(err, db.ErrUnique) {
			return false, err
		}
		// An expired claim that was not cleaned up yet does not count.
		n, err := s.a.conn.Delete[Verification](ctx, db.Eq("id", v.ID), db.Lt("expiresAt", time.Now()))
		if n == 0 || err != nil {
			return false, err
		}
	}
	return false, nil
}

// waitForRelease waits until nobody holds a reservation, for a short time.
func (s *Verifications) waitForRelease(ctx context.Context, identifier string) error {
	ctx, cancel := context.WithTimeout(ctx, claimLockWait)
	defer cancel()
	tick := time.NewTicker(claimLockPoll)
	defer tick.Stop()
	for {
		v, err := s.Get(ctx, identifier)
		switch {
		case errors.Is(err, db.ErrNotFound):
			return nil
		// A driver may notice the deadline before the context does.
		case err != nil && ctx.Err() == nil && !errors.Is(err, context.DeadlineExceeded):
			return err
		case err == nil && !v.ExpiresAt.After(time.Now()):
			return s.Delete(ctx, identifier)
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return nil
		}
	}
}

// Update changes the newest value of an identifier.
func (s *Verifications) Update(ctx context.Context, identifier string, set db.Patch) (*Verification, error) {
	stored, err := s.storedAs(ctx, identifier)
	if err != nil {
		return nil, err
	}
	latest := func(ctx context.Context) (*Verification, error) {
		if s.stored {
			return s.a.conn.First[Verification](ctx, db.Eq("identifier", stored), db.OrderByDesc("createdAt"))
		}
		v, err := s.cached(ctx, stored)
		if v == nil && err == nil {
			err = db.ErrNotFound
		}
		return v, err
	}
	v, err := s.w.update(ctx, set, latest, func(ctx context.Context, set db.Patch) (*Verification, error) {
		row, err := latest(ctx)
		if err != nil {
			return nil, err
		}
		if !s.stored {
			v := row
			if err := v.apply(set, s.columns); err != nil {
				return nil, err
			}
			if err := s.cache(ctx, v); err != nil {
				return nil, err
			}
			return v, nil
		}
		v, err := s.a.conn.Update[Verification](ctx, set, db.Eq("id", row.ID))
		if err != nil || s.a.kv == nil {
			return v, err
		}
		if old, err := s.cached(ctx, stored); old == nil || err != nil {
			return v, err
		}
		return v, s.cache(ctx, v)
	})
	if v != nil {
		v.Identifier = identifier
	}
	return v, err
}

// apply sets the columns in set.
func (v *Verification) apply(set db.Patch, columns []*db.Column) error {
	fields := map[string]func(any) bool{
		"value": assignTo(&v.Value), "expiresAt": assignTo(&v.ExpiresAt),
		"createdAt": assignTo(&v.CreatedAt), "updatedAt": assignTo(&v.UpdatedAt),
	}
	return applyPatch("verification", set, fields, &v.Extra, columns)
}

// Delete removes the values of an identifier.
func (s *Verifications) Delete(ctx context.Context, identifier string) error {
	stored, err := s.storedAs(ctx, identifier)
	if err != nil {
		return err
	}
	if s.a.kv != nil {
		if err := s.a.kv.Delete(ctx, verificationKey(stored)); err != nil {
			return err
		}
	}
	if !s.stored {
		return s.a.kv.Delete(ctx, "reserved:"+stored)
	}
	return canceled(s.w.deleteRows(ctx, db.Eq("identifier", stored)))
}
