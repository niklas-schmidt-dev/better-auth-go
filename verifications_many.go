package betterauth

import (
	"context"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// An identifier usually has one value that counts, the newest. The methods in
// this file are for identifiers that collect values, such as one per session of
// a user. Secondary storage without VerificationConfig.StoreInDatabase keeps only
// the newest.

// List returns all values of an identifier, newest first, also expired ones.
func (s *Verifications) List(ctx context.Context, identifier string) ([]Verification, error) {
	candidates, err := s.candidates(ctx, identifier)
	if err != nil {
		return nil, err
	}
	var values []Verification
	if s.stored {
		values, err = s.a.conn.Find[Verification](ctx, db.In("identifier", candidates), db.OrderByDesc("createdAt"), db.NoLimit())
		if err != nil {
			return nil, err
		}
	} else {
		for _, stored := range candidates {
			v, err := s.cached(ctx, stored)
			if err != nil {
				return nil, err
			}
			if v != nil {
				values = append(values, *v)
				break
			}
		}
	}
	for i := range values {
		values[i].Identifier = identifier
	}
	return values, nil
}

// UpdateOne changes a value returned by List, and leaves others with the same
// identifier alone. The error is db.ErrNotFound if it is gone.
func (s *Verifications) UpdateOne(ctx context.Context, v *Verification, set db.Patch) (*Verification, error) {
	load := func(ctx context.Context) (*Verification, error) {
		if s.stored {
			return s.a.conn.First[Verification](ctx, db.Eq("id", v.ID))
		}
		c, _, err := s.copyOf(ctx, v)
		if c == nil && err == nil {
			err = db.ErrNotFound
		}
		return c, err
	}
	updated, err := s.w.update(ctx, set, load, func(ctx context.Context, set db.Patch) (*Verification, error) {
		copied, stored, err := s.copyOf(ctx, v)
		if err != nil {
			return nil, err
		}
		updated := copied
		if s.stored {
			if updated, err = s.a.conn.Update[Verification](ctx, set, db.Eq("id", v.ID)); err != nil {
				return nil, err
			}
		} else if copied == nil {
			return nil, db.ErrNotFound
		} else if err := updated.apply(set, s.columns); err != nil {
			return nil, err
		}
		if copied == nil {
			return updated, nil
		}
		c := *updated
		c.Identifier = stored
		return updated, s.cache(ctx, &c)
	})
	if updated != nil {
		updated.Identifier = v.Identifier
	}
	return updated, err
}

// DeleteOne removes a value returned by List, and leaves others with the same
// identifier alone. A missing one is not an error.
func (s *Verifications) DeleteOne(ctx context.Context, v *Verification) error {
	copied, stored, err := s.copyOf(ctx, v)
	if err != nil {
		return err
	}
	if copied != nil {
		if err := s.a.kv.Delete(ctx, verificationKey(stored)); err != nil {
			return err
		}
	}
	if !s.stored {
		return nil
	}
	return canceled(s.w.deleteRows(ctx, db.Eq("id", v.ID)))
}

// copyOf returns the copy of v in secondary storage and its stored identifier,
// or nil if another value is there.
func (s *Verifications) copyOf(ctx context.Context, v *Verification) (*Verification, string, error) {
	if s.a.kv == nil {
		return nil, "", nil
	}
	candidates, err := s.candidates(ctx, v.Identifier)
	if err != nil {
		return nil, "", err
	}
	for _, stored := range candidates {
		if c, err := s.cached(ctx, stored); err != nil {
			return nil, "", err
		} else if c != nil && c.ID == v.ID {
			return c, stored, nil
		}
	}
	return nil, "", nil
}
