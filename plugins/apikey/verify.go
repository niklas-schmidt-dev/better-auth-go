package apikey

import (
	"context"
	"errors"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// VerifyInput is a key to verify.
type VerifyInput struct {
	Key string `json:"key" doc:"The key to verify"`
	// ConfigID only accepts keys of one configuration. Without it any key is
	// accepted that is stored like those of the default configuration.
	ConfigID string `json:"configId" check:"optional" doc:"Configuration ID to scope verification to. When omitted, the key is validated against its own configuration."`
	// Permissions are what the key has to allow.
	Permissions access.Statements `json:"permissions" check:"optional" doc:"The permissions to verify."`
}

// VerifyResult is the output of VerifyKey.
type VerifyResult struct {
	Valid bool `json:"valid"`
	// Error says why the key is not valid.
	Error *VerifyError `json:"error"`
	Key   *Key         `json:"key"`
}

// VerifyError is the reason why a key is not valid, as one of the errors that
// [Plugin.Verify] returns.
type VerifyError struct {
	Message string `json:"message"`
	Code    string `json:"code"`
	// Details is set for RATE_LIMITED.
	Details *RateLimitDetails `json:"details,omitzero"`
}

// Verify checks a key and counts its use. A key that is refused is an
// [*betterauth.Error]: [ErrInvalidKey], [ErrKeyNotFound] also for missing
// permissions, [ErrKeyDisabled], [ErrKeyExpired], [ErrUsageExceeded] or
// [ErrRateLimited]. Other errors are failures of the store.
//
// A use counts against the remaining uses and the rate limit of the key
// together or not at all. In the database that is atomic across servers.
func (p *Plugin) Verify(ctx context.Context, in VerifyInput) (*Key, error) {
	var rule access.Rule
	if in.Permissions != nil {
		rule = in.Permissions
	}
	return p.verify(ctx, in.Key, in.ConfigID, rule)
}

func (p *Plugin) verify(ctx context.Context, key, configID string, rule access.Rule) (*Key, error) {
	lookup, err := p.resolve(ctx, configID)
	if err != nil {
		return nil, err
	}
	want := demand{rule: rule, configID: configID, scoped: configID != "", validate: configID == ""}
	if want.scoped {
		if err := lookup.check(ctx, key, ErrKeyNotFound.WithMessage(ErrInvalidKey.Message)); err != nil {
			return nil, err
		}
	}
	k, c, err := p.use(ctx, key, lookup, want)
	if err != nil {
		return nil, err
	}
	if c.DeferUpdates {
		p.clean(ctx)
	}
	return p.public(k), nil
}

func (p *Plugin) verifyKey(ctx context.Context, _ *betterauth.Request, in *VerifyInput) (*VerifyResult, error) {
	if _, err := p.resolve(ctx, in.ConfigID); err != nil {
		return nil, err
	}
	k, err := p.Verify(ctx, *in)
	if err == nil {
		return &VerifyResult{Valid: true, Key: k}, nil
	}
	refused, ok := errors.AsType[*betterauth.Error](err)
	if !ok {
		p.Auth().Logger().ErrorContext(ctx, "failed to validate an API key", "error", err)
		refused = ErrInvalidKey
	}
	e := &VerifyError{Message: refused.Message, Code: refused.Code}
	if details, ok := refused.Extra["details"].(RateLimitDetails); ok {
		e.Details = &details
	}
	return &VerifyResult{Error: e}, nil
}

// public returns the key without hidden columns.
func (p *Plugin) public(k *Key) *Key {
	k.Extra = db.Visible(p.extra, k.Extra)
	return k
}

// check asks Config.Validate.
func (c *configuration) check(ctx context.Context, key string, refusal *betterauth.Error) error {
	if c.Validate == nil {
		return nil
	}
	ok, err := c.Validate(ctx, key)
	if err != nil {
		return err
	}
	if !ok {
		return refusal.WithStatus(http.StatusUnauthorized)
	}
	return nil
}

// demand is what a caller wants from a key.
type demand struct {
	rule     access.Rule // may be nil
	configID string      // only keys of this configuration, if scoped is set
	scoped   bool
	validate bool // ask Validate of the key's own configuration
}

func unauthorized(e *betterauth.Error) error { return e.WithStatus(http.StatusUnauthorized) }

// use checks a key and counts its use. lookup says how keys are stored; the
// other rules come from the configuration of the key, which is returned.
func (p *Plugin) use(ctx context.Context, key string, lookup *configuration, want demand) (*Key, *configuration, error) {
	if key == "" {
		return nil, nil, unauthorized(ErrInvalidKey)
	}
	hashed := key
	if !lookup.DisableHashing {
		hashed = hash(key)
	}
	k, err := p.byHash(ctx, lookup, hashed)
	if err != nil {
		return nil, nil, orNotFound(err, ErrInvalidKey.WithStatus(http.StatusUnauthorized))
	}
	if want.scoped && !same(k.ConfigID, want.configID) {
		return nil, nil, unauthorized(ErrInvalidKey)
	}
	c, err := p.resolve(ctx, k.ConfigID)
	if err != nil {
		return nil, nil, err
	}
	if want.validate {
		if err := c.check(ctx, key, ErrKeyNotFound); err != nil {
			return nil, nil, err
		}
	}
	if !k.Enabled {
		return nil, nil, unauthorized(ErrKeyDisabled)
	}
	if k.ExpiresAt != nil && time.Now().After(*k.ExpiresAt) {
		if err := p.discard(ctx, c, k); err != nil {
			return nil, nil, err
		}
		return nil, nil, unauthorized(ErrKeyExpired)
	}
	if want.rule != nil && !k.Allows(want.rule) {
		return nil, nil, unauthorized(ErrKeyNotFound)
	}
	if k.Remaining != nil && *k.Remaining == 0 && k.RefillAmount == nil {
		if err := p.discard(ctx, c, k); err != nil {
			return nil, nil, err
		}
		return nil, nil, ErrUsageExceeded.WithStatus(http.StatusTooManyRequests)
	}
	if c.Storage == SecondaryStorage {
		k, err = p.countCached(ctx, c, k)
	} else {
		// The row was just read, unless it came from secondary storage or
		// Validate took its time.
		k, err = p.count(ctx, c, k, c.Storage == Database && c.Validate == nil)
	}
	return k, c, err
}

// discard removes a key that can never be used again.
func (p *Plugin) discard(ctx context.Context, c *configuration, k *Key) error {
	if !c.DeferUpdates {
		return p.remove(ctx, c, k)
	}
	p.Auth().Background(ctx, "delete an API key", func(ctx context.Context) error { return p.remove(ctx, c, k) })
	return nil
}

// claim is the write that counts one use. The guards hold as long as the row is
// in the state in which the use was allowed.
type claim struct {
	guards []db.Query
	set    db.Patch
	apply  func(k *Key) // the same as set
}

// maxClaims bounds how often a use is tried again because the row has changed.
// Every time somebody else has succeeded.
const maxClaims = 100

// count claims a use in the database. If a concurrent write breaks a guard it
// starts again with the current row. A refused use writes nothing.
func (p *Plugin) count(ctx context.Context, c *configuration, k *Key, fresh bool) (*Key, error) {
	id := k.ID
	for range maxClaims {
		if !fresh {
			var err error
			if k, err = p.Auth().DB().First[Key](ctx, db.Eq("id", id)); err != nil {
				return nil, orNotFound(err, ErrInvalidKey.WithStatus(http.StatusUnauthorized))
			}
			k = p.repaired(ctx, c, k)
		}
		fresh = false
		t := now()
		quota, err := claimRemaining(k, t)
		if err != nil {
			return nil, err
		}
		slot, err := claimSlot(k, c, t)
		if err != nil {
			return nil, err
		}
		set := db.Patch{"updatedAt": t}
		where := []db.Query{db.Eq("id", id)}
		for _, part := range []claim{quota, slot} {
			where = append(where, part.guards...)
			for column, v := range part.set {
				set[column] = v
			}
		}
		counted, err := p.Auth().DB().Update[Key](ctx, set, where...)
		if errors.Is(err, db.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return p.copied(ctx, c, counted)
	}
	return nil, ErrFailedToUpdate.WithStatus(http.StatusInternalServerError)
}

// countCached claims a use of a key that is only in secondary storage.
func (p *Plugin) countCached(ctx context.Context, c *configuration, k *Key) (*Key, error) {
	use := func(k *Key) error {
		t := now()
		quota, err := claimRemaining(k, t)
		if err != nil {
			return err
		}
		slot, err := claimSlot(k, c, t)
		if err != nil {
			return err
		}
		quota.apply(k)
		slot.apply(k)
		k.UpdatedAt = t
		return nil
	}
	if !c.DeferUpdates {
		k, err := p.changeCached(ctx, c, k.ID, use)
		return k, orNotFound(err, ErrFailedToUpdate.WithStatus(http.StatusInternalServerError))
	}
	id, counted := k.ID, *k
	if err := use(&counted); err != nil {
		return nil, err
	}
	p.Auth().Background(ctx, "count the use of an API key", func(ctx context.Context) error {
		_, err := p.changeCached(ctx, c, id, use)
		if _, refused := errors.AsType[*betterauth.Error](err); refused || errors.Is(err, db.ErrNotFound) {
			return nil // used up or deleted in the meantime
		}
		return err
	})
	return &counted, nil
}

// before returns the time that is ms milliseconds before t.
func before(t time.Time, ms int64) time.Time { return time.UnixMilli(t.UnixMilli() - ms).UTC() }

// claimRemaining spends one of the remaining uses, after a refill if one is
// due.
func claimRemaining(k *Key, t time.Time) (claim, error) {
	if k.Remaining == nil {
		return claim{guards: []db.Query{db.Eq("remaining", nil)}, apply: func(*Key) {}}, nil
	}
	if k.RefillAmount != nil && *k.RefillAmount != 0 && k.RefillInterval != nil && *k.RefillInterval != 0 {
		due := before(t, *k.RefillInterval)
		last, guard := k.CreatedAt, db.Eq("lastRefillAt", nil)
		if k.LastRefillAt != nil {
			last, guard = *k.LastRefillAt, db.Lt("lastRefillAt", due)
		}
		if last.Before(due) {
			left := *k.RefillAmount - 1
			return claim{
				guards: []db.Query{guard, db.Eq("refillAmount", *k.RefillAmount), db.Eq("refillInterval", *k.RefillInterval)},
				set:    db.Patch{"remaining": left, "lastRefillAt": t},
				apply:  func(k *Key) { k.Remaining, k.LastRefillAt = &left, &t },
			}, nil
		}
	}
	if *k.Remaining <= 0 {
		return claim{}, ErrUsageExceeded.WithStatus(http.StatusTooManyRequests)
	}
	return claim{
		guards: []db.Query{db.Gt("remaining", 0)},
		set:    db.Patch{"remaining": db.Add(-1)},
		apply:  func(k *Key) { k.Remaining = new(*k.Remaining - 1) },
	}, nil
}

// claimSlot takes one of the uses in the current window of the rate limit.
func claimSlot(k *Key, c *configuration, t time.Time) (claim, error) {
	seen := claim{set: db.Patch{"lastRequest": t}, apply: func(k *Key) { k.LastRequest = &t }}
	seen.guards = []db.Query{
		db.Eq("rateLimitEnabled", k.RateLimitEnabled), db.Eq("rateLimitMax", k.RateLimitMax), db.Eq("rateLimitTimeWindow", k.RateLimitTimeWindow),
	}
	if k.RateLimitEnabled { // which is also what NULL means
		seen.guards[0] = db.Or(seen.guards[0], db.Eq("rateLimitEnabled", nil))
	}
	if c.RateLimit.Disabled || !k.RateLimitEnabled {
		return seen, nil
	}
	if k.RateLimitMax == nil || k.RateLimitTimeWindow == nil {
		seen.set, seen.apply = nil, func(*Key) {}
		return seen, nil
	}
	limit, window := *k.RateLimitMax, *k.RateLimitTimeWindow
	start := before(t, window)
	first := func(guard db.Query) (claim, error) {
		seen.guards = append(seen.guards, guard)
		seen.set["requestCount"] = 1
		seen.apply = func(k *Key) { k.LastRequest, k.RequestCount = &t, 1 }
		return seen, nil
	}
	switch {
	case k.LastRequest == nil:
		return first(db.Eq("lastRequest", nil))
	case k.LastRequest.Before(start):
		return first(db.Lt("lastRequest", start))
	case k.RequestCount >= limit:
		return claim{}, rateLimited(k.LastRequest.Sub(start)).WithStatus(http.StatusTooManyRequests)
	}
	seen.guards = append(seen.guards, db.Gte("lastRequest", start), db.Or(db.Lt("requestCount", limit), db.Eq("requestCount", nil)))
	seen.set["requestCount"] = db.Add(1)
	seen.apply = func(k *Key) { k.LastRequest, k.RequestCount = &t, k.RequestCount+1 }
	return seen, nil
}
