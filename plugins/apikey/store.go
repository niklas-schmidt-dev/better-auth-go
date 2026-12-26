package apikey

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Secondary storage. A server in another language may share it, so keys and
// values are part of the compatibility contract:
//
//	api-key:<hash>            the key as JSON, see storedKey
//	api-key:by-id:<id>        the same
//	api-key:by-ref:<owner>    ["<id>", ...]

func hashEntry(hash string) string  { return "api-key:" + hash }
func idEntry(id string) string      { return "api-key:by-id:" + id }
func listEntry(owner string) string { return "api-key:by-ref:" + owner }

const storeConcurrency = 10

// load returns the key with a hash or ID, or db.ErrNotFound.
func (p *Plugin) load(ctx context.Context, c *configuration, entry string, where db.Query) (*Key, error) {
	if c.kv != nil {
		k, err := p.cached(ctx, c, entry)
		if k != nil || err != nil {
			return k, err
		}
		if c.Storage == SecondaryStorage {
			return nil, db.ErrNotFound
		}
	}
	k, err := p.Auth().DB().First[Key](ctx, where)
	if err != nil {
		return nil, err
	}
	return p.copied(ctx, c, k)
}

// copied completes a key that comes from the database, and brings its copy in
// secondary storage up to date.
func (p *Plugin) copied(ctx context.Context, c *configuration, k *Key) (*Key, error) {
	k = p.repaired(ctx, c, k)
	if c.kv == nil {
		return k, nil
	}
	return k, p.cache(ctx, c, k)
}

// byHash compares what it finds. The hash is the key itself with
// Config.DisableHashing, so "by-id:<id>" would lead to the entry of an id, which is
// no secret. The equality of the database may also be looser than ours.
func (p *Plugin) byHash(ctx context.Context, c *configuration, hash string) (*Key, error) {
	k, err := p.load(ctx, c, hashEntry(hash), db.Eq("key", hash))
	if err == nil && !secret.Equal(k.Hash, hash) {
		return nil, db.ErrNotFound
	}
	return k, err
}

func (p *Plugin) byID(ctx context.Context, c *configuration, id string) (*Key, error) {
	return p.load(ctx, c, idEntry(id), db.Eq("id", id))
}

// cached returns the key in an entry of secondary storage, or nil.
func (p *Plugin) cached(ctx context.Context, c *configuration, entry string) (*Key, error) {
	text, ok, err := c.kv.Get(ctx, entry)
	if !ok || err != nil {
		return nil, err
	}
	k := unmarshalKey(text)
	if k == nil {
		return nil, nil
	}
	k.Extra.Restore(p.extra)
	return p.repaired(ctx, c, k), nil
}

// repaired returns the key with metadata an old version has encoded twice in the
// right form, and stores that. A failure is only logged.
func (p *Plugin) repaired(ctx context.Context, c *configuration, k *Key) *Key {
	old, ok := k.Metadata.(legacyMetadata)
	if !ok {
		return k
	}
	k.Metadata = old.value
	if c.Storage != SecondaryStorage {
		if _, err := p.Auth().DB().UpdateAll[Key](ctx, db.Patch{"metadata": k.Metadata}, db.Eq("id", k.ID)); err != nil {
			p.Auth().Logger().WarnContext(ctx, "failed to repair the metadata of an API key", "id", k.ID, "error", err)
		}
	}
	return k
}

// create stores a new key and gives it an ID.
func (p *Plugin) create(ctx context.Context, c *configuration, k *Key) error {
	if c.Storage == SecondaryStorage {
		var err error
		if k.ID, err = p.Auth().DB().NewID[Key](); err != nil {
			return err
		}
	} else if err := p.Auth().DB().Insert(ctx, k); err != nil {
		return err
	}
	if c.kv == nil {
		return nil
	}
	return p.cache(ctx, c, k)
}

// expiry returns how long an entry of the key is kept, in whole seconds. Zero is
// forever.
func (k *Key) expiry() time.Duration {
	if k.ExpiresAt == nil {
		return 0
	}
	return max(time.Until(*k.ExpiresAt), 0).Truncate(time.Second)
}

func (p *Plugin) write(ctx context.Context, c *configuration, k *Key) error {
	text, err := marshalKey(k)
	if err != nil {
		return err
	}
	ttl := k.expiry()
	return parallel(ctx,
		func(ctx context.Context) error { return c.kv.Set(ctx, hashEntry(k.Hash), text, ttl) },
		func(ctx context.Context) error { return c.kv.Set(ctx, idEntry(k.ID), text, ttl) },
	)
}

func parallel(ctx context.Context, work ...func(ctx context.Context) error) error {
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(storeConcurrency)
	for _, f := range work {
		g.Go(func() error { return f(ctx) })
	}
	return g.Wait()
}

// cache writes a key to secondary storage. With a database the list of the owner
// is only a copy, so it is dropped instead of changed.
func (p *Plugin) cache(ctx context.Context, c *configuration, k *Key) error {
	if err := p.write(ctx, c, k); err != nil {
		return err
	}
	if c.Storage == DatabaseAndSecondaryStorage {
		return c.kv.Delete(ctx, listEntry(k.ReferenceID))
	}
	return p.editList(ctx, c, k.ReferenceID, func(ids []string) []string {
		if slices.Contains(ids, k.ID) {
			return ids
		}
		return append(ids, k.ID)
	})
}

// remove deletes a key everywhere.
func (p *Plugin) remove(ctx context.Context, c *configuration, k *Key) error {
	if c.kv != nil {
		if c.Storage == SecondaryStorage {
			// So that a verification that has read the key does not write it back.
			release, err := p.keys.Acquire(ctx, k.ID)
			if err != nil {
				return err
			}
			defer release()
		}
		err := parallel(ctx,
			func(ctx context.Context) error { return c.kv.Delete(ctx, hashEntry(k.Hash)) },
			func(ctx context.Context) error { return c.kv.Delete(ctx, idEntry(k.ID)) },
			func(ctx context.Context) error {
				if c.Storage == DatabaseAndSecondaryStorage {
					return c.kv.Delete(ctx, listEntry(k.ReferenceID))
				}
				return p.editList(ctx, c, k.ReferenceID, func(ids []string) []string {
					return slices.DeleteFunc(ids, func(id string) bool { return id == k.ID })
				})
			},
		)
		if err != nil || c.Storage == SecondaryStorage {
			return err
		}
	}
	_, err := p.Auth().DB().Delete[Key](ctx, db.Eq("id", k.ID))
	return err
}

// change stores new values of a key and returns it. edit does the same as set
// for keys that are not in the database.
func (p *Plugin) change(ctx context.Context, c *configuration, id string, set db.Patch, edit func(k *Key)) (*Key, error) {
	if c.Storage == SecondaryStorage {
		return p.changeCached(ctx, c, id, func(k *Key) error {
			edit(k)
			k.UpdatedAt = now()
			return nil
		})
	}
	k, err := p.Auth().DB().Update[Key](ctx, set, db.Eq("id", id))
	if err != nil {
		return nil, err
	}
	return p.copied(ctx, c, k)
}

// changeCached edits a key that is only in secondary storage. Within this
// process nothing else can change it in the meantime.
func (p *Plugin) changeCached(ctx context.Context, c *configuration, id string, edit func(k *Key) error) (*Key, error) {
	release, err := p.keys.Acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer release()
	k, err := p.byID(ctx, c, id)
	if err != nil {
		return nil, err
	}
	if err := edit(k); err != nil {
		return nil, err
	}
	return k, p.write(ctx, c, k)
}

// list of IDs of an owner in secondary storage.
func (p *Plugin) ids(ctx context.Context, c *configuration, owner string) ([]string, error) {
	text, ok, err := c.kv.Get(ctx, listEntry(owner))
	if !ok || err != nil {
		return nil, err
	}
	var ids []string
	if err := jsonx.Unmarshal([]byte(text), &ids); err != nil {
		p.Auth().Logger().ErrorContext(ctx, "secondary storage holds a malformed list of API keys")
		return nil, nil
	}
	return ids, nil
}

// editList changes the list of an owner, which is the only record of what keys
// there are if they are not in the database.
func (p *Plugin) editList(ctx context.Context, c *configuration, owner string, edit func([]string) []string) error {
	release, err := p.lists.Acquire(ctx, owner)
	if err != nil {
		return err
	}
	defer release()
	ids, err := p.ids(ctx, c, owner)
	if err != nil {
		return err
	}
	return p.writeList(ctx, c, owner, edit(ids))
}

func (p *Plugin) writeList(ctx context.Context, c *configuration, owner string, ids []string) error {
	if len(ids) == 0 {
		return c.kv.Delete(ctx, listEntry(owner))
	}
	text, err := jsonx.Marshal(ids)
	if err != nil {
		return err
	}
	return c.kv.Set(ctx, listEntry(owner), string(text), 0)
}

// owned returns the keys of an owner in one store.
func (p *Plugin) owned(ctx context.Context, c *configuration, owner string, order sorting) ([]Key, error) {
	if c.kv != nil {
		ids, err := p.ids(ctx, c, owner)
		if err != nil {
			return nil, err
		}
		if len(ids) > 0 || c.Storage == SecondaryStorage {
			return p.ownedCached(ctx, c, ids, order)
		}
	}
	where := []db.Query{db.Eq("referenceId", owner)}
	if order.by != "" {
		where = append(where, order.query())
	}
	keys, err := p.Auth().DB().Find[Key](ctx, where...)
	if err != nil {
		return nil, err
	}
	work := make([]func(context.Context) error, len(keys))
	ids := make([]string, len(keys))
	for i := range keys {
		ids[i] = keys[i].ID
		work[i] = func(ctx context.Context) error {
			k := p.repaired(ctx, c, &keys[i])
			if c.kv == nil {
				return nil
			}
			return p.write(ctx, c, k)
		}
	}
	if err := parallel(ctx, work...); err != nil {
		return nil, err
	}
	if c.kv != nil && len(ids) > 0 {
		return keys, p.writeList(ctx, c, owner, ids)
	}
	return keys, nil
}

func (p *Plugin) ownedCached(ctx context.Context, c *configuration, ids []string, order sorting) ([]Key, error) {
	found := make([]*Key, len(ids))
	work := make([]func(context.Context) error, len(ids))
	for i, id := range ids {
		work[i] = func(ctx context.Context) (err error) {
			found[i], err = p.cached(ctx, c, idEntry(id))
			return err
		}
	}
	if err := parallel(ctx, work...); err != nil {
		return nil, err
	}
	keys := make([]Key, 0, len(ids))
	for _, k := range found {
		if k != nil {
			keys = append(keys, *k)
		}
	}
	if order.by != "" {
		slices.SortStableFunc(keys, order.compare)
	}
	return keys, nil
}

type sorting struct {
	by   string
	desc bool
}

func (s sorting) query() db.Query {
	if s.desc {
		return db.OrderByDesc(s.by)
	}
	return db.OrderBy(s.by)
}

func (s sorting) compare(a, b Key) int {
	n := compareValues(a.value(s.by), b.value(s.by))
	if s.desc {
		return -n
	}
	return n
}

// value returns a column as a string, an integer or nil.
func (k *Key) value(column string) any {
	text := func(s *string) any {
		if s == nil {
			return nil
		}
		return *s
	}
	number := func(n *int64) any {
		if n == nil {
			return nil
		}
		return *n
	}
	date := func(t *time.Time) any {
		if t == nil {
			return nil
		}
		return t.UnixMilli()
	}
	flag := func(b bool) any {
		if b {
			return int64(1)
		}
		return int64(0)
	}
	switch column {
	case "id":
		return k.ID
	case "configId":
		return k.ConfigID
	case "name":
		return text(k.Name)
	case "start":
		return text(k.Start)
	case "prefix":
		return text(k.Prefix)
	case "referenceId":
		return k.ReferenceID
	case "remaining":
		return number(k.Remaining)
	case "refillInterval":
		return number(k.RefillInterval)
	case "refillAmount":
		return number(k.RefillAmount)
	case "rateLimitMax":
		return number(k.RateLimitMax)
	case "rateLimitTimeWindow":
		return number(k.RateLimitTimeWindow)
	case "requestCount":
		return k.RequestCount
	case "enabled":
		return flag(k.Enabled)
	case "rateLimitEnabled":
		return flag(k.RateLimitEnabled)
	case "lastRefillAt":
		return date(k.LastRefillAt)
	case "lastRequest":
		return date(k.LastRequest)
	case "expiresAt":
		return date(k.ExpiresAt)
	case "createdAt":
		return k.CreatedAt.UnixMilli()
	case "updatedAt":
		return k.UpdatedAt.UnixMilli()
	}
	return nil
}

// compareValues orders values of one column. Missing ones come first.
func compareValues(a, b any) int {
	switch x := a.(type) {
	case string:
		if y, ok := b.(string); ok {
			return cmp.Compare(x, y)
		}
	case int64:
		if y, ok := b.(int64); ok {
			return cmp.Compare(x, y)
		}
	}
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	}
	return 1
}

// now returns the current time in the precision of stored times.
func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// orNotFound turns a missing row into the error for clients.
func orNotFound(err error, public *betterauth.Error) error {
	if errors.Is(err, db.ErrNotFound) {
		return public
	}
	return err
}
