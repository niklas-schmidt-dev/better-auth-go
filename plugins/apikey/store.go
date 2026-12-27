package apikey

import (
	"cmp"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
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
		if c.Location == InSecondaryStorage {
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

// byHash compares what it finds. With secret.Plain the hash is the key itself, so
// "by-id:<id>" would lead to the entry of an id, which is no secret. The equality of
// the database may also be looser than ours.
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
	if c.Location != InSecondaryStorage {
		if _, err := p.Auth().DB().UpdateAll[Key](ctx, db.Patch{"metadata": k.Metadata}, db.Eq("id", k.ID)); err != nil {
			p.Auth().Logger().WarnContext(ctx, "failed to repair the metadata of an API key", "id", k.ID, "error", err)
		}
	}
	return k
}

// create stores a new key and gives it an ID.
func (p *Plugin) create(ctx context.Context, c *configuration, k *Key) error {
	if c.Location == InSecondaryStorage {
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
	g, ctx := group.WithContext(ctx)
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
	if c.Location == InBoth {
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
		if c.Location == InSecondaryStorage {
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
				if c.Location == InBoth {
					return c.kv.Delete(ctx, listEntry(k.ReferenceID))
				}
				return p.editList(ctx, c, k.ReferenceID, func(ids []string) []string {
					return slices.DeleteFunc(ids, func(id string) bool { return id == k.ID })
				})
			},
		)
		if err != nil || c.Location == InSecondaryStorage {
			return err
		}
	}
	_, err := p.Auth().DB().Delete[Key](ctx, db.Eq("id", k.ID))
	return err
}

// removeAll deletes the keys that a user owns, wherever they are.
func (p *Plugin) removeAll(ctx context.Context, userID string) error {
	var keys []Key
	for _, c := range p.stores() {
		var found []Key
		var err error
		if c.Location == InSecondaryStorage {
			found, err = p.owned(ctx, c, userID, sorting{})
		} else {
			// Not through the cache, which may lack some.
			found, err = p.Auth().DB().Find[Key](ctx, db.Eq("referenceId", userID), db.NoLimit())
		}
		if err != nil {
			return err
		}
		keys = append(keys, found...)
	}
	for i := range keys {
		c := p.lookup(keys[i].ConfigID)
		if c == nil {
			c = p.all[0] // one that is not configured anymore
		}
		if c.Owner != OwnerUser {
			continue // an organization with the same id
		}
		if err := p.remove(ctx, c, &keys[i]); err != nil {
			return err
		}
	}
	return nil
}

// change stores new values of a key and returns it.
func (p *Plugin) change(ctx context.Context, c *configuration, id string, set db.Patch) (*Key, error) {
	if c.Location == InSecondaryStorage {
		set["updatedAt"] = js.Now()
		return p.changeCached(ctx, c, id, func(*Key) (db.Patch, error) { return set, nil })
	}
	k, err := p.Auth().DB().Update[Key](ctx, set, db.Eq("id", id))
	if err != nil {
		return nil, err
	}
	return p.copied(ctx, c, k)
}

// changeCached changes a key that is only in secondary storage. Within this
// process nothing else can change it in the meantime.
func (p *Plugin) changeCached(ctx context.Context, c *configuration, id string, decide func(k *Key) (db.Patch, error)) (*Key, error) {
	release, err := p.keys.Acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer release()
	k, err := p.byID(ctx, c, id)
	if err != nil {
		return nil, err
	}
	set, err := decide(k)
	if err != nil {
		return nil, err
	}
	if err := p.Auth().DB().Apply(k, set); err != nil {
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
		if len(ids) > 0 || c.Location == InSecondaryStorage {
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

// value returns a column as a string, a number or nil.
func (k *Key) value(column string) any {
	v := reflect.ValueOf(k).Elem()
	for f := range v.Type().Fields() {
		if name, _, _ := strings.Cut(f.Tag.Get("db"), ","); name != column || name == "" {
			continue
		}
		field := v.FieldByIndex(f.Index)
		if field.Kind() == reflect.Pointer {
			if field.IsNil() {
				return nil
			}
			field = field.Elem()
		}
		switch x := field.Interface().(type) {
		case string, int64:
			return x
		case time.Time:
			return x.UnixMilli()
		case bool:
			if x {
				return int64(1)
			}
			return int64(0)
		}
	}
	return nil
}

// compareValues orders values of one column. Missing ones come first.
func compareValues(a, b any) int {
	if x, ok := a.(string); ok && b != nil {
		return cmp.Compare(x, b.(string))
	}
	if x, ok := a.(int64); ok && b != nil {
		return cmp.Compare(x, b.(int64))
	}
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	}
	return 1
}

// orNotFound turns a missing row into the error for clients.
func orNotFound(err error, public *betterauth.Error) error {
	if errors.Is(err, db.ErrNotFound) {
		return public
	}
	return err
}
