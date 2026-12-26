package betterauth

import (
	"context"
	"errors"
	"maps"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// HookFunc runs before or after an endpoint. A before hook may change the
// request, answer it with [Request.Respond] or stop it with an error. An after
// hook may look at and replace the outcome; returning an error makes that the
// outcome.
type HookFunc func(ctx context.Context, r *Request) error

// EndpointHooks run around every endpoint.
type EndpointHooks struct {
	Before HookFunc
	After  HookFunc
}

// DatabaseHooks run around writes to the core tables. Before hooks run inside
// the transaction of the write, after hooks once it has committed. Hooks of
// plugins run first, in the order of the plugins, then those of the
// configuration.
//
// The request that caused the write is available from [RequestFrom].
type DatabaseHooks struct {
	User         Hooks[User]
	Session      Hooks[Session]
	Account      Hooks[Account]
	Verification Hooks[Verification]
}

// Hooks run around writes of one model. A before hook that returns
// [ErrCancelWrite] skips the write; any other error fails it. An error of an
// after hook reaches the caller, but the write stays.
//
// Sessions and verifications that live in secondary storage only have no delete
// hooks.
type Hooks[T db.Model] struct {
	// BeforeCreate may change v.
	BeforeCreate func(ctx context.Context, v *T) error
	AfterCreate  func(ctx context.Context, v *T) error
	// BeforeUpdate may change u.Set.
	BeforeUpdate func(ctx context.Context, u *Update[T]) error
	AfterUpdate  func(ctx context.Context, v *T) error
	// BeforeDelete that cancels one of several deletions cancels all of them.
	BeforeDelete func(ctx context.Context, v *T) error
	AfterDelete  func(ctx context.Context, v *T) error
}

// Update is a change that a BeforeUpdate hook decides about.
type Update[T db.Model] struct {
	// Set holds the new values by the names of the columns.
	Set db.Patch

	load func(ctx context.Context) (*T, error)
	row  *T
}

// Load returns the row before the change, or db.ErrNotFound if there is none. It
// asks the store the first time a hook calls it. The row must not be changed.
func (u *Update[T]) Load(ctx context.Context) (*T, error) {
	if u.row != nil {
		return u.row, nil
	}
	row, err := u.load(ctx)
	if err == nil {
		u.row = row
	}
	return row, err
}

// ErrCancelWrite is returned by a before hook to skip a write. Services report
// a canceled create or update with this error, since there is no row to return.
// A canceled delete is not an error.
var ErrCancelWrite = errors.New("betterauth: write canceled by hook")

type sourcedHooks struct {
	source string // "user" or "plugin:<id>"
	hooks  DatabaseHooks
}

// writer runs the hooks of one model around its writes.
type writer[T db.Model] struct {
	a     *Auth
	model string
	hooks []modelHooks[T]
}

type modelHooks[T db.Model] struct {
	source string
	Hooks[T]
}

func newWriter[T db.Model](a *Auth, pick func(*DatabaseHooks) Hooks[T]) writer[T] {
	w := writer[T]{a: a, model: (*new(T)).TableKey()}
	for i := range a.dbHooks {
		w.hooks = append(w.hooks, modelHooks[T]{a.dbHooks[i].source, pick(&a.dbHooks[i].hooks)})
	}
	return w
}

func (w *writer[T]) run(ctx context.Context, kind, source string, f func(context.Context) error) error {
	if w.a.config.Trace == nil {
		return f(ctx)
	}
	ctx, end := w.a.trace(ctx, "db "+kind+" "+w.model,
		AttrHookType.string(kind), AttrDBCollection.string(w.model), AttrContext.string(source))
	err := f(ctx)
	end(err)
	return err
}

// after queues the hooks that pick selects. They get a copy, since the caller
// may go on to change v before the transaction commits.
func (w *writer[T]) after(ctx context.Context, kind string, v *T, pick func(*Hooks[T]) func(context.Context, *T) error) error {
	src, known := SourceFrom(ctx)
	for i := range w.hooks {
		h := &w.hooks[i]
		f := pick(&h.Hooks)
		if f == nil {
			continue
		}
		c := *v
		err := db.AfterCommit(ctx, func(ctx context.Context) error {
			if known {
				ctx = withSource(ctx, src)
			}
			return w.run(ctx, kind, h.source, func(ctx context.Context) error { return f(ctx, &c) })
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// create runs store between the hooks.
func (w *writer[T]) create(ctx context.Context, v *T, store func(ctx context.Context) error) error {
	for i := range w.hooks {
		h := &w.hooks[i]
		if h.BeforeCreate == nil {
			continue
		}
		if err := w.run(ctx, "create.before", h.source, func(ctx context.Context) error { return h.BeforeCreate(ctx, v) }); err != nil {
			return err
		}
	}
	if err := store(ctx); err != nil {
		return err
	}
	return w.after(ctx, "create.after", v, func(h *Hooks[T]) func(context.Context, *T) error { return h.AfterCreate })
}

// beforeUpdate returns the patch to store. The caller's stays as it is. load
// returns the row that is about to change.
func (w *writer[T]) beforeUpdate(ctx context.Context, set db.Patch, load func(ctx context.Context) (*T, error)) (db.Patch, error) {
	var u *Update[T]
	for i := range w.hooks {
		h := &w.hooks[i]
		if h.BeforeUpdate == nil {
			continue
		}
		if u == nil {
			u = &Update[T]{Set: maps.Clone(set), load: load}
		}
		if err := w.run(ctx, "update.before", h.source, func(ctx context.Context) error { return h.BeforeUpdate(ctx, u) }); err != nil {
			return nil, err
		}
	}
	if u != nil {
		return u.Set, nil
	}
	return set, nil
}

func (w *writer[T]) afterUpdate(ctx context.Context, v *T) error {
	return w.after(ctx, "update.after", v, func(h *Hooks[T]) func(context.Context, *T) error { return h.AfterUpdate })
}

// update runs store between the hooks. If store returns both a value and an
// error, the update has happened but a copy of it could not be written: the
// after hooks run, and the caller learns about the error.
func (w *writer[T]) update(ctx context.Context, set db.Patch, load func(ctx context.Context) (*T, error), store func(ctx context.Context, set db.Patch) (*T, error)) (*T, error) {
	set, err := w.beforeUpdate(ctx, set, load)
	if err != nil {
		return nil, err
	}
	v, err := store(ctx, set)
	if v == nil {
		return nil, err
	}
	return v, errors.Join(err, w.afterUpdate(ctx, v))
}

func (w *writer[T]) beforeDelete(ctx context.Context, v *T) error {
	for i := range w.hooks {
		h := &w.hooks[i]
		if h.BeforeDelete == nil {
			continue
		}
		if err := w.run(ctx, "delete.before", h.source, func(ctx context.Context) error { return h.BeforeDelete(ctx, v) }); err != nil {
			return err
		}
	}
	return nil
}

func (w *writer[T]) afterDelete(ctx context.Context, v *T) error {
	return w.after(ctx, "delete.after", v, func(h *Hooks[T]) func(context.Context, *T) error { return h.AfterDelete })
}

func (w *writer[T]) hasDeleteHooks() bool {
	for i := range w.hooks {
		if w.hooks[i].BeforeDelete != nil || w.hooks[i].AfterDelete != nil {
			return true
		}
	}
	return false
}

func (w *writer[T]) hasUpdateHooks() bool {
	for i := range w.hooks {
		if w.hooks[i].AfterUpdate != nil {
			return true
		}
	}
	return false
}

// delete runs remove, which deletes the rows that where selects, between the
// hooks. It loads the rows only if a hook wants them. A canceled deletion is
// ErrCancelWrite here; exported methods drop it with canceled.
func (w *writer[T]) delete(ctx context.Context, where []db.Query, remove func(ctx context.Context) error) error {
	var rows []T
	if w.hasDeleteHooks() {
		var err error
		if rows, err = w.a.conn.Find[T](ctx, append([]db.Query{db.NoLimit()}, where...)...); err != nil {
			return err
		}
		for i := range rows {
			if err := w.beforeDelete(ctx, &rows[i]); err != nil {
				return err
			}
		}
	}
	if err := remove(ctx); err != nil {
		return err
	}
	for i := range rows {
		if err := w.afterDelete(ctx, &rows[i]); err != nil {
			return err
		}
	}
	return nil
}

// deleteRows is delete for rows that need nothing but to go.
func (w *writer[T]) deleteRows(ctx context.Context, where ...db.Query) error {
	return w.delete(ctx, where, func(ctx context.Context) error {
		_, err := w.a.conn.Delete[T](ctx, where...)
		return err
	})
}

// canceled turns the report of a canceled deletion into success.
func canceled(err error) error {
	if errors.Is(err, ErrCancelWrite) {
		return nil
	}
	return err
}
