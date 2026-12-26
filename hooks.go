package betterauth

import (
	"context"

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

// Matcher selects the requests a hook runs for.
type Matcher func(r *Request) bool

// Paths matches requests to any of the given routes.
func Paths(paths ...string) Matcher {
	set := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		set[p] = struct{}{}
	}
	return func(r *Request) bool { _, ok := set[r.Path]; return ok }
}

// Always matches every request.
func Always(*Request) bool { return true }

// DatabaseHooks run around writes to the core tables, inside the transaction of
// the write. After hooks run once it has committed.
type DatabaseHooks struct {
	User         Hooks[User]
	Session      Hooks[Session]
	Account      Hooks[Account]
	Verification Hooks[Verification]
}

// Hooks run around writes of one model. A before hook that returns
// [ErrCancelWrite] skips the write silently; any other error fails it.
type Hooks[T db.Model] struct {
	// BeforeCreate may change v.
	BeforeCreate func(ctx context.Context, v *T) error
	AfterCreate  func(ctx context.Context, v *T) error
	// BeforeUpdate may change the patch.
	BeforeUpdate func(ctx context.Context, set db.Patch) error
	AfterUpdate  func(ctx context.Context, v *T) error
	BeforeDelete func(ctx context.Context, v *T) error
	AfterDelete  func(ctx context.Context, v *T) error
}
