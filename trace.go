package betterauth

import (
	"context"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func (a *Auth) trace(ctx context.Context, name string, attrs map[string]any) (context.Context, func(error)) {
	if a.config.Trace == nil {
		return ctx, func(error) {}
	}
	return a.config.Trace(ctx, Operation{Name: name, Attributes: attrs})
}

func (a *Auth) traceStatement(ctx context.Context, op db.Operation) (context.Context, func(error)) {
	return a.trace(ctx, "db", nil)
}
