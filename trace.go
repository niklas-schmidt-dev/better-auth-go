package betterauth

import (
	"context"
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// TraceFunc is called when an operation starts. The returned context is used for
// the operation, and the returned function is called when it ends. With
// OpenTelemetry:
//
//	tracer := otel.Tracer("better-auth", trace.WithInstrumentationVersion(betterauth.UpstreamVersion))
//	cfg.Trace = func(ctx context.Context, op betterauth.Operation) (context.Context, func(betterauth.Outcome)) {
//		ctx, span := tracer.Start(ctx, op.Name, trace.WithAttributes(attributes(op.Attributes)...))
//		return ctx, func(o betterauth.Outcome) {
//			if o.Status != 0 {
//				span.SetAttributes(attribute.Int(betterauth.AttrResponseStatus, o.Status))
//			}
//			if o.Err != nil {
//				span.RecordError(o.Err)
//				span.SetStatus(codes.Error, o.Err.Error())
//			}
//			span.End()
//		}
//	}
type TraceFunc func(ctx context.Context, op Operation) (context.Context, func(Outcome))

// Operation describes traced work.
type Operation struct {
	// Name is a short description such as "POST /sign-in/email",
	// "hook before /sign-in/email plugin:captcha" or "db findOne session".
	Name string
	// Attributes hold strings and integers under the keys below.
	Attributes map[string]any
}

// Keys of Operation.Attributes. They equal those of upstream's OpenTelemetry
// spans.
const (
	AttrRoute          = "http.route"
	AttrResponseStatus = "http.response.status_code"
	AttrOperationID    = "better_auth.operation_id"
	AttrHookType       = "better_auth.hook.type"
	AttrContext        = "better_auth.context"
	AttrDBCollection   = "db.collection.name"
	AttrDBOperation    = "db.operation.name"
)

// Outcome is how a traced operation ended.
type Outcome struct {
	// Err is the failure. It is nil for a redirect, which is no failure.
	Err error
	// Status is 302 if the operation ended with a redirect, else 0.
	Status int
}

func noTrace(error) {}

// trace starts an operation. Callers on the hot path skip it, and the work of
// building the arguments, when Config.Trace is nil.
func (a *Auth) trace(ctx context.Context, name string, attrs map[string]any) (context.Context, func(error)) {
	if a.config.Trace == nil {
		return ctx, noTrace
	}
	ctx, end := a.config.Trace(ctx, Operation{Name: name, Attributes: attrs})
	if end == nil {
		return ctx, noTrace
	}
	return ctx, func(err error) {
		if _, ok := RedirectLocation(err); ok {
			end(Outcome{Status: http.StatusFound})
			return
		}
		end(Outcome{Err: err})
	}
}

// traceEndpoint traces a stage of a call to an endpoint.
func (a *Auth) traceEndpoint(ctx context.Context, r *Request, name string) (context.Context, func(error)) {
	if a.config.Trace == nil {
		return ctx, noTrace
	}
	route := r.endpoint.route()
	return a.trace(ctx, name+" "+route, map[string]any{AttrRoute: route, AttrOperationID: r.endpoint.operationID()})
}

func (a *Auth) traceHook(ctx context.Context, r *Request, kind, source string) (context.Context, func(error)) {
	if a.config.Trace == nil {
		return ctx, noTrace
	}
	route := r.endpoint.route()
	return a.trace(ctx, "hook "+kind+" "+route+" "+source, map[string]any{
		AttrHookType: kind, AttrRoute: route, AttrContext: source, AttrOperationID: r.endpoint.operationID(),
	})
}

// tracePlugin traces a function a plugin runs for HTTP requests. The route is
// that of a middleware, the status that of a response.
func (a *Auth) tracePlugin(ctx context.Context, kind, plugin, route string, status int) (context.Context, func(error)) {
	if a.config.Trace == nil {
		return ctx, noTrace
	}
	name := kind + " " + plugin
	attrs := map[string]any{AttrHookType: kind, AttrContext: "plugin:" + plugin}
	if route != "" {
		name = kind + " " + route + " " + plugin
		attrs[AttrRoute] = route
	}
	if status != 0 {
		attrs[AttrResponseStatus] = status
	}
	return a.trace(ctx, name, attrs)
}

func (a *Auth) traceStatement(ctx context.Context, op db.Operation) (context.Context, func(error)) {
	return a.trace(ctx, "db "+op.Name+" "+op.Table, map[string]any{AttrDBOperation: op.Name, AttrDBCollection: op.Table})
}
