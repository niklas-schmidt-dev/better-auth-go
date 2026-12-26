package betterauth

import (
	"cmp"
	"context"
	"log/slog"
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
//				span.SetAttributes(attribute.Int(string(betterauth.AttrResponseStatus), o.Status))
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
	// Attributes hold strings and integers under the keys of type TraceKey.
	Attributes []slog.Attr
}

// Attribute returns the value for a key, or nil.
func (op Operation) Attribute(key TraceKey) any {
	for _, a := range op.Attributes {
		if a.Key == string(key) {
			return a.Value.Any()
		}
	}
	return nil
}

// TraceKey is the key of an attribute in [Operation.Attributes]. The keys equal
// those of upstream's OpenTelemetry spans.
type TraceKey string

const (
	AttrRoute          TraceKey = "http.route"
	AttrResponseStatus TraceKey = "http.response.status_code"
	AttrOperationID    TraceKey = "better_auth.operation_id"
	AttrHookType       TraceKey = "better_auth.hook.type"
	AttrContext        TraceKey = "better_auth.context"
	AttrDBCollection   TraceKey = "db.collection.name"
	AttrDBOperation    TraceKey = "db.operation.name"
)

func (k TraceKey) string(v string) slog.Attr { return slog.String(string(k), v) }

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
func (a *Auth) trace(ctx context.Context, name string, attrs ...slog.Attr) (context.Context, func(error)) {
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
	return a.trace(ctx, name+" "+route, AttrRoute.string(route), AttrOperationID.string(r.endpoint.operationID()))
}

func (a *Auth) traceHook(ctx context.Context, r *Request, kind, source string) (context.Context, func(error)) {
	if a.config.Trace == nil {
		return ctx, noTrace
	}
	route := r.endpoint.route()
	return a.trace(ctx, "hook "+kind+" "+route+" "+source,
		AttrHookType.string(kind), AttrRoute.string(route), AttrContext.string(source),
		AttrOperationID.string(r.endpoint.operationID()))
}

// tracePlugin traces a function a plugin runs for HTTP requests. Middleware has the
// route of the endpoint, and a function for responses their status.
func (a *Auth) tracePlugin(ctx context.Context, kind, plugin, route string, status int) (context.Context, func(error)) {
	if a.config.Trace == nil {
		return ctx, noTrace
	}
	name := kind + " " + plugin
	attrs := []slog.Attr{AttrHookType.string(kind), AttrContext.string("plugin:" + plugin)}
	if route != "" {
		name = kind + " " + route + " " + plugin
		attrs = append(attrs, AttrRoute.string(route))
	}
	if status != 0 {
		attrs = append(attrs, slog.Int(string(AttrResponseStatus), status))
	}
	return a.trace(ctx, name, attrs...)
}

// traceWrapper returns the middleware of a plugin around next. It has two spans, one
// until it calls next and one from there on.
func (a *Auth) traceWrapper(m wrapper, next http.Handler) http.Handler {
	if a.config.Trace == nil {
		return m.wrap(next)
	}
	type spanKey struct{ wrapper *wrapper }
	key := spanKey{&m}
	handler := m.wrap(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		end, _ := req.Context().Value(key).(*func(error))
		if end == nil {
			next.ServeHTTP(w, req)
			return
		}
		(*end)(nil)
		status := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(status, req)
		_, *end = a.tracePlugin(req.Context(), "onResponse", m.plugin, "", cmp.Or(status.status, http.StatusOK))
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx, end := a.tracePlugin(req.Context(), "onRequest", m.plugin, "", 0)
		handler.ServeHTTP(w, req.WithContext(context.WithValue(ctx, key, &end)))
		end(nil)
	})
}

// statusWriter remembers the status of a response.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (a *Auth) traceStatement(ctx context.Context, op db.Operation) (context.Context, func(error)) {
	return a.trace(ctx, "db "+op.Name+" "+op.Table, AttrDBOperation.string(op.Name), AttrDBCollection.string(op.Table))
}
