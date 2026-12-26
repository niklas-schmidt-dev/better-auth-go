package betterauth

import (
	"context"
	"net/http"
	"reflect"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// Spec describes an endpoint.
type Spec struct {
	// Name identifies the operation, such as "signInEmail". It equals the name
	// in the TypeScript server API.
	Name string
	// Methods are the accepted HTTP methods.
	Methods []string
	// Path is the route below the base path, with parameters in braces:
	// "/callback/{id}". An endpoint without one is only callable from Go.
	Path string
	// ServerOnly keeps an endpoint that has a path off the HTTP server.
	ServerOnly bool
	// Use runs after the input is decoded and before the handler.
	Use []Middleware
	// NeedsHeader and NeedsRequest refuse calls from Go that pass none.
	NeedsHeader  bool
	NeedsRequest bool
	// NoStore forbids caching the response. Set it for credentials.
	NoStore bool
	// IgnoreBody does not read the body.
	IgnoreBody bool
	// MediaTypes lists the accepted body types, application/json by default.
	MediaTypes []string
	// Doc describes the endpoint in the OpenAPI document.
	Doc Doc
}

// Doc is the OpenAPI description of an endpoint. Input and output schemas are
// derived from its Go types.
type Doc struct {
	// OperationID defaults to Spec.Name.
	OperationID string
	Description string
	// Hidden leaves the endpoint out of the document and of client metadata.
	Hidden bool
	// Errors describes failures by status.
	Errors map[int]string
}

// Middleware prepares a request for a handler or stops it with an error.
type Middleware func(ctx context.Context, r *Request) error

// Handler implements an endpoint. in is never nil.
type Handler[In, Out any] func(ctx context.Context, r *Request, in *In) (Out, error)

// Endpoint is one operation of the server, reachable over HTTP and through
// Call. It belongs to the Auth it was registered with.
type Endpoint[In, Out any] struct {
	s       Spec
	plan    *bind.Plan[In]
	handler Handler[In, Out]
	auth    *Auth
	plugin  string
}

// None is the input or output of an endpoint without one. As an output it is an
// empty body.
type None struct{}

// StatusResult is the output {"status": true}.
type StatusResult struct {
	Status bool `json:"status"`
}

// SuccessResult is the output {"success": true}.
type SuccessResult struct {
	Success bool `json:"success"`
}

// NewEndpoint creates an endpoint. It panics if the tags of In are invalid,
// which is a programming error.
func NewEndpoint[In, Out any](spec Spec, h Handler[In, Out]) *Endpoint[In, Out] {
	return &Endpoint[In, Out]{s: spec, plan: bind.MustFor[In](), handler: h}
}

// AnyEndpoint is an *Endpoint of any type.
type AnyEndpoint interface {
	// Info returns the description of the endpoint. It must not be changed.
	Info() *Spec
	// Plugin returns the id of the plugin that registered it, or "".
	Plugin() string
	// InputSchema returns the schema of the body, or nil.
	InputSchema() *bind.Schema
	// Parameters returns the query and path parameters.
	Parameters() []bind.Parameter
	// OutputSchema returns the schema of the result.
	OutputSchema() *bind.Schema

	spec() *Spec
	attach(a *Auth, plugin string) error
	decode(bind.Source) (any, error)
	run(ctx context.Context, r *Request, in any) (any, error)
}

// Info implements AnyEndpoint.
func (e *Endpoint[In, Out]) Info() *Spec { return &e.s }

// Plugin implements AnyEndpoint.
func (e *Endpoint[In, Out]) Plugin() string { return e.plugin }

// InputSchema implements AnyEndpoint.
func (e *Endpoint[In, Out]) InputSchema() *bind.Schema { return e.plan.JSONSchema() }

// Parameters implements AnyEndpoint.
func (e *Endpoint[In, Out]) Parameters() []bind.Parameter { return e.plan.Parameters() }

// OutputSchema implements AnyEndpoint.
func (e *Endpoint[In, Out]) OutputSchema() *bind.Schema { return outputSchema[Out]() }

func (e *Endpoint[In, Out]) spec() *Spec { return &e.s }

func (e *Endpoint[In, Out]) attach(a *Auth, plugin string) error {
	if e.auth != nil && e.auth != a {
		return errAttached
	}
	e.auth, e.plugin = a, plugin
	return nil
}

func (e *Endpoint[In, Out]) decode(src bind.Source) (any, error) { return e.plan.Decode(src) }

func (e *Endpoint[In, Out]) run(ctx context.Context, r *Request, in any) (any, error) {
	out, err := e.handler(ctx, r, in.(*In))
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Call runs the endpoint from Go with the same hooks as over HTTP, but without
// rate limits and origin checks. Errors are *Error values, or a redirect; see
// [RedirectLocation].
func (e *Endpoint[In, Out]) Call(ctx context.Context, in In, opts ...CallOption) (Out, error) {
	var zero Out
	if e.auth == nil {
		return zero, errDetached
	}
	src, err := e.plan.Encode(&in)
	if err != nil {
		return zero, err
	}
	var o callOptions
	for _, opt := range opts {
		opt(&o)
	}
	res, err := e.auth.call(ctx, e, src, &o)
	if err != nil {
		return zero, err
	}
	if out, ok := res.(Out); ok {
		return out, nil
	}
	// A hook replaced the result with another type of the same shape.
	b, err := jsonx.Marshal(res)
	if err != nil {
		return zero, err
	}
	return zero, jsonx.Unmarshal(b, &zero)
}

// Invoke calls the handler directly, without hooks, for endpoints that build
// on each other within one request.
func (e *Endpoint[In, Out]) Invoke(ctx context.Context, r *Request, in *In) (Out, error) {
	return e.handler(ctx, r, in)
}

// CallOption configures Endpoint.Call.
type CallOption func(*callOptions)

type callOptions struct {
	request *http.Request
	header  http.Header
	writer  http.ResponseWriter
	out     *http.Header
}

// WithRequest calls on behalf of an HTTP request: its headers, cookies and
// address apply.
func WithRequest(r *http.Request) CallOption {
	return func(o *callOptions) { o.request, o.header = r, r.Header }
}

// WithHeader passes request headers, such as Cookie or Authorization.
func WithHeader(h http.Header) CallOption { return func(o *callOptions) { o.header = h } }

// WithResponseWriter copies the response headers, above all cookies, to w. Call
// it before writing the body.
func WithResponseWriter(w http.ResponseWriter) CallOption {
	return func(o *callOptions) { o.writer = w }
}

// WithResponseHeader stores the response headers in h.
func WithResponseHeader(h *http.Header) CallOption { return func(o *callOptions) { o.out = h } }

func outputSchema[Out any]() *bind.Schema { return bind.SchemaOf(reflect.TypeFor[Out]()) }
