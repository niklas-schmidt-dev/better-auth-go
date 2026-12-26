package betterauth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"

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
	// Use runs after the input is decoded and before the handler, in order.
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
	// OnInvalid replaces the answer to input that does not fit, for protocols
	// that prescribe the format of errors. It must return an error.
	OnInvalid func(ctx context.Context, r *Request, invalid *bind.Error) error
	// Optional names members of the body that may be missing although the input
	// type requires them. It is for inputs that depend on the configuration.
	Optional []string
	// Columns takes values for columns that are only known at run time.
	Columns []InputColumns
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
	path    string // see AnyEndpoint.route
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

// SignInResult is what endpoints that sign a user in return.
type SignInResult struct {
	Token string      `json:"token" doc:"Token of the new session"`
	User  *PublicUser `json:"user"`
}

// NewEndpoint creates an endpoint. It panics if the tags of In are invalid,
// which is a programming error.
func NewEndpoint[In, Out any](spec Spec, h Handler[In, Out]) *Endpoint[In, Out] {
	return &Endpoint[In, Out]{s: spec, path: spanPath(spec.Path), plan: bind.MustFor[In](spec.bindOptions()...), handler: h}
}

// AnyEndpoint is an [*Endpoint] of any type.
type AnyEndpoint interface {
	// Describe returns what tools that generate documents or clients need.
	Describe() Description

	spec() *Spec
	// owner is the id of the plugin that registered it, or "".
	owner() string
	// route is the path in the notation of upstream's spans, "/callback/:id".
	route() string
	operationID() string
	attach(a *Auth, plugin string) error
	decode(bind.Source) (any, error)
	run(ctx context.Context, r *Request, in any) (any, error)
}

// Description describes an endpoint and its types.
type Description struct {
	Spec
	// Plugin is the id of the plugin that registered the endpoint, or "".
	Plugin string
	// Input is the schema of the body, or nil without one. If InputRequired is
	// set, a request without a body is refused.
	Input         *bind.Schema
	InputRequired bool
	// Parameters are those of the query and the path.
	Parameters []bind.Parameter
	// Output is the schema of the result.
	Output *bind.Schema
}

// Describe implements [AnyEndpoint].
func (e *Endpoint[In, Out]) Describe() Description {
	d := Description{
		Spec: e.s, Plugin: e.plugin, Input: e.plan.JSONSchema(), InputRequired: e.plan.BodyRequired(),
		Parameters: e.plan.Parameters(), Output: bind.SchemaOf(reflect.TypeFor[Out]()),
	}
	d.Methods = slices.Clone(d.Methods)
	return d
}

func (e *Endpoint[In, Out]) spec() *Spec { return &e.s }

func (e *Endpoint[In, Out]) owner() string { return e.plugin }

func (e *Endpoint[In, Out]) route() string { return e.path }

func (e *Endpoint[In, Out]) operationID() string { return cmp.Or(e.s.Doc.OperationID, e.s.Name) }

func (e *Endpoint[In, Out]) attach(a *Auth, plugin string) error {
	if e.auth != nil && e.auth != a {
		return errAttached
	}
	if err := e.s.check(e.plan.ReadsBody()); err != nil {
		return err
	}
	e.auth, e.plugin = a, plugin
	return nil
}

// check finds mistakes that would make an endpoint unreachable.
func (s *Spec) check(readsBody bool) error {
	switch {
	case s.Name == "":
		return errors.New("Spec.Name is empty")
	case !routable(s):
		return nil
	case !strings.HasPrefix(s.Path, "/") || strings.Contains(s.Path, "//"):
		return fmt.Errorf("path %q must start with a slash and not contain two in a row", s.Path)
	case len(s.Methods) == 0:
		return errors.New("an endpoint with a path needs Spec.Methods")
	case readsBody && !slices.ContainsFunc(s.Methods, hasBody):
		return errors.New("GET and HEAD requests have no body")
	}
	return nil
}

func hasBody(method string) bool { return method != http.MethodGet && method != http.MethodHead }

// spanPath returns a route in upstream's notation, or "/:virtual" for none.
func spanPath(path string) string {
	if path == "" {
		return "/:virtual"
	}
	return strings.NewReplacer("{", ":", "}", "").Replace(path)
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
// rate limits and origin checks. An error is
//
//   - an [*Error] if the endpoint or a hook refuses,
//   - a redirect, see [RedirectLocation],
//   - what a plugin answers instead of the result, if that is an error. An example
//     is the question for a second factor, see twofactor.Required,
//   - a [*ReplacedError] for any other answer that is no Out,
//   - or a failure of the server, such as a database that is not reachable.
func (e *Endpoint[In, Out]) Call(ctx context.Context, in In, opts ...CallOption) (Out, error) {
	var zero Out
	if e == nil || e.auth == nil {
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
	return e.convert(res)
}

// ReplacedError reports that a hook has replaced the result of an endpoint with a
// value that is not of its type. HTTP clients get that value as JSON.
type ReplacedError struct {
	// Endpoint is the name of the operation.
	Endpoint string
	Result   any
}

func (e *ReplacedError) Error() string {
	return fmt.Sprintf("betterauth: a hook has replaced the result of %s with a %T", e.Endpoint, e.Result)
}

// convert returns a result as the type of the endpoint. A hook may have replaced
// it with another type of the same shape, or with a whole response.
func (e *Endpoint[In, Out]) convert(result any) (out Out, err error) {
	if out, ok := result.(Out); ok {
		return out, nil
	}
	if err, ok := result.(error); ok {
		return out, err
	}
	replaced := &ReplacedError{Endpoint: e.s.Name, Result: result}
	var b []byte
	if res, ok := result.(*Response); ok {
		b = res.Body
	} else if b, err = jsonx.Marshal(result); err != nil {
		return out, err
	}
	if len(b) == 0 || string(b) == "null" && !nullable(reflect.TypeFor[Out]()) {
		return out, replaced
	}
	if jsonx.UnmarshalStrict(b, &out) != nil {
		return *new(Out), replaced
	}
	return out, nil
}

func nullable(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Interface:
		return true
	}
	return false
}

// Dispatch runs the endpoint within a request that is being answered, with all
// hooks, and adds the headers it sets to those of r. It resumes an operation that
// had to wait for another one, such as an authorization request after sign-in.
// The endpoint sees the session, the values and the HTTP request of r.
func (e *Endpoint[In, Out]) Dispatch(ctx context.Context, r *Request, in In) (Out, error) {
	var zero Out
	if e == nil || e.auth == nil {
		return zero, errDetached
	}
	src, err := e.plan.Encode(&in)
	if err != nil {
		return zero, err
	}
	res, err := e.auth.redispatch(ctx, r, e, src)
	if err != nil {
		return zero, err
	}
	return e.convert(res)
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
