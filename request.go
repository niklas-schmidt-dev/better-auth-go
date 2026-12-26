package betterauth

import (
	"context"
	"net/http"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// Request is the state of one call to an endpoint, over HTTP or from Go. It is
// confined to that call and must not be kept or shared between goroutines.
type Request struct {
	// HTTP is the underlying request, or nil for a call from Go without one.
	// Its body is already consumed; see Body and RawBody.
	HTTP *http.Request
	// Header holds the request headers. It is nil if a call from Go passed
	// none, which some operations treat as a trusted caller.
	Header http.Header
	// Path is the route below the base path, such as "/sign-in/email".
	Path string
	// Method is the HTTP method, or the endpoint's first one.
	Method string
	// Query holds the query parameters. A repeated one is a []any.
	Query map[string]any
	// Params holds the path parameters.
	Params map[string]string

	auth     *Auth
	endpoint AnyEndpoint
	body     any
	hasBody  bool
	raw      []byte
	input    any
	jar      cookie.Jar

	baseURL string
	origins originSet
	trusted map[string]bool // providers

	response http.Header
	status   int
	respond  *any // set by Respond in a before hook

	result any
	err    error

	session *SessionUser
	fresh   *SessionUser // new session created by this request
	values  map[any]any
}

// Auth returns the server the request belongs to.
func (r *Request) Auth() *Auth { return r.auth }

// BaseURL returns the public URL of the server including the base path, as
// resolved for this request.
func (r *Request) BaseURL() string { return r.baseURL }

// Endpoint returns the endpoint being called.
func (r *Request) Endpoint() *Spec { return r.endpoint.spec() }

// Body returns the undecoded JSON object or form of the request. Before hooks
// may change it; the endpoint's input is decoded afterwards. It is nil if there
// is no body or it is not an object.
func (r *Request) Body() map[string]any { m, _ := r.body.(map[string]any); return m }

// SetBody replaces the body the endpoint decodes.
func (r *Request) SetBody(body map[string]any) { r.body, r.hasBody = body, true }

// RawBody returns the bytes of the HTTP body, for signature checks.
func (r *Request) RawBody() []byte { return r.raw }

// Input returns the decoded input, a pointer to the endpoint's input type. It
// is nil in before hooks.
func (r *Request) Input() any { return r.input }

// ResponseHeader returns the headers of the response, which may be changed.
func (r *Request) ResponseHeader() http.Header {
	if r.response == nil {
		r.response = http.Header{}
	}
	return r.response
}

// SetStatus sets the status of a successful response.
func (r *Request) SetStatus(status int) { r.status = status }

// Respond ends the request in a before hook with v as its result, without
// running the endpoint or after hooks.
func (r *Request) Respond(v any) { r.respond = &v }

// Result returns what the endpoint returned, for after hooks. It is nil after
// an error, see Err.
func (r *Request) Result() any { return r.result }

// SetResult replaces the result in an after hook and clears the error.
func (r *Request) SetResult(v any) { r.result, r.err = v, nil }

// Err returns the error of the endpoint, for after hooks.
func (r *Request) Err() error { return r.err }

// Session returns the current session once a session middleware or
// [Request.Authenticate] has loaded it, else nil.
func (r *Request) Session() *SessionUser { return r.session }

// SetSession replaces the current session of the request.
func (r *Request) SetSession(s *SessionUser) { r.session = s }

// NewSession returns the session this request created, or nil. After hooks use
// it to react to a sign-in, whichever endpoint performed it.
func (r *Request) NewSession() *SessionUser { return r.fresh }

// SetNewSession records or, with nil, withdraws a session created by this
// request.
func (r *Request) SetNewSession(s *SessionUser) { r.fresh = s }

// Cookie returns the value of a request cookie, or "".
func (r *Request) Cookie(name string) string { return r.jar.Get(name) }

// SignedCookie returns the value of a request cookie if its signature is
// valid.
func (r *Request) SignedCookie(name string) (string, bool) {
	return r.jar.GetSigned(r.auth.keys, name)
}

// Cookies returns the cookies of the request.
func (r *Request) Cookies() cookie.Jar { return r.jar }

// SetCookie adds a cookie to the response.
func (r *Request) SetCookie(c cookie.Cookie) error { return cookie.Add(r.ResponseHeader(), c) }

// SetSignedCookie signs the value of c and adds it to the response.
func (r *Request) SetSignedCookie(c cookie.Cookie) error {
	c.Value = cookie.Sign(r.auth.keys, c.Value)
	return r.SetCookie(c)
}

// ExpireCookie deletes a cookie in the browser and withdraws one that this
// response has already set.
func (r *Request) ExpireCookie(c cookie.Cookie) error {
	return cookie.Expire(r.ResponseHeader(), c)
}

// Value returns request-scoped data stored with SetValue. Use an unexported key
// type, as with context.WithValue.
func (r *Request) Value(key any) any { return r.values[key] }

// SetValue stores request-scoped data.
func (r *Request) SetValue(key, value any) {
	if r.values == nil {
		r.values = map[any]any{}
	}
	r.values[key] = value
}

type requestKey struct{}

// RequestFrom returns the request that ctx belongs to. Callbacks and database
// hooks use it; it reports false for work outside a request.
func RequestFrom(ctx context.Context) (*Request, bool) {
	r, ok := ctx.Value(requestKey{}).(*Request)
	return r, ok
}

// Response is a complete HTTP response. An endpoint may return one to control
// everything itself; after hooks do not run then.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// JSON returns a Response with v as its body.
func JSON(status int, v any) (*Response, error) {
	b, err := jsonx.Marshal(v)
	if err != nil {
		return nil, err
	}
	return &Response{Status: status, Body: b, Header: http.Header{"Content-Type": {"application/json"}}}, nil
}

// HTML returns a Response with an HTML page.
func HTML(status int, page string) *Response {
	return &Response{Status: status, Body: []byte(page), Header: http.Header{"Content-Type": {"text/html"}}}
}

func (res *Response) writeTo(w http.ResponseWriter) {
	h := w.Header()
	for name, values := range res.Header {
		h[http.CanonicalHeaderKey(name)] = values
	}
	if res.Status == 0 {
		res.Status = http.StatusOK
	}
	w.WriteHeader(res.Status)
	_, _ = w.Write(res.Body)
}

// seconds formats a duration as whole seconds in the units of the wire format.
func seconds(d time.Duration) int64 { return int64(d / time.Second) }
