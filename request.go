package betterauth

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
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
	// Path is the route of the endpoint below the base path, as in Spec.Path:
	// "/sign-in/email" or "/callback/{id}". For [Registry.Wrap] and middleware,
	// which run before the endpoint is called, it is the path of the request
	// without trailing slashes.
	Path string
	// Method is the HTTP method, or the endpoint's first one.
	Method string
	// Query holds the query parameters. Before hooks may change them.
	Query url.Values
	// Params holds the path parameters.
	Params map[string]string

	auth     *Auth
	endpoint AnyEndpoint
	typed    map[string]any // the query of a call from Go, where values have types
	body     any
	hasBody  bool
	raw      []byte
	input    any
	jar      cookie.Jar

	baseURL string
	origins originSet

	response http.Header
	status   int
	respond  *any // set by Respond in a before hook

	result any
	err    error
	failed bool // the endpoint or an after hook failed, which fixed the status
	halted bool // a before hook refused the request with err

	ownHeader bool // Header is a copy that may be changed

	session   *SessionUser
	fresh     *NewSession
	pending   string // the user of a session that SuspendSession has taken back
	temporary Switch // set by SetTemporary
	values    map[any]any
}

// Auth returns the server the request belongs to.
func (r *Request) Auth() *Auth { return r.auth }

// BaseURL returns the public URL of the server including the base path, as
// resolved for this request.
func (r *Request) BaseURL() string { return r.baseURL }

// Trusted reports whether this is a call from Go without headers. The caller then
// is the application itself, and some operations act for the user in their input
// instead of the one of the session.
func (r *Request) Trusted() bool { return r.HTTP == nil && r.Header == nil }

// Origin returns the scheme and host of [Request.BaseURL], or "".
func (r *Request) Origin() string {
	u, err := netx.ParseURL(r.baseURL)
	if err != nil {
		return ""
	}
	return u.Origin()
}

// Endpoint returns the endpoint being called. It is the zero Spec as long as
// that is not known, see [Registry.Wrap].
func (r *Request) Endpoint() Spec {
	if r.endpoint == nil {
		return Spec{}
	}
	return *r.endpoint.spec()
}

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

// ResponseHeader returns the headers of the response, which may be changed. After
// hooks see everything set so far, including the Location of a redirect. A before
// hook only sees its own headers, and they are dropped if it returns an error.
//
// Content-Type follows from the result. Return a [*Response] to choose another.
func (r *Request) ResponseHeader() http.Header {
	if r.response == nil {
		r.response = http.Header{}
	}
	return r.response
}

// ResponseCookie returns a cookie as the response sets it so far. If it is deleted
// in the browser, its MaxAge is negative.
func (r *Request) ResponseCookie(name string) (cookie.Cookie, bool) {
	var found cookie.Cookie
	ok := false
	for _, line := range r.response["Set-Cookie"] {
		if !strings.Contains(line, name) {
			continue // most lines are of other cookies, some of them large
		}
		for _, c := range cookie.ParseSetCookie(line) {
			if c.Name == name {
				found, ok = c, true
			}
		}
	}
	return found, ok
}

// ExposeHeaders lets scripts on other origins read headers of the response, in
// addition to those already exposed.
func (r *Request) ExposeHeaders(names ...string) {
	mergeHeader(r.ResponseHeader(), http.Header{exposeHeaders: {strings.Join(names, ", ")}})
}

// SetStatus sets the status of the response. An error brings its own, which an
// after hook can replace with SetStatus.
func (r *Request) SetStatus(status int) { r.status = status }

// Respond ends the request in a before hook with v as its result, without
// running the endpoint or after hooks.
func (r *Request) Respond(v any) { r.respond = &v }

// Result returns what the endpoint returned, for after hooks. It is nil after
// an error, see Err.
func (r *Request) Result() any { return r.result }

// SetResult replaces the result in an after hook and clears the error. After an
// error the status stays, unless the hook also calls SetStatus.
func (r *Request) SetResult(v any) { r.result, r.err = v, nil }

// Err returns the error of the endpoint, for after hooks.
func (r *Request) Err() error { return r.err }

// Session returns the current session once a session middleware or
// [Request.Authenticate] has loaded it, else nil.
func (r *Request) Session() *SessionUser { return r.session }

// SetSession replaces the current session of the request.
func (r *Request) SetSession(s *SessionUser) { r.session = s }

// NewSession returns the session this request has given to the browser, or nil.
// After hooks use it to react to a sign-in, whichever endpoint performed it:
//
//	if s := r.NewSession(); s != nil && s.Method != "" { ... }
func (r *Request) NewSession() *NewSession { return r.fresh }

// PendingUser returns the id of a user whose sign-in with this request needs another
// step, see [Request.SuspendSession], or "". The user is not signed in.
func (r *Request) PendingUser() string { return r.pending }

// SetNewSession records a session that reaches the client in another way than by
// [Request.StartSession], or, with nil, withdraws the one this request has
// created.
func (r *Request) SetNewSession(s *SessionUser) {
	if s == nil {
		r.fresh = nil
		return
	}
	r.fresh = &NewSession{*s, r.signInOf(s.Session.Token)}
}

// Cookie returns the value of a request cookie, or "".
func (r *Request) Cookie(name string) string { return r.jar.Get(name) }

// SignedCookie returns the value of a request cookie if its signature is
// valid.
func (r *Request) SignedCookie(name string) (string, bool) {
	return r.jar.GetSigned(r.auth.keys, name)
}

// Cookies returns the cookies of the request.
func (r *Request) Cookies() cookie.Jar { return r.jar }

// SetRequestCookie adds or replaces a cookie of the request, as if the browser
// had sent it. Before hooks use it to turn other credentials into a session
// cookie. The HTTP request itself does not change.
func (r *Request) SetRequestCookie(name, value string) {
	if !r.ownHeader {
		r.Header, r.ownHeader = r.Header.Clone(), true
	}
	if r.Header == nil {
		r.Header = http.Header{}
	}
	cookie.SetOnRequest(r.Header, name, value)
	r.jar = cookie.FromHeader(r.Header)
}

// ClientIP returns the normalized address of the client, or "" if it is not
// known. See Advanced.ClientIP.
func (r *Request) ClientIP() string {
	c := &r.auth.config.Advanced.ClientIP
	ip, ok := "", false
	if r.HTTP != nil {
		ip, ok = c.FromRequest(r.HTTP)
	} else {
		ip, ok = c.FromHeader(r.Header)
	}
	if !ok && !c.Disabled && r.auth.config.Advanced.Development {
		return "127.0.0.1"
	}
	return ip
}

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

// RequestFrom returns the request that ctx belongs to. Callbacks, middleware and
// database hooks use it; it reports false for work outside a request.
func RequestFrom(ctx context.Context) (*Request, bool) {
	r, ok := ctx.Value(requestKey{}).(*Request)
	return r, ok
}

// Response is a complete HTTP response. An endpoint or hook may return one to
// choose status, type and body itself. Headers set with [Request.ResponseHeader]
// are added to it.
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

// ServeHTTP writes the response to w. It implements http.Handler.
func (res *Response) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	for name, values := range res.Header {
		if name = http.CanonicalHeaderKey(name); name == "Vary" {
			// An outer handler may have set some, too.
			h[name] = append(slices.Clip(h[name]), values...)
			continue
		}
		mergeHeaderValues(h, name, values)
	}
	status := res.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if len(res.Body) > 0 {
		_, _ = w.Write(res.Body)
	}
}
