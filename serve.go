package betterauth

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// ServeHTTP implements http.Handler. Mount the server on its base path. If it is
// mounted elsewhere it answers 404.
func (a *Auth) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r := &Request{auth: a}
	r.setHTTP(req)
	ctx := context.WithValue(req.Context(), requestKey{}, r)
	res, err := a.admit(ctx, r)
	switch {
	case err != nil:
		res = a.report(ctx, err)
	case res != nil:
	case a.handler != nil:
		r.HTTP = req.WithContext(ctx)
		a.handler.ServeHTTP(w, r.HTTP)
		return
	default:
		res = a.answer(ctx, r)
	}
	res.ServeHTTP(w, req)
}

// setupHandler puts the middleware of the plugins around the endpoints.
func (a *Auth) setupHandler() {
	if len(a.wrappers) == 0 {
		return
	}
	a.handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r, ok := RequestFrom(req.Context())
		if !ok {
			a.ServeError(w, req, errors.New("the middleware of a plugin has passed on a request without its context"))
			return
		}
		r.setHTTP(req) // the middleware may have changed it
		a.answer(req.Context(), r).ServeHTTP(w, req)
	})
	for _, m := range slices.Backward(a.wrappers) {
		a.handler = a.traceWrapper(m, a.handler)
	}
}

// answer returns the response of an endpoint, or that for its absence or failure.
func (a *Auth) answer(ctx context.Context, r *Request) *Response {
	res, err := a.serveEndpoint(ctx, r)
	if err != nil {
		return a.report(ctx, err)
	}
	return res
}

func (r *Request) setHTTP(req *http.Request) {
	r.HTTP, r.Header, r.Method = req, req.Header, req.Method
	if r.Header == nil {
		r.Header = http.Header{} // nil marks a trusted call from Go
	}
	r.jar, r.ownHeader = cookie.FromHeader(r.Header), false
}

// admit runs the checks that come before the plugins and routing. A response ends
// the request.
func (a *Auth) admit(ctx context.Context, r *Request) (*Response, error) {
	if err := a.resolve(ctx, r); err != nil {
		return nil, err
	}
	r.Path = routePath(requestPath(r.HTTP.URL), basePath(r.baseURL))
	if a.disabled.match(r.Path) {
		return &Response{Status: http.StatusNotFound, Header: http.Header{"Content-Type": {"text/plain;charset=UTF-8"}}, Body: []byte("Not Found")}, nil
	}
	if err := a.checkSchema(ctx); err != nil {
		return nil, err
	}
	return a.rateLimit(ctx, r)
}

func (a *Auth) checkSchema(ctx context.Context) error {
	if a.check == nil {
		return nil
	}
	if db.InTransaction(ctx) {
		// The transaction of the caller may hold the only connection.
		verdict, _ := a.check.Known()
		return verdict
	}
	return a.check.Check(ctx)
}

func notFound() *Response { return &Response{Status: http.StatusNotFound, Header: http.Header{}} }

func (a *Auth) serveEndpoint(ctx context.Context, r *Request) (*Response, error) {
	path, ok := strings.CutPrefix(requestPath(r.HTTP.URL), basePath(r.baseURL))
	if !ok || !strings.HasPrefix(path, "/") || strings.Contains(path, "//") {
		return notFound(), nil
	}
	if r.endpoint, r.Params = a.routes.find(r.Method, path, a.config.Advanced.IgnoreTrailingSlash); r.endpoint == nil {
		return notFound(), nil
	}
	r.Query = netx.ParseQuery(r.HTTP.URL.RawQuery).Values()
	if err := r.readBody(); err != nil {
		return nil, err
	}
	if err := a.checkOrigin(ctx, r); err != nil {
		return nil, err
	}
	for _, m := range a.middleware {
		if !m.match(r) {
			continue
		}
		ctx, end := a.tracePlugin(ctx, "middleware", m.plugin, r.endpoint.route(), 0)
		err := m.run(ctx, r)
		end(err)
		if err != nil {
			return nil, err
		}
	}
	res, err := a.dispatch(ctx, r)
	if r.halted && isPublic(r.err) {
		a.handleError(ctx, r.err)
	}
	return res, err
}

// resolve fills in what depends on the host of the request.
func (a *Auth) resolve(ctx context.Context, r *Request) (err error) {
	if r.baseURL = a.staticBaseURL; r.baseURL == "" {
		if r.baseURL, err = a.base.Resolve(r.HTTP); err != nil {
			return err
		}
	}
	r.origins, err = a.resolveOrigins(ctx, r.HTTP)
	return err
}

// foreignBaseURL returns the base URL for a request to the application itself, or
// "" if it depends on the request and the host is not allowed.
func (a *Auth) foreignBaseURL(req *http.Request) string {
	if a.staticBaseURL != "" {
		return a.staticBaseURL
	}
	base, _ := a.base.Resolve(req)
	return base
}

func (r *Request) requestURL() string {
	if r.HTTP.URL.IsAbs() {
		return r.HTTP.URL.String()
	}
	scheme := "http://"
	if r.HTTP.TLS != nil {
		scheme = "https://"
	}
	return scheme + r.HTTP.Host + r.HTTP.URL.RequestURI()
}

// URL returns the URL of the HTTP request, or "" for a call without one.
func (r *Request) URL() string {
	if r.HTTP == nil {
		return ""
	}
	return r.requestURL()
}

var jsonOnly = []string{"application/json"}

// readBody buffers and parses the body if the endpoint takes one.
func (r *Request) readBody() error {
	if r.HTTP.Body == nil || r.HTTP.Body == http.NoBody || !hasBody(r.Method) {
		return nil
	}
	body := r.HTTP.Body
	if limit := r.auth.config.Advanced.MaxBodyBytes; limit >= 0 {
		body = http.MaxBytesReader(nil, body, limit)
	}
	raw, err := io.ReadAll(body)
	if tooLarge, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return &Error{Status: http.StatusRequestEntityTooLarge, Code: "PAYLOAD_TOO_LARGE", Message: "Request body is too large", Err: tooLarge}
	}
	if err != nil {
		return &Error{Status: http.StatusBadRequest, Code: "BAD_REQUEST", Message: "Could not read the request body", Err: err}
	}
	r.raw = raw
	s := r.endpoint.spec()
	if s.IgnoreBody {
		return nil
	}
	given := r.Header.Get("Content-Type")
	allowed := s.MediaTypes
	if len(allowed) == 0 {
		allowed = jsonOnly
	}
	media, _, _ := strings.Cut(given, ";")
	media = strings.ToLower(strings.TrimSpace(media))
	if !slices.Contains(allowed, media) {
		e := &Error{Status: http.StatusUnsupportedMediaType, Code: "UNSUPPORTED_MEDIA_TYPE"}
		list := strings.Join(allowed, ", ")
		if given != "" {
			return e.WithMessage(`Content-Type "` + given + `" is not allowed. Allowed types: ` + list)
		}
		if len(raw) == 0 {
			return nil
		}
		return e.WithMessage("Content-Type is required. Allowed types: " + list)
	}
	r.hasBody = true
	switch {
	case media == "application/json" || strings.HasPrefix(media, "application/") && strings.HasSuffix(media, "+json"):
		if r.body, err = jsonx.Decode(raw); err != nil {
			return &Error{Status: http.StatusBadRequest, Code: "BAD_REQUEST", Message: "Invalid JSON in request body"}
		}
	case media == "application/x-www-form-urlencoded":
		r.body = bind.Form(netx.ParseQuery(string(raw)).Values())
	case media == "multipart/form-data":
		_, params, err := mime.ParseMediaType(given)
		if err != nil {
			return StatusError(http.StatusBadRequest, "Invalid form data")
		}
		if r.body, err = parseMultipart(raw, params["boundary"]); err != nil {
			return StatusError(http.StatusBadRequest, "Invalid form data")
		}
	default:
		r.body = string(raw)
	}
	return nil
}

// dispatch runs the endpoint of r and turns the outcome into a response. The
// error is reserved for failures the client learns nothing about.
func (a *Auth) dispatch(ctx context.Context, r *Request) (*Response, error) {
	r.Path = r.endpoint.spec().Path
	out, err := a.run(ctx, r)
	if err != nil {
		res, ok := publicResponse(err)
		if !ok {
			return nil, err
		}
		// Request.fail has already added the headers of the error.
		r.finish(res, "application/json")
		return res, nil
	}
	var res *Response
	media := ""
	switch v := out.(type) {
	case *Response:
		c := *v // it may be shared
		if c.Header = v.Header.Clone(); c.Header == nil {
			c.Header = http.Header{}
		}
		mergeHeader(c.Header, r.addedHeader())
		return &c, nil
	case None:
		res, media = &Response{}, "application/json"
	case string:
		res, media = &Response{Body: []byte(v)}, "text/plain"
	case []byte:
		res, media = &Response{Body: v}, "application/octet-stream"
	default:
		b, err := jsonx.Marshal(v)
		if err != nil {
			return nil, err
		}
		res, media = &Response{Body: b}, "application/json"
	}
	r.finish(res, media)
	return res, nil
}

// notInResponse are headers of requests and connections, which a hook may have
// copied by accident. A wrong Content-Length would break the response.
var notInResponse = []string{
	"Host", "User-Agent", "Referer", "From", "Expect", "Authorization", "Proxy-Authorization", "Cookie", "Origin",
	"Accept-Charset", "Accept-Encoding", "Accept-Language", "If-Match", "If-None-Match", "If-Modified-Since",
	"If-Unmodified-Since", "If-Range", "Range", "Max-Forwards", "Connection", "Keep-Alive", "Transfer-Encoding", "Te",
	"Upgrade", "Trailer", "Proxy-Connection", "Content-Length",
}

// addedHeader returns the headers that were set during the request.
func (r *Request) addedHeader() http.Header {
	for name := range r.response {
		if slices.Contains(notInResponse, name) {
			delete(r.response, name)
		}
	}
	return r.response
}

// finish sets the headers of res to those that were set during the request.
func (r *Request) finish(res *Response, mediaType string) {
	res.Header = r.addedHeader()
	if res.Header == nil {
		res.Header = make(http.Header, 1)
	}
	res.Header["Content-Type"] = []string{mediaType}
	if r.status != 0 {
		res.Status = r.status
	}
}

// run executes hooks, input decoding, endpoint middleware and the handler.
func (a *Auth) run(ctx context.Context, r *Request) (out any, err error) {
	ctx, end := a.traceEndpoint(ctx, r, cmp.Or(r.Method, "?"))
	defer func() { end(err) }()

	for _, h := range a.before {
		if !h.match(r) {
			continue
		}
		if err := a.runBefore(ctx, r, h); err != nil {
			r.err, r.halted = err, true
			return nil, err
		}
		if r.respond != nil {
			return *r.respond, nil
		}
	}

	if r.result, r.err = a.handle(ctx, r); r.err != nil {
		if !isPublic(r.err) {
			return nil, r.err
		}
		r.fail(r.err)
	}
	if err := a.runAfter(ctx, r, a.after); err != nil {
		return nil, err
	}
	var last []hook
	for _, h := range a.afterAll {
		if h.match(r) {
			last = append(last, h)
		}
	}
	if len(last) > 1 {
		// What the endpoint has set, such as a session cookie, would be of no use.
		r.response = nil
		return nil, StatusError(http.StatusInternalServerError, "Several plugins want to complete this request.").
			Because(fmt.Errorf("Registry.AfterAll: hooks of %s and %s match", last[0].source, last[1].source))
	}
	if err := a.runAfter(ctx, r, last); err != nil {
		return nil, err
	}
	return r.result, r.err
}

// runAfter runs the hooks that match. Its error is a failure, while an answer of a
// hook becomes the outcome of the request.
func (a *Auth) runAfter(ctx context.Context, r *Request, hooks []hook) error {
	for _, h := range hooks {
		if !h.match(r) {
			continue
		}
		if err := a.runHook(ctx, r, "after", h); err != nil {
			if !isPublic(err) {
				return err
			}
			r.result, r.err = nil, err
			r.fail(err)
		}
	}
	return nil
}

// runBefore runs a hook with response headers of its own. If it refuses the
// request, what it and earlier hooks have set must not reach the client, except
// that a redirect may come with cookies.
func (a *Auth) runBefore(ctx context.Context, r *Request, h hook) error {
	earlier := r.response
	r.response = nil
	err := a.runHook(ctx, r, "before", h)
	if err != nil {
		if _, redirects := RedirectLocation(err); !redirects {
			r.response = nil
		}
		if isPublic(err) {
			r.fail(err)
		}
		return err
	}
	if earlier != nil {
		mergeHeader(earlier, r.response)
		r.response = earlier
	}
	return nil
}

// fail records an error that is an answer. Its headers join those of the
// response. The status of the first failure stays, also if an after hook reacts
// with another error or a result.
func (r *Request) fail(err error) {
	status := http.StatusFound
	if e, ok := errors.AsType[*Error](err); ok {
		status = e.status()
		if len(e.Header) > 0 {
			mergeHeader(r.ResponseHeader(), e.Header)
		}
	} else if location, ok := RedirectLocation(err); ok {
		r.ResponseHeader().Set("Location", location)
	}
	if !r.failed {
		r.failed, r.status = true, status
	}
}

// isPublic reports whether err is an answer for the client, not a failure.
func isPublic(err error) bool {
	if _, ok := errors.AsType[*Error](err); ok {
		return true
	}
	_, ok := RedirectLocation(err)
	return ok
}

// publicResponse returns the response for an error that isPublic.
func publicResponse(err error) (*Response, bool) {
	if e, ok := errors.AsType[*Error](err); ok {
		res := e.response()
		mergeHeader(res.Header, e.Header)
		return res, true
	}
	if location, ok := RedirectLocation(err); ok {
		return &Response{Status: http.StatusFound, Header: http.Header{"Content-Type": {"application/json"}, "Location": {location}}}, true
	}
	return nil, false
}

func (a *Auth) runHook(ctx context.Context, r *Request, kind string, h hook) error {
	ctx, end := a.traceHook(ctx, r, kind, h.source)
	err := h.run(ctx, r)
	end(err)
	return err
}

func (a *Auth) handle(ctx context.Context, r *Request) (out any, err error) {
	ctx, end := a.traceEndpoint(ctx, r, "handler")
	defer func() { end(err) }()
	s := r.endpoint.spec()
	in, err := r.endpoint.decode(bind.Source{Body: r.body, HasBody: r.hasBody, Query: r.typedQuery(), Path: r.Params})
	if err != nil {
		if invalid, ok := errors.AsType[*bind.Error](err); ok {
			if s.OnInvalid != nil {
				return nil, s.OnInvalid(ctx, r, invalid)
			}
			return nil, ErrValidationError.WithStatus(http.StatusBadRequest).WithMessage(err.Error())
		}
		return nil, err
	}
	if s.NeedsHeader && r.Header == nil {
		return nil, ErrValidationError.WithStatus(http.StatusBadRequest).WithMessage("Headers is required")
	}
	if s.NeedsRequest && r.HTTP == nil {
		return nil, ErrValidationError.WithStatus(http.StatusBadRequest).WithMessage("Request is required")
	}
	r.input = in
	if err := r.runMiddleware(ctx, s.Use); err != nil {
		return nil, err
	}
	if s.NoStore {
		r.ResponseHeader().Set("Cache-Control", "no-store")
		r.ResponseHeader().Set("Pragma", "no-cache")
	}
	return r.endpoint.run(ctx, r, in)
}

// runMiddleware stops at the first error. The response then has the headers of the
// hooks and of the middleware that failed, but not those of the ones before it:
// a session that was extended on the way gets no cookie from a refusal.
func (r *Request) runMiddleware(ctx context.Context, list []Middleware) error {
	var hooks http.Header
	if len(list) > 1 {
		hooks = r.response.Clone()
	}
	for i, m := range list {
		if i == 0 {
			if err := m(ctx, r); err != nil {
				return err
			}
			continue
		}
		earlier := r.response
		r.response = nil
		err := m(ctx, r)
		if err != nil {
			earlier = hooks
		}
		if earlier != nil {
			mergeHeader(earlier, r.response)
			r.response = earlier
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// call runs an endpoint for Endpoint.Call.
func (a *Auth) call(ctx context.Context, e AnyEndpoint, src bind.Source, o *callOptions) (any, error) {
	ctx, r, err := a.newCall(ctx, e, src, queryOf(src), o)
	if err != nil {
		return nil, err
	}
	out, err := a.run(ctx, r)
	if o.writer != nil {
		mergeHeader(o.writer.Header(), r.response)
	}
	if o.out != nil {
		*o.out = r.ResponseHeader()
	}
	return out, err
}

// typedQuery returns the query for decoding. Parameters of a call from Go keep
// their types unless a hook has changed them.
func (r *Request) typedQuery() map[string]any {
	query := bind.Query(r.Query)
	for name, v := range r.typed {
		if text, ok := query[name].(string); ok && text == js.String(v) {
			query[name] = v
		}
	}
	return query
}

// queryOf returns the parameters that a call from Go was encoded to.
func queryOf(src bind.Source) url.Values {
	query := make(url.Values, len(src.Query))
	for name, v := range src.Query {
		if list, ok := v.([]any); ok {
			for _, item := range list {
				query.Add(name, js.String(item))
			}
			continue
		}
		query.Set(name, js.String(v))
	}
	return query
}

// newCall returns the request state of a call from Go and its context.
func (a *Auth) newCall(ctx context.Context, e AnyEndpoint, src bind.Source, query url.Values, o *callOptions) (context.Context, *Request, error) {
	if err := a.checkSchema(ctx); err != nil {
		return nil, nil, err
	}
	s := e.spec()
	r := &Request{
		auth: a, endpoint: e, HTTP: o.request, Header: o.header.Clone(), ownHeader: true, Path: s.Path,
		body: src.Body, hasBody: src.HasBody, Query: query, typed: src.Query, Params: src.Path,
	}
	switch {
	case o.request != nil:
		r.Method = o.request.Method
		if r.Header == nil {
			r.Header = http.Header{}
		}
	case len(s.Methods) > 0:
		r.Method = s.Methods[0]
	}
	r.jar = cookie.FromHeader(r.Header)
	ctx = context.WithValue(ctx, requestKey{}, r)
	if err := a.resolveCall(ctx, r); err != nil {
		return nil, nil, err
	}
	return ctx, r, nil
}

// redispatch runs another endpoint on behalf of a request in progress.
func (a *Auth) redispatch(ctx context.Context, outer *Request, e AnyEndpoint, src bind.Source) (any, error) {
	r := *outer
	if r.values == nil { // shared, so that both see what the other one stores
		r.values = map[any]any{}
		outer.values = r.values
	}
	r.endpoint, r.Path = e, e.spec().Path
	r.body, r.hasBody, r.Query, r.Params = src.Body, src.HasBody, queryOf(src), src.Path
	r.typed = src.Query
	r.raw, r.input, r.result, r.err, r.respond = nil, nil, nil, nil, nil
	r.response, r.status, r.failed, r.halted, r.ownHeader = nil, 0, false, false, false
	out, err := a.run(context.WithValue(ctx, requestKey{}, &r), &r)
	if len(r.response) > 0 {
		// What the error carries is added when the outer endpoint returns it.
		if _, ok := RedirectLocation(err); ok {
			delete(r.response, "Location")
		}
		if e, ok := err.(*Error); ok && len(e.Header) > 0 {
			c := *e
			c.Header = nil
			err = &c
		}
		mergeHeader(outer.ResponseHeader(), r.response)
	}
	return out, err
}

// resolveCall is resolve for calls that may have no HTTP request.
func (a *Auth) resolveCall(ctx context.Context, r *Request) error {
	unresolved := func(err error) error {
		if _, ok := errors.AsType[*Error](err); ok || err == nil {
			return err
		}
		return StatusError(http.StatusInternalServerError, "Could not resolve the base URL of this call: "+err.Error()).Because(err)
	}
	if r.HTTP != nil || a.staticBaseURL != "" {
		return unresolved(a.resolve(ctx, r))
	}
	req := requestForHeader(r.Header)
	if req != nil {
		u, err := a.base.Resolve(req)
		if err != nil {
			return unresolved(err)
		}
		r.baseURL = u
	} else if d := a.config.DynamicBaseURL; d != nil {
		u, err := a.base.Static()
		if err != nil {
			return StatusError(http.StatusInternalServerError, "Dynamic baseURL could not be resolved for this call. Pass WithRequest or WithHeader, or set DynamicBaseURL.Fallback.")
		}
		r.baseURL = u
	}
	var err error
	r.origins, err = a.resolveOrigins(ctx, req)
	return err
}

// requestForHeader returns a request that stands for a call that only has
// headers, or nil if they do not name a host.
func requestForHeader(h http.Header) *http.Request {
	host := h.Get("Host")
	if host == "" && h.Get("X-Forwarded-Host") == "" {
		return nil
	}
	req := &http.Request{Method: http.MethodGet, Header: h, Host: host, URL: &url.URL{Path: "/"}}
	if !netx.IsLoopbackHost(host) {
		req.TLS = &tls.ConnectionState{} // public servers use HTTPS
	}
	return req
}

// report hands an error to the application and returns the response for it.
func (a *Auth) report(ctx context.Context, err error) *Response {
	res, public := publicResponse(err)
	if !public && a.config.OnError.Propagate {
		panic(err)
	}
	a.handleError(ctx, err)
	if !public {
		return &Response{Status: http.StatusInternalServerError, Header: http.Header{}}
	}
	return res
}

func (a *Auth) handleError(ctx context.Context, err error) {
	if _, ok := RedirectLocation(err); ok {
		return
	}
	if a.config.OnError.Handle != nil {
		a.config.OnError.Handle(ctx, err)
		return
	}
	if e, ok := errors.AsType[*Error](err); ok && e.status() < 500 {
		a.log.DebugContext(ctx, "request refused", "status", e.status(), "error", err)
		return
	}
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		a.log.DebugContext(ctx, "client went away", "error", err)
		return
	}
	a.log.ErrorContext(ctx, "request failed", "error", err)
}

const exposeHeaders = "Access-Control-Expose-Headers"

// mergeHeader copies headers into dst. Cookies are added, the names in
// Access-Control-Expose-Headers are united, everything else is replaced.
func mergeHeader(dst, src http.Header) {
	for name, values := range src {
		mergeHeaderValues(dst, http.CanonicalHeaderKey(name), values)
	}
}

func mergeHeaderValues(dst http.Header, name string, values []string) {
	switch name {
	case "Set-Cookie":
		dst[name] = append(slices.Clip(dst[name]), values...)
	case exposeHeaders:
		names := splitList(strings.Join(dst[name], ","))
		for _, n := range splitList(strings.Join(values, ",")) {
			if !slices.ContainsFunc(names, func(o string) bool { return strings.EqualFold(o, n) }) {
				names = append(names, n)
			}
		}
		dst[name] = []string{strings.Join(names, ", ")}
	default:
		dst[name] = slices.Clone(values)
	}
}

func splitList(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
