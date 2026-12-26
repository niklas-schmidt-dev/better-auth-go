package betterauth

import (
	"context"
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
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// ServeHTTP implements http.Handler. Mount the server on its base path.
func (a *Auth) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	res, req, err := a.serve(ctx, req)
	if err != nil {
		res = a.report(ctx, err)
	}
	for _, f := range a.onResponse {
		if err := f(ctx, req, res); err != nil {
			res = a.report(ctx, err)
			break
		}
	}
	res.writeTo(w)
}

func notFound() *Response { return &Response{Status: http.StatusNotFound, Header: http.Header{}} }

// serve answers one HTTP request. It returns the request it answered, which an
// interceptor may have replaced.
func (a *Auth) serve(ctx context.Context, req *http.Request) (*Response, *http.Request, error) {
	r := &Request{auth: a, HTTP: req, Header: req.Header, Method: req.Method, jar: cookie.FromHeader(req.Header)}
	if err := a.resolve(ctx, r); err != nil {
		return nil, req, err
	}
	r.Path = netx.RoutePath(r.requestURL(), a.basePath(r))
	if slices.Contains(a.config.DisabledPaths, r.Path) {
		return &Response{Status: http.StatusNotFound, Header: http.Header{"Content-Type": {"text/plain;charset=UTF-8"}}, Body: []byte("Not Found")}, req, nil
	}
	if a.check != nil {
		if err := a.check.Check(ctx); err != nil {
			return nil, req, err
		}
	}
	if res, err := a.rateLimit(ctx, r); res != nil || err != nil {
		return res, req, err
	}
	for _, intercept := range a.onRequest {
		next, res, err := intercept(ctx, r.HTTP)
		if res != nil || err != nil {
			return res, r.HTTP, err
		}
		if next != nil {
			r.HTTP, r.Header, r.Method = next, next.Header, next.Method
			r.jar = cookie.FromHeader(next.Header)
		}
	}

	path, ok := strings.CutPrefix(r.HTTP.URL.EscapedPath(), strings.TrimSuffix(a.basePath(r), "/"))
	if !ok || !strings.HasPrefix(path, "/") || strings.Contains(path, "//") {
		return notFound(), r.HTTP, nil
	}
	if a.config.Advanced.IgnoreTrailingSlash && len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	endpoint, params := a.routes.find(r.Method, path)
	if endpoint == nil {
		return notFound(), r.HTTP, nil
	}
	r.endpoint, r.Path, r.Params = endpoint, path, params
	r.Query = bind.Query(netx.ParseQuery(r.HTTP.URL.RawQuery).Values())
	if err := r.readBody(); err != nil {
		return nil, r.HTTP, err
	}

	ctx = context.WithValue(ctx, requestKey{}, r)
	if err := a.checkOrigin(ctx, r); err != nil {
		return nil, r.HTTP, err
	}
	for _, m := range a.middleware {
		if !m.glob.Match(path) {
			continue
		}
		if err := a.runMiddleware(ctx, r, m); err != nil {
			return nil, r.HTTP, err
		}
	}
	res, err := a.dispatch(ctx, r)
	return res, r.HTTP, err
}

func (a *Auth) runMiddleware(ctx context.Context, r *Request, m pathMiddleware) (err error) {
	ctx, end := a.trace(ctx, "middleware "+r.Path+" "+m.plugin, map[string]any{"better_auth.hook.type": "middleware", "http.route": r.Path})
	defer func() { end(err) }()
	return m.run(ctx, r)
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

// basePath returns the path of the base URL.
func (a *Auth) basePath(r *Request) string {
	u, err := url.Parse(r.baseURL)
	if err != nil {
		return a.config.BasePath
	}
	return u.EscapedPath()
}

func (r *Request) requestURL() string {
	if r.HTTP.URL.IsAbs() {
		return r.HTTP.URL.String()
	}
	return "http://" + r.HTTP.Host + r.HTTP.URL.RequestURI()
}

// URL returns the request URL as the client sees it.
func (r *Request) URL() string {
	if r.HTTP == nil {
		return ""
	}
	return r.requestURL()
}

var jsonOnly = []string{"application/json"}

// readBody buffers and parses the body if the endpoint takes one.
func (r *Request) readBody() error {
	if r.HTTP.Body == nil || r.HTTP.Body == http.NoBody || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return nil
	}
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.HTTP.Body, r.auth.config.Advanced.MaxBodyBytes))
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
	media := strings.ToLower(strings.TrimSpace(strings.Split(given, ";")[0]))
	if !slices.Contains(allowed, media) {
		e := &Error{Status: http.StatusUnsupportedMediaType, Code: "UNSUPPORTED_MEDIA_TYPE"}
		list := strings.Join(allowed, ", ")
		if given == "" {
			if len(raw) == 0 {
				return nil
			}
			return e.WithMessage("Content-Type is required. Allowed types: " + list)
		}
		return e.WithMessage(fmt.Sprintf("Content-Type %q is not allowed. Allowed types: %s", given, list))
	}
	switch {
	case media == "application/json" || strings.HasPrefix(media, "application/") && strings.HasSuffix(media, "+json"):
		if r.body, err = jsonx.Decode(raw); err != nil {
			return &Error{Status: http.StatusBadRequest, Code: "BAD_REQUEST", Message: "Invalid JSON in request body"}
		}
		r.hasBody = true
	case media == "application/x-www-form-urlencoded":
		r.body, r.hasBody = bind.Form(netx.ParseQuery(string(raw)).Values()), true
	case media == "multipart/form-data":
		_, params, err := mime.ParseMediaType(given)
		if err != nil {
			return Status(http.StatusBadRequest, "Invalid form data")
		}
		form, err := parseMultipart(raw, params["boundary"])
		if err != nil {
			return Status(http.StatusBadRequest, "Invalid form data")
		}
		r.body, r.hasBody = form, true
	default:
		r.body, r.hasBody = string(raw), true
	}
	return nil
}

// dispatch runs an endpoint and turns the outcome into a response.
func (a *Auth) dispatch(ctx context.Context, r *Request) (*Response, error) {
	out, err := a.run(ctx, r)
	if err != nil {
		if e, ok := errors.AsType[*Error](err); ok {
			res := e.response()
			mergeHeader(res.Header, r.response)
			mergeHeader(res.Header, e.Header)
			return res, nil
		}
		if location, ok := RedirectLocation(err); ok {
			res := &Response{Status: http.StatusFound, Header: http.Header{"Content-Type": {"application/json"}}}
			mergeHeader(res.Header, r.response)
			res.Header.Set("Location", location)
			return res, nil
		}
		return nil, err
	}
	var res *Response
	switch v := out.(type) {
	case *Response:
		res = v
		if res.Header == nil {
			res.Header = http.Header{}
		}
	case None:
		res = &Response{Header: http.Header{"Content-Type": {"application/json"}}}
	case string:
		res = &Response{Header: http.Header{"Content-Type": {"text/plain"}}, Body: []byte(v)}
	default:
		if res, err = JSON(0, v); err != nil {
			return nil, err
		}
	}
	mergeHeader(res.Header, r.response)
	if r.status != 0 {
		res.Status = r.status
	}
	return res, nil
}

// run executes hooks, input decoding, endpoint middleware and the handler.
func (a *Auth) run(ctx context.Context, r *Request) (out any, err error) {
	s := r.endpoint.spec()
	ctx, end := a.trace(ctx, r.Method+" "+routeName(s), map[string]any{"http.route": routeName(s), "better_auth.operation_id": s.Name})
	defer func() { end(err) }()

	for _, h := range a.before {
		if !h.match(r) {
			continue
		}
		if err := a.runHook(ctx, r, "before", h); err != nil {
			return nil, err
		}
		if r.respond != nil {
			return *r.respond, nil
		}
	}

	r.result, r.err = a.handle(ctx, r)
	if _, raw := r.result.(*Response); raw || r.err != nil && !isPublic(r.err) {
		return r.result, r.err
	}
	for _, h := range a.after {
		if !h.match(r) {
			continue
		}
		if err := a.runHook(ctx, r, "after", h); err != nil {
			if !isPublic(err) {
				return nil, err
			}
			r.result, r.err = nil, err
		}
	}
	return r.result, r.err
}

// isPublic reports whether err is an answer for the client, not a failure.
func isPublic(err error) bool {
	if _, ok := errors.AsType[*Error](err); ok {
		return true
	}
	_, ok := RedirectLocation(err)
	return ok
}

func (a *Auth) runHook(ctx context.Context, r *Request, kind string, h hook) (err error) {
	route := routeName(r.endpoint.spec())
	ctx, end := a.trace(ctx, "hook "+kind+" "+route+" "+h.source, map[string]any{
		"better_auth.hook.type": kind, "http.route": route, "better_auth.context": h.source, "better_auth.operation_id": r.endpoint.spec().Name,
	})
	defer func() { end(err) }()
	return h.run(ctx, r)
}

func (a *Auth) handle(ctx context.Context, r *Request) (out any, err error) {
	s := r.endpoint.spec()
	in, err := r.endpoint.decode(bind.Source{Body: r.body, HasBody: r.hasBody, Query: r.Query, Path: r.Params})
	if err != nil {
		if _, ok := errors.AsType[*bind.Error](err); ok {
			return nil, ErrValidationError.With(http.StatusBadRequest).WithMessage(err.Error())
		}
		return nil, err
	}
	if s.NeedsHeader && r.Header == nil {
		return nil, ErrValidationError.With(http.StatusBadRequest).WithMessage("Headers is required")
	}
	if s.NeedsRequest && r.HTTP == nil {
		return nil, ErrValidationError.With(http.StatusBadRequest).WithMessage("Request is required")
	}
	r.input = in
	for _, m := range s.Use {
		if err := m(ctx, r); err != nil {
			return nil, err
		}
	}
	if s.NoStore {
		r.ResponseHeader().Set("Cache-Control", "no-store")
		r.ResponseHeader().Set("Pragma", "no-cache")
	}
	ctx, end := a.trace(ctx, "handler "+routeName(s), map[string]any{"http.route": routeName(s), "better_auth.operation_id": s.Name})
	defer func() { end(err) }()
	return r.endpoint.run(ctx, r, in)
}

// call runs an endpoint for Endpoint.Call.
func (a *Auth) call(ctx context.Context, e AnyEndpoint, src bind.Source, o *callOptions) (any, error) {
	s := e.spec()
	r := &Request{
		auth: a, endpoint: e, HTTP: o.request, Header: o.header, Path: s.Path,
		body: src.Body, hasBody: src.HasBody, Query: src.Query, Params: src.Path,
	}
	switch {
	case o.request != nil:
		r.Method = o.request.Method
	case len(s.Methods) > 0:
		r.Method = s.Methods[0]
	}
	if r.Header != nil {
		r.Header = r.Header.Clone()
		r.jar = cookie.FromHeader(r.Header)
	}
	if err := a.resolveCall(ctx, r); err != nil {
		return nil, err
	}
	out, err := a.run(context.WithValue(ctx, requestKey{}, r), r)
	if o.writer != nil {
		mergeHeader(o.writer.Header(), r.response)
	}
	if o.out != nil {
		*o.out = r.ResponseHeader()
	}
	return out, err
}

// resolveCall is resolve for calls that may have no HTTP request.
func (a *Auth) resolveCall(ctx context.Context, r *Request) error {
	if r.HTTP != nil || a.staticBaseURL != "" {
		return a.resolve(ctx, r)
	}
	if r.Header != nil {
		host := http.Request{Header: r.Header, Host: r.Header.Get("Host"), URL: &url.URL{}}
		if u, err := a.base.Resolve(&host); err == nil {
			r.baseURL = u
			r.origins, err = a.resolveOrigins(ctx, &host)
			return err
		}
	}
	if d := a.config.DynamicBaseURL; d != nil && d.Fallback == "" {
		return Status(http.StatusInternalServerError, "Dynamic baseURL could not be resolved for this call. Pass WithRequest or WithHeader, or configure DynamicBaseURL.Fallback.")
	}
	if a.config.DynamicBaseURL != nil {
		u, err := a.base.Resolve(&http.Request{URL: &url.URL{}, Header: http.Header{}})
		if err != nil {
			return err
		}
		r.baseURL = u
	}
	var err error
	r.origins, err = a.resolveOrigins(ctx, nil)
	return err
}

// report logs an unexpected error and returns the response for it.
func (a *Auth) report(ctx context.Context, err error) *Response {
	if e, ok := errors.AsType[*Error](err); ok {
		a.handleError(ctx, err)
		res := e.response()
		mergeHeader(res.Header, e.Header)
		return res
	}
	a.handleError(ctx, err)
	if a.config.OnError.Propagate {
		panic(err)
	}
	return &Response{Status: http.StatusInternalServerError, Header: http.Header{}}
}

func (a *Auth) handleError(ctx context.Context, err error) {
	if a.config.OnError.Handle != nil {
		a.config.OnError.Handle(ctx, err)
		return
	}
	a.log.ErrorContext(ctx, "request failed", "error", err)
}

func routeName(s *Spec) string {
	if s.Path == "" {
		return "/:virtual"
	}
	return s.Path
}

// mergeHeader copies headers into dst. Cookies are added, the names in
// Access-Control-Expose-Headers are united, everything else is replaced.
func mergeHeader(dst, src http.Header) {
	for name, values := range src {
		switch http.CanonicalHeaderKey(name) {
		case "Set-Cookie":
			dst["Set-Cookie"] = append(slices.Clip(dst["Set-Cookie"]), values...)
		case "Access-Control-Expose-Headers":
			names := splitList(dst.Get(name))
			for _, n := range splitList(strings.Join(values, ",")) {
				if !slices.ContainsFunc(names, func(o string) bool { return strings.EqualFold(o, n) }) {
					names = append(names, n)
				}
			}
			dst.Set(name, strings.Join(names, ", "))
		default:
			dst[http.CanonicalHeaderKey(name)] = slices.Clone(values)
		}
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
