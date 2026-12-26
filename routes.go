package betterauth

import (
	"bytes"
	"cmp"
	"io"
	"maps"
	"mime/multipart"
	"net/url"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// routes finds endpoints by method and path. Unlike http.ServeMux it neither
// redirects nor answers 405 nor decodes the path, since clients expect 404 for
// all of these.
type routes struct {
	static map[routeKey]*route // without parameters
	root   routeNode
}

type routeKey struct{ method, path string }

// routeNode is a position in the tree of path segments. A literal segment wins
// over a parameter, as long as the rest of the path matches too.
type routeNode struct {
	static map[string]*routeNode
	param  *routeNode
	leaves map[string]*route // by method
}

type route struct {
	endpoint AnyEndpoint
	names    []string // of the parameters
	slash    bool     // the path ends with a slash
}

// newRoutes builds the table. Of several endpoints with one route the first one
// wins.
func newRoutes(endpoints []AnyEndpoint) routes {
	rt := routes{static: map[routeKey]*route{}}
	for _, e := range endpoints {
		s := e.spec()
		if !routable(s) {
			continue
		}
		leaf := &route{endpoint: e, slash: strings.HasSuffix(s.Path, "/")}
		node := &rt.root
		for _, segment := range splitPath(s.Path) {
			if name, ok := parameterName(segment); ok {
				leaf.names = append(leaf.names, name)
				if node.param == nil {
					node.param = &routeNode{}
				}
				node = node.param
				continue
			}
			next := node.static[segment]
			if next == nil {
				next = &routeNode{}
				if node.static == nil {
					node.static = map[string]*routeNode{}
				}
				node.static[segment] = next
			}
			node = next
		}
		for _, method := range s.Methods {
			if node.leaves[method] != nil {
				continue
			}
			if node.leaves == nil {
				node.leaves = map[string]*route{}
			}
			node.leaves[method] = leaf
			if len(leaf.names) == 0 {
				rt.static[routeKey{method, strings.TrimSuffix(s.Path, "/")}] = leaf
			}
		}
	}
	return rt
}

func routable(s *Spec) bool { return s.Path != "" && !s.ServerOnly }

func parameterName(segment string) (string, bool) {
	name, ok := strings.CutPrefix(segment, "{")
	return strings.TrimSuffix(name, "}"), ok
}

func splitPath(path string) []string {
	path = strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/")
	if path == "" {
		return nil
	}
	return strings.Split(path, "/")
}

// find returns the endpoint for a path and its parameters, which stay
// percent-encoded. A trailing slash has to be the same as in the route unless
// ignoreSlash is set.
func (rt *routes) find(method, path string, ignoreSlash bool) (AnyEndpoint, map[string]string) {
	var values []string
	leaf := rt.static[routeKey{method, strings.TrimSuffix(path, "/")}]
	if leaf == nil {
		leaf, values = rt.root.find(method, splitPath(path), nil)
	}
	if leaf == nil || !ignoreSlash && leaf.slash != strings.HasSuffix(path, "/") {
		return nil, nil
	}
	if len(values) == 0 {
		return leaf.endpoint, nil
	}
	params := make(map[string]string, len(values))
	for i, name := range leaf.names {
		params[name] = values[i]
	}
	return leaf.endpoint, params
}

func (n *routeNode) find(method string, segments, values []string) (*route, []string) {
	if len(segments) == 0 {
		return n.leaves[method], values
	}
	if next := n.static[segments[0]]; next != nil {
		if leaf, found := next.find(method, segments[1:], values); leaf != nil {
			return leaf, found
		}
	}
	if n.param != nil && segments[0] != "" {
		return n.param.find(method, segments[1:], append(slices.Clip(values), segments[0]))
	}
	return nil, nil
}

// requestPath returns the path of a request the way browsers and the JavaScript
// server see it: percent-encoded and without dot segments.
func requestPath(u *url.URL) string {
	path := u.EscapedPath()
	for i := range len(path) {
		switch c := path[i]; {
		case c == '/' && i+1 < len(path) && (path[i+1] == '.' || path[i+1] == '%'),
			c <= ' ', c >= 0x7f, strings.IndexByte("\"<>\\^`{|}", c) >= 0:
			if normal, err := netx.ParseURL("http://localhost" + path); err == nil {
				return normal.Path
			}
			return path
		}
	}
	if path == "" {
		return "/"
	}
	return path
}

// basePath returns the path of a base URL without a trailing slash.
func basePath(baseURL string) string {
	_, rest, _ := strings.Cut(baseURL, "://")
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return ""
	}
	if end := strings.IndexAny(rest, "?#"); end >= 0 {
		rest = rest[:max(i, end)]
	}
	return strings.TrimRight(rest[i:], "/")
}

// routePath returns path below base without trailing slashes, for comparing it
// with configured paths. It is "/" for the base path itself.
func routePath(path, base string) string {
	path = strings.TrimRight(path, "/")
	if rest, ok := strings.CutPrefix(path, base); ok && (rest == "" || rest[0] == '/') {
		path = rest
	}
	return cmp.Or(path, "/")
}

// fits reports whether an endpoint can take the place of prev: it has the same
// path and no methods that prev lacks. Serving fewer is fine.
func fits(prev, next *Spec) bool {
	if !routable(prev) || !routable(next) {
		return routable(prev) == routable(next)
	}
	return prev.Path == next.Path && !slices.ContainsFunc(next.Methods, func(m string) bool { return !slices.Contains(prev.Methods, m) })
}

// warnConflicts logs endpoints that are out of reach, because an earlier one has
// the same route.
func (a *Auth) warnConflicts() {
	owners := map[string][]string{}
	for _, e := range a.orderedEndpoints() {
		s := e.spec()
		if !routable(s) {
			continue
		}
		for _, m := range slices.Compact(slices.Sorted(slices.Values(s.Methods))) {
			owners[m+" "+s.Path] = append(owners[m+" "+s.Path], cmp.Or(e.Plugin(), "core"))
		}
	}
	for _, route := range slices.Sorted(maps.Keys(owners)) {
		if plugins := owners[route]; len(plugins) > 1 {
			a.log.Error("several endpoints have the same route and only the first one is served; use one of the plugins, or give them different paths",
				"route", route, "plugins", slices.Compact(plugins))
		}
	}
}

// parseMultipart returns the fields of a form. Files are left out, since no
// endpoint takes any.
func parseMultipart(raw []byte, boundary string) (map[string]any, error) {
	form := map[string]any{}
	mr := multipart.NewReader(bytes.NewReader(raw), boundary)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			return form, nil
		}
		if err != nil {
			return nil, err
		}
		if part.FileName() != "" {
			continue
		}
		value, err := io.ReadAll(part)
		if err != nil {
			return nil, err
		}
		form[part.FormName()] = string(value)
	}
}
