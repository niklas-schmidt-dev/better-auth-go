package betterauth

import (
	"bytes"
	"io"
	"mime/multipart"
	"slices"
	"strings"
)

// routes finds endpoints by method and path. Unlike http.ServeMux it neither
// redirects nor answers 405, since clients expect 404 for both.
type routes struct {
	static map[string]AnyEndpoint // "GET /ok"
	params []paramRoute
}

type paramRoute struct {
	method   string
	segments []string // "{name}" matches one segment
	endpoint AnyEndpoint
}

func newRoutes(endpoints map[string]AnyEndpoint) routes {
	rt := routes{static: map[string]AnyEndpoint{}}
	names := make([]string, 0, len(endpoints))
	for name := range endpoints {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		e := endpoints[name]
		s := e.spec()
		if s.Path == "" || s.ServerOnly {
			continue
		}
		for _, method := range s.Methods {
			if strings.Contains(s.Path, "{") {
				rt.params = append(rt.params, paramRoute{method, strings.Split(s.Path, "/"), e})
				continue
			}
			rt.static[method+" "+s.Path] = e
		}
	}
	return rt
}

func (rt *routes) find(method, path string) (AnyEndpoint, map[string]string) {
	if e, ok := rt.static[method+" "+path]; ok {
		return e, nil
	}
	segments := strings.Split(path, "/")
	for _, p := range rt.params {
		if p.method != method || len(p.segments) != len(segments) {
			continue
		}
		if params, ok := p.match(segments); ok {
			return p.endpoint, params
		}
	}
	return nil, nil
}

func (p *paramRoute) match(segments []string) (map[string]string, bool) {
	params := map[string]string{}
	for i, want := range p.segments {
		if name, ok := strings.CutPrefix(want, "{"); ok {
			if segments[i] == "" {
				return nil, false
			}
			params[strings.TrimSuffix(name, "}")] = segments[i]
		} else if want != segments[i] {
			return nil, false
		}
	}
	return params, true
}

func sameRoute(a, b *Spec) bool {
	return a.Path == b.Path && a.ServerOnly == b.ServerOnly && slices.Equal(slices.Sorted(slices.Values(a.Methods)), slices.Sorted(slices.Values(b.Methods)))
}

// warnConflicts logs plugins whose endpoints share a route.
func (a *Auth) warnConflicts() {
	owners := map[string][]string{}
	for _, e := range a.Endpoints() {
		s := e.spec()
		if s.Path == "" || s.ServerOnly || e.Plugin() == "" {
			continue
		}
		for _, m := range s.Methods {
			owners[m+" "+s.Path] = append(owners[m+" "+s.Path], e.Plugin())
		}
	}
	for route, plugins := range owners {
		if len(plugins) > 1 {
			a.log.Error("several plugins use the same route", "route", route, "plugins", plugins)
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
