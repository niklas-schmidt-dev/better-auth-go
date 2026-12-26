package betterauth_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
)

func routeTo(name, method, path string) betterauth.AnyEndpoint {
	return betterauth.NewEndpoint(betterauth.Spec{Name: name, Methods: strings.Split(method, ","), Path: path},
		func(_ context.Context, r *betterauth.Request, _ *betterauth.None) (string, error) {
			out := name
			for _, p := range []string{"a", "b", "id"} {
				if v, ok := r.Params[p]; ok {
					out += " " + p + "=" + v
				}
			}
			return out, nil
		})
}

func TestRoutes(t *testing.T) {
	t.Parallel()
	add := pipeWith(func(reg *betterauth.Registry) {
		reg.Endpoint(
			routeTo("static", "GET", "/items/new"), routeTo("param", "GET", "/items/{id}"), routeTo("post", "POST,PUT", "/items/{id}"),
			routeTo("two", "GET", "/items/{a}/parts/{b}"), routeTo("backtrack", "GET", "/{a}/new/{b}"),
			routeTo("first", "GET", "/same"), routeTo("second", "GET", "/same"),
		)
	})
	strict := pipeNoUser.New(t, add)
	lenient := pipeNoUser.New(t, add, func(c *betterauth.Config) { c.Advanced.IgnoreTrailingSlash = true })
	root := pipeNoUser.New(t, add, func(c *betterauth.Config) { c.BasePath = "/" })
	for _, tc := range []struct {
		srv                *betterauthtest.Instance
		method, path, want string // want is empty for 404
	}{
		{strict, "GET", "/api/auth/ok", `{"ok":true}`},
		{strict, "GET", "/api/auth/items/new", "static"},
		{strict, "GET", "/api/auth/items/7", "param id=7"},
		{strict, "POST", "/api/auth/items/7", "post id=7"},
		{strict, "PUT", "/api/auth/items/new", "post id=new"},
		{strict, "GET", "/api/auth/items/7/parts/x", "two a=7 b=x"},
		{strict, "GET", "/api/auth/items/new/x", "backtrack a=items b=x"},
		{strict, "GET", "/api/auth/same", "first"},
		// Parameters stay encoded, so that they cannot hide a slash.
		{strict, "GET", "/api/auth/items/a%2Fb", "param id=a%2Fb"},
		{strict, "GET", "/api/auth/items/%C3%A4", "param id=%C3%A4"},
		{strict, "GET", "/api/auth/items/a:b@c;d=1", "param id=a:b@c;d=1"},
		// Browsers resolve dot segments, also encoded ones.
		{strict, "GET", "/api/auth/./ok", `{"ok":true}`},
		{strict, "GET", "/api/auth/x/../ok", `{"ok":true}`},
		{strict, "GET", "/api/auth/x/%2e%2e/ok", `{"ok":true}`},
		{strict, "GET", "/other/../api/auth/ok", `{"ok":true}`},

		{strict, "GET", "/api/auth", ""},
		{strict, "GET", "/api/auth/", ""},
		{strict, "GET", "/api/auth/ok/", ""},
		{strict, "GET", "/api/auth//ok", ""},
		{strict, "GET", "/api//auth/ok", ""},
		{strict, "GET", "/api/authx/ok", ""},
		{strict, "GET", "/x/api/auth/ok", ""},
		{strict, "GET", "/API/auth/ok", ""},
		{strict, "GET", "/api/auth/OK", ""},
		{strict, "GET", "/api/auth/%6fk", ""},
		{strict, "GET", "/api/auth/items/", ""},
		{strict, "GET", "/api/auth/items/7/", ""},
		{strict, "GET", "/api/auth/items/7/parts", ""},
		{strict, "POST", "/api/auth/ok", ""},
		{strict, "HEAD", "/api/auth/ok", ""},
		{strict, "OPTIONS", "/api/auth/ok", ""},

		{lenient, "GET", "/api/auth/ok/", `{"ok":true}`},
		{lenient, "GET", "/api/auth/items/7/", "param id=7"},
		{lenient, "GET", "/api/auth/items/", ""},
		{lenient, "GET", "/api/auth/ok//", ""},
		{lenient, "GET", "/api/auth/", ""},

		{root, "GET", "/ok", `{"ok":true}`},
		{root, "GET", "/items/7", "param id=7"},
		{root, "GET", "/", ""},
		{root, "GET", "/api/auth/ok", ""},
	} {
		r := tc.srv.Client().Do(t, tc.method, "http://localhost:3000"+tc.path, nil)
		switch {
		case tc.want == "" && (r.Status != 404 || len(r.Body) != 0):
			t.Errorf("%s %s: %d %s", tc.method, tc.path, r.Status, r.Body)
		case tc.want != "" && (r.Status != 200 || string(r.Body) != tc.want):
			t.Errorf("%s %s: %d %s, want %s", tc.method, tc.path, r.Status, r.Body, tc.want)
		}
	}
}

func TestDisabledPaths(t *testing.T) {
	t.Parallel()
	configure := func(c *betterauth.Config) { c.DisabledPaths = []string{"/ok", "/callback/{id}", "/callback/evil"} }
	srv := pipeNoUser.New(t, configure, pipeWith(func(reg *betterauth.Registry) {
		reg.Endpoint(routeTo("callback", "GET", "/cb/{id}"))
	}))
	lenient := pipeNoUser.New(t, configure, func(c *betterauth.Config) { c.Advanced.IgnoreTrailingSlash = true })
	for _, path := range []string{
		"/ok", "/ok/", "/ok//", "//ok", "/./ok", "/x/../ok", "/ok%2F", "/ok%2f", "/%6fk", "/%6Fk", "/ok%00", "/ok%09", "/ok%20", "/ok%252F", "/OK", "/ok;x", "/x/%2e%2e/ok",
	} {
		srv.Client().Get(t, path).Want(t, 404)
		lenient.Client().Get(t, path).Want(t, 404)
	}
	r := srv.Client().Get(t, "/ok").Want(t, 404)
	if string(r.Body) != "Not Found" {
		t.Errorf("body %q", r.Body)
	}
	srv.Client().Get(t, "/cb/x").Want(t, 200)
	// The application may still use it.
	if out, err := srv.API.OK.Call(t.Context(), betterauth.None{}); err != nil || !out.OK {
		t.Error(out, err)
	}
}

func TestServerOnlyEndpoints(t *testing.T) {
	t.Parallel()
	h := func(context.Context, *betterauth.Request, *betterauth.None) (string, error) { return "secret", nil }
	marked := betterauth.NewEndpoint(betterauth.Spec{Name: "marked", Methods: []string{"GET"}, Path: "/marked", ServerOnly: true}, h)
	virtual := betterauth.NewEndpoint(betterauth.Spec{Name: "virtual"}, h)
	srv := pipeNoUser.New(t, pipeWith(func(reg *betterauth.Registry) { reg.Endpoint(marked, virtual) }))
	for _, path := range []string{"/marked", "/virtual", "/"} {
		srv.Client().Get(t, path).Want(t, 404)
	}
	for _, e := range []*betterauth.Endpoint[betterauth.None, string]{marked, virtual} {
		if out, err := e.Call(t.Context(), betterauth.None{}); err != nil || out != "secret" {
			t.Error(out, err)
		}
		if e.Describe().Plugin != "test" {
			t.Error(e.Describe().Plugin)
		}
	}
}

func TestMountedInApplication(t *testing.T) {
	t.Parallel()
	srv := pipeNoUser.New(t)
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", srv.Auth)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("home")) })
	c := betterauthtest.NewClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Headers of outer middleware survive.
		http.SetCookie(w, &http.Cookie{Name: "outer", Value: "1"})
		w.Header().Set("Vary", "Accept")
		mux.ServeHTTP(w, r)
	}), srv.BaseURL, nil)
	r := c.Get(t, "/ok").Want(t, 200)
	if len(r.Cookies()) != 1 || r.Header.Get("Vary") != "Accept" {
		t.Error(r.Header)
	}
	if r := c.Get(t, betterauthtest.BaseURL+"/").Want(t, 200); string(r.Body) != "home" {
		t.Errorf("%s", r.Body)
	}
}

func TestEndpointConflicts(t *testing.T) {
	t.Parallel()
	plugin := func(id string, endpoints ...betterauth.AnyEndpoint) betterauth.Plugin {
		return &pipePlugin{id, func(reg *betterauth.Registry) { reg.Endpoint(endpoints...) }}
	}
	hidden := func(name, path string) betterauth.AnyEndpoint {
		return betterauth.NewEndpoint(betterauth.Spec{Name: name, Methods: []string{"GET"}, Path: path, ServerOnly: true},
			func(context.Context, *betterauth.Request, *betterauth.None) (string, error) { return "", nil })
	}
	const conflict, replaced = "several endpoints have the same route", "replaces an endpoint with a different route"
	for _, tc := range []struct {
		name     string
		plugins  []betterauth.Plugin
		conflict string // plugins named by the error, empty for none
		replaced bool
	}{
		{"none", nil, "", false},
		{"without endpoints", []betterauth.Plugin{plugin("a"), plugin("b")}, "", false},
		{"different paths", []betterauth.Plugin{plugin("a", routeTo("x", "GET", "/x")), plugin("b", routeTo("y", "GET", "/y"))}, "", false},
		{"different methods", []betterauth.Plugin{plugin("a", routeTo("x", "GET", "/x")), plugin("b", routeTo("y", "POST", "/x")), plugin("c", routeTo("z", "PUT", "/x"))}, "", false},
		{"same method", []betterauth.Plugin{plugin("a", routeTo("x", "GET", "/x")), plugin("b", routeTo("y", "GET", "/x"))}, `"[a b]"`, false},
		{"one method in common", []betterauth.Plugin{plugin("a", routeTo("x", "GET,POST", "/x")), plugin("b", routeTo("y", "POST", "/x")), plugin("c", routeTo("z", "PUT", "/x"))}, `"[a b]"`, false},
		{"within a plugin", []betterauth.Plugin{plugin("a", routeTo("x", "GET", "/x"), routeTo("y", "GET", "/x"))}, `[a]`, false},
		{"same plugin with other methods", []betterauth.Plugin{plugin("a", routeTo("x", "GET", "/x"), routeTo("y", "POST", "/x"))}, "", false},
		{"with the core", []betterauth.Plugin{plugin("a", routeTo("x", "GET", "/ok"))}, `"[core a]"`, false},
		{"replacing", []betterauth.Plugin{plugin("a", routeTo("x", "GET,POST", "/x")), plugin("b", routeTo("x", "POST,GET,GET", "/x"))}, "", false},
		{"replacing with fewer methods", []betterauth.Plugin{plugin("a", routeTo("x", "GET,POST", "/x")), plugin("b", routeTo("x", "GET", "/x"))}, "", false},
		{"replacing with another method", []betterauth.Plugin{plugin("a", routeTo("x", "GET", "/x")), plugin("b", routeTo("x", "POST", "/x"))}, "", true},
		{"replacing with another path", []betterauth.Plugin{plugin("a", routeTo("x", "GET", "/x")), plugin("b", routeTo("x", "GET", "/y"))}, "", true},
		{"replacing with a server-only endpoint", []betterauth.Plugin{plugin("a", routeTo("x", "GET", "/x")), plugin("b", hidden("x", "/x"))}, "", true},
		{"replacing one server-only endpoint by another", []betterauth.Plugin{plugin("a", hidden("x", "/x")), plugin("b", hidden("x", "/y"))}, "", false},
		{"server-only on the same path", []betterauth.Plugin{plugin("a", routeTo("x", "GET", "/x")), plugin("b", hidden("y", "/x"))}, "", false},
		{"replacement in conflict with a third", []betterauth.Plugin{plugin("a", routeTo("x", "GET", "/x")), plugin("b", routeTo("x", "GET", "/x")), plugin("c", routeTo("y", "GET", "/x"))}, `"[b c]"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var log pipeLog
			srv := pipeNoUser.New(t, func(c *betterauth.Config) { c.Logger, c.Plugins = log.logger(), tc.plugins })
			got := log.String()
			if strings.Contains(got, conflict) != (tc.conflict != "") || !strings.Contains(got, tc.conflict) {
				t.Errorf("conflict %q: %s", tc.conflict, got)
			}
			if strings.Contains(got, replaced) != tc.replaced {
				t.Error(got)
			}
			if tc.name == "replacing" {
				if e, ok := srv.Endpoint("x"); !ok || e.Describe().Plugin != "b" {
					t.Error("the later plugin does not win")
				}
				srv.Client().Get(t, "/x").Want(t, 200)
			}
		})
	}
}

func TestInvalidEndpoints(t *testing.T) {
	t.Parallel()
	type body struct {
		Name string `json:"name"`
	}
	h := func(context.Context, *betterauth.Request, *body) (string, error) { return "", nil }
	for want, spec := range map[string]betterauth.Spec{
		"Spec.Name is empty":                   {Methods: []string{"POST"}, Path: "/x"},
		"must start with a slash":              {Name: "x", Methods: []string{"POST"}, Path: "x"},
		"not contain two in a row":             {Name: "x", Methods: []string{"POST"}, Path: "/x//y"},
		"needs Spec.Methods":                   {Name: "x", Path: "/x"},
		"GET and HEAD requests have no body":   {Name: "x", Methods: []string{"GET"}, Path: "/x"},
		"already belongs to another server; c": {Name: "x", Methods: []string{"POST"}, Path: "/x"},
	} {
		e := betterauth.NewEndpoint(spec, h)
		cfg := func(*testing.T) betterauth.Config {
			return betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{
				&pipePlugin{"test", func(reg *betterauth.Registry) { reg.Endpoint(e) }},
			}}
		}
		_, err := betterauth.New(t.Context(), cfg(t))
		if strings.Contains(want, "another server") {
			if err != nil {
				t.Error(err)
			}
			_, err = betterauth.New(t.Context(), cfg(t))
		}
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "plugin test") {
			t.Errorf("%s: %v", want, err)
		}
	}
}

func TestRoutePath(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, path, base, want string }{
		{"base path", "/api/auth/sign-in", "http://localhost:3000/api/auth", "/sign-in"},
		{"base path with trailing slash", "/api/auth/sign-in", "http://localhost:3000/api/auth/", "/sign-in"},
		{"the base path itself", "/api/auth", "http://localhost:3000/api/auth", "/"},
		{"root", "/sign-in/", "http://localhost:3000", "/sign-in"},
		{"only a string prefix", "/api/authevil/x", "http://localhost:3000/api/auth", "/api/authevil/x"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := betterauth.RoutePath(c.path, c.base); got != c.want {
				t.Errorf("the path of %s below %s is %q, want %q", c.path, c.base, got, c.want)
			}
		})
	}
}
