package betterauth_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
)

// pipePlugin is a plugin made of a function.
type pipePlugin struct {
	id       string
	register func(reg *betterauth.Registry)
}

func (p *pipePlugin) ID() string { return p.id }

func (p *pipePlugin) Register(reg *betterauth.Registry) error {
	if p.register != nil {
		p.register(reg)
	}
	return nil
}

// pipeWith adds a plugin with the id "test".
func pipeWith(register func(reg *betterauth.Registry)) func(*betterauth.Config) {
	return func(c *betterauth.Config) { c.Plugins = append(c.Plugins, &pipePlugin{"test", register}) }
}

var pipeNoUser = betterauthtest.Options{Database: "memory", DisableTestUser: true}

type pipeResult map[string]any

// pipeEndpoint returns GET path with a handler that needs only the request.
func pipeEndpoint(path string, h func(ctx context.Context, r *betterauth.Request) (any, error)) *betterauth.Endpoint[betterauth.None, any] {
	return betterauth.NewEndpoint(betterauth.Spec{Name: strings.Trim(path, "/"), Methods: []string{"GET", "POST"}, Path: path},
		func(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (any, error) { return h(ctx, r) })
}

func pipeCookie(name, value string) cookie.Cookie {
	return cookie.Cookie{Name: name, Value: value, Attributes: cookie.Attributes{Path: "/"}}
}

func TestBeforeHookChangesRequest(t *testing.T) {
	t.Parallel()
	type input struct {
		Name string   `json:"name" check:"optional"`
		Tags []string `json:"tags" check:"optional"`
		Q    string   `query:"q" check:"optional"`
		ID   string   `path:"id"`
	}
	echo := betterauth.NewEndpoint(betterauth.Spec{Name: "echo", Methods: []string{"POST"}, Path: "/echo/{id}"},
		func(_ context.Context, r *betterauth.Request, in *input) (pipeResult, error) {
			return pipeResult{
				"name": in.Name, "tags": in.Tags, "q": in.Q, "id": in.ID, "path": r.Path,
				"header": r.Header.Get("X-Hook"), "cookie": r.Cookie("a"), "http": r.HTTP.Header.Get("X-Hook"),
			}, nil
		})
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
			if r.Path != "/echo/{id}" {
				t.Errorf("path %q", r.Path)
			}
			body := r.Body()
			if body == nil {
				body = map[string]any{}
			}
			body["name"], body["tags"] = "hook", []any{"x"}
			r.SetBody(body)
			r.Query.Set("q", "hook")
			r.Params["id"] = r.Params["id"] + "!"
			r.SetRequestCookie("a", "b c")
			r.Header.Set("X-Hook", "yes")
			return nil
		}
	}, pipeWith(func(reg *betterauth.Registry) { reg.Endpoint(echo) }))

	want := pipeResult{"name": "hook", "tags": []any{"x"}, "q": "hook", "id": "1!", "path": "/echo/{id}", "header": "yes", "cookie": "b c", "http": ""}
	for _, body := range []any{nil, map[string]any{"name": "client", "tags": []string{"a", "b"}}} {
		got := srv.Client().Post(t, "/echo/1?q=client", body).Want(t, 200).Decode[pipeResult](t)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("got %v, want %v", got, want)
		}
	}
}

func TestBeforeHookAnswers(t *testing.T) {
	t.Parallel()
	var after int
	reached := pipeEndpoint("/guarded", func(context.Context, *betterauth.Request) (any, error) { return pipeResult{"handler": true}, nil })
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
			r.ResponseHeader().Set("X-Before", "yes")
			if err := r.SetCookie(pipeCookie("from_before", "1")); err != nil {
				return err
			}
			switch r.Query.Get("mode") {
			case "value":
				r.Respond(pipeResult{"before": true})
			case "response":
				r.Respond(&betterauth.Response{Status: 202, Header: http.Header{"Content-Type": {"text/x"}}, Body: []byte("raw")})
			}
			return nil
		}
		c.Hooks.After = func(context.Context, *betterauth.Request) error { after++; return nil }
	}, pipeWith(func(reg *betterauth.Registry) { reg.Endpoint(reached) }))

	r := srv.Client().Get(t, "/guarded?mode=value").Want(t, 200)
	if string(r.Body) != `{"before":true}` || r.Header.Get("X-Before") != "yes" || len(r.Cookies()) != 1 || after != 0 {
		t.Errorf("%s %v, after hooks ran %d times", r.Body, r.Header, after)
	}
	r = srv.Client().Get(t, "/guarded?mode=response").Want(t, 202)
	if string(r.Body) != "raw" || r.Header.Get("Content-Type") != "text/x" || r.Header.Get("X-Before") != "yes" || after != 0 {
		t.Errorf("%s %v", r.Body, r.Header)
	}
	// Without an answer the endpoint runs and the headers stay.
	r = srv.Client().Get(t, "/guarded").Want(t, 200)
	if string(r.Body) != `{"handler":true}` || r.Header.Get("X-Before") != "yes" || len(r.Cookies()) != 1 || after != 1 {
		t.Errorf("%s %v", r.Body, r.Header)
	}
}

func TestHandlerWinsOverBeforeHook(t *testing.T) {
	t.Parallel()
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
			r.ResponseHeader().Set("X-Before", "yes")
			r.ResponseHeader().Set("X-Shared", "hook")
			return errors.Join(r.SetCookie(pipeCookie("from_before", "1")), r.SetCookie(pipeCookie("shared", "hook")))
		}
	}, pipeWith(func(reg *betterauth.Registry) {
		reg.Endpoint(pipeEndpoint("/overlap", func(_ context.Context, r *betterauth.Request) (any, error) {
			r.ResponseHeader().Set("X-Shared", "handler")
			return nil, r.SetCookie(pipeCookie("shared", "handler"))
		}))
	}))
	c := srv.Client()
	r := c.Get(t, "/overlap").Want(t, 200)
	if r.Header.Get("X-Before") != "yes" || r.Header.Get("X-Shared") != "handler" || c.Cookie("shared") != "handler" || c.Cookie("from_before") != "1" {
		t.Error(r.Header)
	}
}

// A before hook that refuses a request leaves nothing of the preparations
// behind.
func TestBeforeHookRefuses(t *testing.T) {
	t.Parallel()
	var reported betterauthtest.Recorder[error]
	denied := betterauth.NewError("DENIED", "no").WithStatus(http.StatusForbidden).WithHeader("X-Reason", "policy")
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.OnError.Handle = func(ctx context.Context, err error) { _ = reported.Record(ctx, err) }
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error { return r.SetCookie(pipeCookie("first", "1")) }
		c.Hooks.After = func(context.Context, *betterauth.Request) error { t.Error("after hook ran"); return nil }
	}, pipeWith(func(reg *betterauth.Registry) {
		reg.Before(betterauth.Always, func(_ context.Context, r *betterauth.Request) error {
			if err := r.SetCookie(pipeCookie("second", "2")); err != nil {
				return err
			}
			switch r.Query.Get("mode") {
			case "redirect":
				return betterauth.Redirect("/login")
			case "crash":
				return errors.New("secret detail")
			}
			return denied
		})
	}))
	r := srv.Client().Get(t, "/ok").WantError(t, 403, denied)
	if r.Header.Get("X-Reason") != "policy" || len(r.Cookies()) != 0 {
		t.Error(r.Header)
	}
	r = srv.Client().Get(t, "/ok?mode=redirect").Want(t, 302)
	if got := r.Cookies(); r.Location() != "/login" || len(got) != 1 || got[0].Name != "second" {
		t.Error(r.Header)
	}
	r = srv.Client().Get(t, "/ok?mode=crash").Want(t, 500)
	if len(r.Body) != 0 || len(r.Cookies()) != 0 {
		t.Errorf("%s %v", r.Body, r.Header)
	}
	if got := reported.All(); len(got) != 2 || !errors.Is(got[0], denied) || got[1].Error() != "secret detail" {
		t.Errorf("reported %v", got)
	}
}

func TestAfterHook(t *testing.T) {
	t.Parallel()
	teapot := betterauth.NewError("TEAPOT", "short and stout").WithStatus(http.StatusTeapot)
	late := betterauth.NewError("LATE", "from after hook").WithStatus(http.StatusConflict)
	endpoints := []betterauth.AnyEndpoint{
		pipeEndpoint("/value", func(_ context.Context, r *betterauth.Request) (any, error) {
			return pipeResult{"n": 1}, r.SetCookie(pipeCookie("handler", "1"))
		}),
		pipeEndpoint("/created", func(_ context.Context, r *betterauth.Request) (any, error) {
			r.SetStatus(http.StatusCreated)
			return pipeResult{"n": 1}, nil
		}),
		pipeEndpoint("/raw", func(context.Context, *betterauth.Request) (any, error) {
			return betterauth.HTML(203, "<p>"), nil
		}),
		pipeEndpoint("/refused", func(_ context.Context, r *betterauth.Request) (any, error) {
			return nil, errors.Join(r.SetCookie(pipeCookie("handler", "1")), teapot.WithHeader("X-Tea", "green"))
		}),
		pipeEndpoint("/moved", func(_ context.Context, r *betterauth.Request) (any, error) {
			if err := r.SetCookie(pipeCookie("handler", "1")); err != nil {
				return nil, err
			}
			return nil, betterauth.Redirect("/a")
		}),
		pipeEndpoint("/crash", func(context.Context, *betterauth.Request) (any, error) { return nil, errors.New("bug") }),
	}
	const base = "handler=1"
	for _, tc := range []struct {
		name, path string
		hook       betterauth.HookFunc
		status     int
		body       string
		cookies    string
		header     map[string]string
	}{
		{"sees and replaces the result", "/value", func(_ context.Context, r *betterauth.Request) error {
			r.SetResult(pipeResult{"was": r.Result().(pipeResult)["n"]})
			return nil
		}, 200, `{"was":1}`, base, nil},
		{"adds headers and cookies", "/value", func(_ context.Context, r *betterauth.Request) error {
			r.ResponseHeader().Set("X-After", "yes")
			return r.SetCookie(pipeCookie("after", "2"))
		}, 200, `{"n":1}`, base + " after=2", map[string]string{"X-After": "yes", "Content-Type": "application/json"}},
		{"sees cookies of the handler", "/value", func(_ context.Context, r *betterauth.Request) error {
			r.SetResult(cookie.Pending(r.ResponseHeader(), "handler"))
			return nil
		}, 200, "true", base, nil},
		{"replaces a value with text", "/value", func(_ context.Context, r *betterauth.Request) error {
			r.SetResult("plain")
			return nil
		}, 200, "plain", base, map[string]string{"Content-Type": "text/plain"}},
		{"fails", "/value", func(_ context.Context, r *betterauth.Request) error {
			return errors.Join(r.SetCookie(pipeCookie("after", "2")), late.WithHeader("X-Late", "1"))
		}, 409, `{"code":"LATE","message":"from after hook"}`, base + " after=2", map[string]string{"X-Late": "1"}},
		{"redirects", "/value", func(context.Context, *betterauth.Request) error { return betterauth.Redirect("/b") },
			302, "", base, map[string]string{"Location": "/b"}},
		{"crashes", "/value", func(context.Context, *betterauth.Request) error { return errors.New("bug") }, 500, "", "", nil},
		{"keeps the status", "/created", nil, 201, `{"n":1}`, "", nil},
		{"an error replaces the status of a success", "/created", func(context.Context, *betterauth.Request) error { return late },
			409, `{"code":"LATE","message":"from after hook"}`, "", nil},
		{"runs for whole responses", "/raw", func(_ context.Context, r *betterauth.Request) error {
			r.ResponseHeader().Set("X-After", fmt.Sprint(r.Result().(*betterauth.Response).Status))
			return nil
		}, 203, "<p>", "", map[string]string{"X-After": "203", "Content-Type": "text/html"}},

		{"sees an error", "/refused", func(_ context.Context, r *betterauth.Request) error {
			if !errors.Is(r.Err(), teapot) || r.Result() != nil || r.ResponseHeader().Get("X-Tea") != "green" {
				return errors.New("wrong outcome")
			}
			return nil
		}, 418, `{"code":"TEAPOT","message":"short and stout"}`, base, map[string]string{"X-Tea": "green"}},
		{"replaces an error but not its status", "/refused", func(context.Context, *betterauth.Request) error { return late },
			418, `{"code":"LATE","message":"from after hook"}`, base, nil},
		{"turns an error into a result", "/refused", func(_ context.Context, r *betterauth.Request) error {
			r.SetResult(pipeResult{"ok": true})
			return nil
		}, 418, `{"ok":true}`, base, nil},
		{"turns an error into a success", "/refused", func(_ context.Context, r *betterauth.Request) error {
			r.SetResult(pipeResult{"ok": true})
			r.SetStatus(http.StatusOK)
			return nil
		}, 200, `{"ok":true}`, base, nil},
		{"changes a redirect", "/moved", func(_ context.Context, r *betterauth.Request) error {
			h := r.ResponseHeader()
			h.Set("Location", h.Get("Location")+"?x=1")
			return nil
		}, 302, "", base, map[string]string{"Location": "/a?x=1", "Content-Type": "application/json"}},
		{"does not run after a crash", "/crash", func(context.Context, *betterauth.Request) error {
			t.Error("after hook ran")
			return nil
		}, 500, "", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := pipeNoUser.New(t, func(c *betterauth.Config) { c.Hooks.After = tc.hook },
				pipeWith(func(reg *betterauth.Registry) { reg.Endpoint(endpointsCopy(endpoints)...) }))
			r := srv.Client().Get(t, tc.path).Want(t, tc.status)
			if string(r.Body) != tc.body {
				t.Errorf("body %s, want %s", r.Body, tc.body)
			}
			var cookies []string
			for _, c := range r.Cookies() {
				cookies = append(cookies, c.Name+"="+c.Value)
			}
			if got := strings.Join(cookies, " "); got != tc.cookies {
				t.Errorf("cookies %q, want %q", got, tc.cookies)
			}
			for name, want := range tc.header {
				if got := r.Header.Get(name); got != want {
					t.Errorf("%s: %q, want %q", name, got, want)
				}
			}
		})
	}
}

// endpointsCopy returns endpoints that belong to no server yet.
func endpointsCopy(in []betterauth.AnyEndpoint) []betterauth.AnyEndpoint {
	out := make([]betterauth.AnyEndpoint, len(in))
	for i, e := range in {
		c := *e.(*betterauth.Endpoint[betterauth.None, any])
		out[i] = &c
	}
	return out
}

func TestHookOrder(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var order []string
	note := func(name string) betterauth.HookFunc {
		return func(_ context.Context, r *betterauth.Request) error {
			mu.Lock()
			defer mu.Unlock()
			order = append(order, name)
			if strings.HasPrefix(name, "after") {
				r.SetResult(pipeResult{"last": name})
			}
			return nil
		}
	}
	plugin := func(id string) betterauth.Plugin {
		return &pipePlugin{id, func(reg *betterauth.Registry) {
			reg.Wrap(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_ = note("request "+id)(r.Context(), nil)
					r = r.Clone(r.Context())
					r.Header.Add("X-Seen", id)
					w.Header().Add("X-Response", id+":"+strings.Join(r.Header["X-Seen"], ","))
					next.ServeHTTP(w, r)
					_ = note("response "+id)(r.Context(), nil)
				})
			})
			reg.Middleware(betterauth.Paths("/**"), betterauth.Middleware(note("middleware "+id)))
			reg.Before(betterauth.Paths("/ok"), note("before "+id))
			reg.Before(betterauth.Paths("/other"), note("wrong path"))
			reg.After(betterauth.Always, note("after "+id))
			reg.Gate(betterauth.Always, note("after gate "+id))
			// Only one may match.
			reg.AfterAll(func(*betterauth.Request) bool { return id == "a" }, note("after all "+id))
		}}
	}
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{plugin("a"), plugin("b")}
		c.Hooks = betterauth.EndpointHooks{Before: note("before user"), After: note("after user")}
	})
	r := srv.Client().Get(t, "/ok").Want(t, 200)
	want := []string{
		"request a", "request b", "middleware a", "middleware b", "before user", "before a", "before b",
		"after user", "after gate a", "after gate b", "after a", "after b", "after all a", "response b", "response a",
	}
	if !slices.Equal(order, want) {
		t.Errorf("order %q", order)
	}
	if string(r.Body) != `{"last":"after all a"}` || !slices.Equal(r.Header["X-Response"], []string{"a:a", "b:a,b"}) {
		t.Errorf("%s %v", r.Body, r.Header)
	}

	// Calls from Go skip what belongs to HTTP.
	order = nil
	if _, err := srv.API.OK.Call(t.Context(), betterauth.None{}); !errors.As(err, new(*betterauth.ReplacedError)) {
		t.Fatal(err)
	}
	want = []string{"before user", "before a", "before b", "after user", "after gate a", "after gate b", "after a", "after b", "after all a"}
	if !slices.Equal(order, want) {
		t.Errorf("order %q", order)
	}
}

func TestAfterAll(t *testing.T) {
	t.Parallel()
	refused := betterauth.NewError("REFUSED", "Refused").WithStatus(http.StatusForbidden)
	seen := ""
	srv := pipeNoUser.New(t, pipeWith(func(reg *betterauth.Registry) {
		handler := func(context.Context, *betterauth.Request) (any, error) { return pipeResult{"from": "endpoint"}, nil }
		for _, path := range []string{"/one", "/two", "/replaced", "/refused"} {
			reg.Endpoint(pipeEndpoint(path, func(ctx context.Context, r *betterauth.Request) (any, error) {
				_ = r.SetCookie(pipeCookie("endpoint", "1"))
				return handler(ctx, r)
			}))
		}
		done := func(r *betterauth.Request) bool { return r.Value("done") != nil }
		reg.After(betterauth.Always, func(_ context.Context, r *betterauth.Request) error { r.SetValue("done", true); return nil })
		// The match is about what the after hooks have left.
		reg.AfterAll(func(r *betterauth.Request) bool { return r.Path != "/ok" && done(r) }, func(_ context.Context, r *betterauth.Request) error {
			seen = r.Path
			switch r.Path {
			case "/replaced":
				r.SetResult(pipeResult{"from": "last"})
			case "/refused":
				return refused
			}
			return nil
		})
		reg.AfterAll(betterauth.Paths("/two"), func(context.Context, *betterauth.Request) error {
			t.Error("one of two hooks has run")
			return nil
		})
	}))
	c := srv.Client()
	if r := c.Get(t, "/one").Want(t, 200); string(r.Body) != `{"from":"endpoint"}` || seen != "/one" {
		t.Errorf("reply %s, seen %q", r.Body, seen)
	}
	if r := c.Get(t, "/replaced").Want(t, 200); string(r.Body) != `{"from":"last"}` {
		t.Errorf("reply %s", r.Body)
	}
	c.Get(t, "/refused").WantError(t, 403, refused)
	seen = ""
	if r := c.Get(t, "/two").Want(t, 500); r.Message() != "Several plugins want to complete this request." || seen != "" || r.Header.Get("Set-Cookie") != "" {
		t.Errorf("reply %s, seen %q, header %v", r.Body, seen, r.Header)
	}
}

// TestPendingUser takes a sign-in back before other plugins learn about it.
func TestPendingUser(t *testing.T) {
	t.Parallel()
	var seen []string
	look := func(_ context.Context, r *betterauth.Request) error {
		if s := r.NewSession(); s != nil {
			seen = append(seen, "session of "+s.User.Name)
		} else if id := r.PendingUser(); id != "" {
			seen = append(seen, "waiting: "+id)
		}
		return nil
	}
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Hooks.After = look
		c.Plugins = []betterauth.Plugin{
			&pipePlugin{"early", func(reg *betterauth.Registry) { reg.After(betterauth.Always, look) }},
			&pipePlugin{"gate", func(reg *betterauth.Registry) {
				reg.Gate(betterauth.Paths("/sign-in/email"), func(_ context.Context, r *betterauth.Request) error { return r.SuspendSession() })
			}},
		}
	})
	user, err := srv.Users.ByEmail(t.Context(), betterauthtest.TestUser().Email)
	if err != nil {
		t.Fatal(err)
	}
	seen = nil
	c := srv.Client()
	r := c.Post(t, "/sign-in/email", signInBody(user.Email, betterauthtest.TestUser().Password)).Want(t, 200)
	if want := []string{"session of " + user.Name, "waiting: " + user.ID}; !slices.Equal(seen, want) || oauthSignedIn(r) || passwordSignedIn(t, c) {
		t.Errorf("seen %q, header %v", seen, r.Header)
	}
}

func TestWrapAnswers(t *testing.T) {
	t.Parallel()
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{
			&pipePlugin{"a", func(reg *betterauth.Registry) {
				reg.Wrap(func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						state, ok := betterauth.RequestFrom(r.Context())
						if !ok || state.Endpoint().Name != "" || state.BaseURL() != "http://localhost:3000/api/auth" {
							t.Error("no request state")
						}
						switch state.Path {
						case "/blocked":
							(&betterauth.Response{Status: 403, Body: []byte("Blocked by a")}).ServeHTTP(w, r)
						case "/refused":
							reg.Auth().ServeError(w, r, betterauth.ErrInvalidToken.WithStatus(401))
						case "/lost":
							next.ServeHTTP(w, r.WithContext(t.Context()))
						default:
							w.Header().Set("X-Response", "yes")
							next.ServeHTTP(w, r)
						}
					})
				})
			}},
			&pipePlugin{"b", func(reg *betterauth.Registry) {
				reg.Wrap(func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if strings.HasSuffix(r.URL.Path, "/blocked") {
							t.Error("the chain went on")
						}
						next.ServeHTTP(w, r)
					})
				})
			}},
		}
	})
	srv.Client().Get(t, "/lost").Want(t, 500)
	r := srv.Client().Get(t, "/blocked/").Want(t, 403)
	if string(r.Body) != "Blocked by a" || r.Header.Get("X-Response") != "" {
		t.Errorf("%s %v", r.Body, r.Header)
	}
	srv.Client().Get(t, "/refused").WantError(t, 401, betterauth.ErrInvalidToken)
	if r := srv.Client().Get(t, "/ok").Want(t, 200); r.Header.Get("X-Response") != "yes" {
		t.Error(r.Header)
	}
	if r := srv.Client().Get(t, "/nope").Want(t, 404); r.Header.Get("X-Response") != "yes" {
		t.Error(r.Header)
	}
}

func TestMiddleware(t *testing.T) {
	t.Parallel()
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
			if r.Path == "/files/{id}" && r.Query.Get("token") != "t" {
				t.Error("a hook ran before the middleware")
			}
			return nil
		}
	}, pipeWith(func(reg *betterauth.Registry) {
		reg.Endpoint(betterauth.NewEndpoint(betterauth.Spec{Name: "file", Methods: []string{"GET"}, Path: "/files/{id}"},
			func(_ context.Context, r *betterauth.Request, _ *betterauth.None) (string, error) {
				return r.Params["id"], nil
			}))
		reg.Middleware(betterauth.Paths("/files/*"), func(_ context.Context, r *betterauth.Request) error {
			if r.Path != "/files/1" || r.Endpoint().Name != "file" {
				t.Error(r.Path, r.Endpoint())
			}
			switch r.Query.Get("token") {
			case "t":
				return nil
			case "old":
				return betterauth.Redirect("/refresh")
			}
			return betterauth.ErrInvalidToken.WithStatus(401)
		})
	}))
	srv.Client().Get(t, "/files/1").WantError(t, 401, betterauth.ErrInvalidToken)
	if r := srv.Client().Get(t, "/files/1?token=old").Want(t, 302); r.Location() != "/refresh" {
		t.Error(r.Header)
	}
	if r := srv.Client().Get(t, "/files/1?token=t").Want(t, 200); string(r.Body) != "1" {
		t.Errorf("%s", r.Body)
	}
	srv.Client().Get(t, "/ok").Want(t, 200)
}

func TestExposedHeaders(t *testing.T) {
	t.Parallel()
	challenge := betterauth.StatusError(401, "no token").
		WithHeader("WWW-Authenticate", "Bearer").WithHeader("Access-Control-Expose-Headers", "WWW-Authenticate, x-request-id")
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error { r.ExposeHeaders("X-Request-Id"); return nil }
	}, pipeWith(func(reg *betterauth.Registry) {
		reg.Endpoint(pipeEndpoint("/protected", func(_ context.Context, r *betterauth.Request) (any, error) {
			r.ExposeHeaders("Set-Auth-Token")
			return nil, challenge
		}))
	}))
	r := srv.Client().Get(t, "/protected").Want(t, 401)
	if got := r.Header.Get("Access-Control-Expose-Headers"); got != "X-Request-Id, Set-Auth-Token, WWW-Authenticate" {
		t.Errorf("exposed %q", got)
	}
	if r.Header.Get("WWW-Authenticate") != "Bearer" || string(r.Body) != `{"message":"no token"}` {
		t.Errorf("%s %v", r.Body, r.Header)
	}
}

func TestResponseCookie(t *testing.T) {
	srv := pipeNoUser.New(t, pipeWith(func(reg *betterauth.Registry) {
		reg.Endpoint(pipeEndpoint("/cookies", func(_ context.Context, r *betterauth.Request) (any, error) {
			errs := []error{
				r.SetCookie(cookie.Cookie{Name: "a.b", Value: "other"}), r.SetCookie(cookie.Cookie{Name: "a", Value: "first"}),
				r.SetCookie(cookie.Cookie{Name: "a", Value: "x y;"}), r.SetCookie(cookie.Cookie{Name: "gone"}.Expired()),
			}
			a, set := r.ResponseCookie("a")
			gone, deleted := r.ResponseCookie("gone")
			if _, ok := r.ResponseCookie("b"); ok || !set || a.Value != "x y;" || a.MaxAge != 0 || !deleted || gone.MaxAge >= 0 {
				t.Errorf("a: %+v, gone: %+v", a, gone)
			}
			return nil, errors.Join(errs...)
		}))
	}))
	srv.Client().Get(t, "/cookies").Want(t, 200)
	// Plugins ask after every request, so an answer must not create the headers.
	if n := testing.AllocsPerRun(10, func() { new(betterauth.Request).ResponseCookie("a") }); n > 1 {
		t.Errorf("%v allocations", n)
	}
}

// Headers of a request that a hook copies must not end up in the response.
func TestRequestHeadersStayOut(t *testing.T) {
	t.Parallel()
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Hooks.After = func(_ context.Context, r *betterauth.Request) error {
			h := r.ResponseHeader()
			maps.Copy(h, r.Header.Clone())
			h.Set("Content-Length", "5000")
			h.Set("Content-Type", "text/html")
			h.Set("X-Kept", "yes")
			return nil
		}
	})
	r := srv.Client().Get(t, "/ok", betterauthtest.WithHeader("Cookie", "a=b"), betterauthtest.WithHeader("Authorization", "Bearer x")).Want(t, 200)
	for _, name := range []string{"Cookie", "Authorization", "User-Agent", "Content-Length"} {
		if r.Header.Get(name) != "" {
			t.Errorf("%s: %q", name, r.Header.Get(name))
		}
	}
	if r.Header.Get("X-Kept") != "yes" || r.Header.Get("Content-Type") != "application/json" {
		t.Error(r.Header)
	}
}

func TestResultTypes(t *testing.T) {
	t.Parallel()
	results := map[string]struct {
		value       any
		media, body string
	}{
		"/none":   {betterauth.None{}, "application/json", ""},
		"/null":   {nil, "application/json", "null"},
		"/struct": {betterauth.SuccessResult{Success: true}, "application/json", `{"success":true}`},
		"/text":   {"a", "text/plain", "a"},
		"/bytes":  {[]byte{1}, "application/octet-stream", "\x01"},
		"/list":   {[]string(nil), "application/json", "[]"},
	}
	srv := pipeNoUser.New(t, pipeWith(func(reg *betterauth.Registry) {
		for path, res := range results {
			reg.Endpoint(pipeEndpoint(path, func(context.Context, *betterauth.Request) (any, error) { return res.value, nil }))
		}
		reg.Endpoint(pipeEndpoint("/invalid", func(context.Context, *betterauth.Request) (any, error) { return func() {}, nil }))
	}))
	for path, want := range results {
		r := srv.Client().Get(t, path).Want(t, 200)
		if string(r.Body) != want.body || r.Header.Get("Content-Type") != want.media {
			t.Errorf("%s: %q %v", path, r.Body, r.Header)
		}
	}
	srv.Client().Get(t, "/invalid").Want(t, 500)
}

func TestNoStore(t *testing.T) {
	t.Parallel()
	add := func(reg *betterauth.Registry, name string, noStore bool, use ...betterauth.Middleware) {
		reg.Endpoint(betterauth.NewEndpoint(betterauth.Spec{Name: name, Methods: []string{"GET"}, Path: "/" + name, NoStore: noStore, Use: use},
			func(_ context.Context, r *betterauth.Request, _ *betterauth.None) (string, error) {
				if r.Query.Has("fail") {
					return "", betterauth.ErrInvalidToken.WithStatus(400)
				}
				return "token", nil
			}))
	}
	srv := pipeNoUser.New(t, pipeWith(func(reg *betterauth.Registry) {
		add(reg, "token", true)
		add(reg, "plain", false)
		add(reg, "refused", true, func(context.Context, *betterauth.Request) error { return betterauth.ErrInvalidToken.WithStatus(401) })
	}))
	for path, want := range map[string]string{"/token": "no-store", "/token?fail=1": "no-store", "/plain": "", "/refused": ""} {
		h := srv.Client().Get(t, path).Header
		if h.Get("Cache-Control") != want || (h.Get("Pragma") == "no-cache") != (want != "") {
			t.Errorf("%s: %v", path, h)
		}
	}
}

func TestCall(t *testing.T) {
	t.Parallel()
	type input struct {
		Name string `json:"name" check:"nonempty"`
	}
	type output struct {
		Hello string `json:"hello"`
	}
	greet := betterauth.NewEndpoint(betterauth.Spec{Name: "greet", Methods: []string{"POST"}, Path: "/greet"},
		func(_ context.Context, r *betterauth.Request, in *input) (*output, error) {
			if in.Name == "x" {
				return nil, betterauth.ErrInvalidUser.WithStatus(422).WithHeader("X-Err", "1")
			}
			return &output{in.Name}, r.SetCookie(pipeCookie("greeted", in.Name))
		})
	internal := betterauth.NewEndpoint(betterauth.Spec{Name: "internal", NeedsHeader: true},
		func(_ context.Context, r *betterauth.Request, _ *betterauth.None) (string, error) {
			return r.Path + r.Method + r.Cookie("a"), nil
		})
	withRequest := betterauth.NewEndpoint(betterauth.Spec{Name: "withRequest", NeedsRequest: true},
		func(_ context.Context, r *betterauth.Request, _ *betterauth.None) (string, error) {
			return r.URL(), nil
		})
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Hooks.After = func(_ context.Context, r *betterauth.Request) error {
			if out, ok := r.Result().(*output); ok && out.Hello == "replace" {
				r.SetResult(map[string]any{"hello": "replaced"})
			}
			return nil
		}
	}, pipeWith(func(reg *betterauth.Registry) { reg.Endpoint(greet, internal, withRequest) }))

	if _, err := betterauth.NewEndpoint(betterauth.Spec{Name: "loose"}, func(context.Context, *betterauth.Request, *betterauth.None) (betterauth.None, error) {
		return betterauth.None{}, nil
	}).Call(t.Context(), betterauth.None{}); err == nil {
		t.Error("an endpoint without a server was called")
	}

	var h http.Header
	w := httptest.NewRecorder()
	out, err := greet.Call(t.Context(), input{"Ada"}, betterauth.WithResponseHeader(&h), betterauth.WithResponseWriter(w))
	if err != nil || out.Hello != "Ada" || h.Get("Set-Cookie") == "" || w.Header().Get("Set-Cookie") != h.Get("Set-Cookie") {
		t.Error(out, err, h, w.Header())
	}
	if out, err := greet.Call(t.Context(), input{"replace"}); err != nil || out.Hello != "replaced" {
		t.Error(out, err)
	}
	if _, err := greet.Call(t.Context(), input{"x"}, betterauth.WithResponseHeader(&h)); !errors.Is(err, betterauth.ErrInvalidUser) || h.Get("X-Err") != "1" {
		t.Error(err, h)
	}
	var invalid *betterauth.Error
	if _, err := greet.Call(t.Context(), input{}); !errors.As(err, &invalid) || invalid.Status != 400 || invalid.Code != "VALIDATION_ERROR" {
		t.Error(err)
	}

	if _, err := internal.Call(t.Context(), betterauth.None{}); !errors.Is(err, betterauth.ErrValidationError) || err.Error() != "Headers is required" {
		t.Error(err)
	}
	if out, err := internal.Call(t.Context(), betterauth.None{}, betterauth.WithHeader(http.Header{"Cookie": {"a=b"}})); err != nil || out != "b" {
		t.Error(out, err)
	}
	if _, err := withRequest.Call(t.Context(), betterauth.None{}); err == nil || err.Error() != "Request is required" {
		t.Error(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), "GET", "/page?x=1", nil)
	if out, err := withRequest.Call(t.Context(), betterauth.None{}, betterauth.WithRequest(req)); err != nil || out != "http://example.com/page?x=1" {
		t.Error(out, err)
	}

	res, err := srv.CallByName(t.Context(), "greet", betterauth.RawCall{Body: map[string]any{"name": "x"}})
	if err != nil || res.Status != 422 || res.Header.Get("X-Err") != "1" {
		t.Error(res, err)
	}
	if _, err := srv.CallByName(t.Context(), "missing", betterauth.RawCall{}); err == nil {
		t.Error("a missing operation was called")
	}
}

// An endpoint that builds on another one runs the hooks once, unless it asks for
// a full dispatch.
func TestNestedCalls(t *testing.T) {
	t.Parallel()
	type key struct{}
	type resumeInput struct {
		Client string `query:"client"`
	}
	inner := betterauth.NewEndpoint(betterauth.Spec{Name: "authorize", Methods: []string{"GET"}, Path: "/authorize"},
		func(ctx context.Context, r *betterauth.Request, in *resumeInput) (*pipeResult, error) {
			if got, _ := betterauth.RequestFrom(ctx); got != r {
				t.Error("the context leads to another request")
			}
			if err := r.SetCookie(pipeCookie("inner", in.Client)); err != nil {
				return nil, err
			}
			r.SetValue(key{}, "from inner")
			switch in.Client {
			case "redirect":
				return nil, betterauth.Redirect("https://client.example.com/cb")
			case "refuse":
				return nil, betterauth.ErrInvalidToken.WithStatus(401).WithHeader("Set-Cookie", "error=1")
			}
			return &pipeResult{"client": in.Client, "cookie": r.Cookie("a"), "path": r.Path}, nil
		})
	outer := func(name string, run func(ctx context.Context, r *betterauth.Request, in resumeInput) (*pipeResult, error)) betterauth.AnyEndpoint {
		return betterauth.NewEndpoint(betterauth.Spec{Name: name, Methods: []string{"POST"}, Path: "/" + name},
			func(ctx context.Context, r *betterauth.Request, in *resumeInput) (*pipeResult, error) {
				if err := r.SetCookie(pipeCookie("outer", "1")); err != nil {
					return nil, err
				}
				res, err := run(ctx, r, *in)
				if name == "dispatch" && r.Value(key{}) != "from inner" {
					t.Error("values are not shared")
				}
				if r.Path != "/"+name {
					t.Errorf("path %q", r.Path)
				}
				return res, err
			})
	}
	var hooks betterauthtest.Recorder[string]
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Hooks.Before = func(ctx context.Context, r *betterauth.Request) error {
			r.ResponseHeader().Set("X-Hooked"+strings.ReplaceAll(r.Path, "/", "-"), "1")
			return hooks.Record(ctx, r.Path)
		}
	}, pipeWith(func(reg *betterauth.Registry) {
		reg.Endpoint(inner,
			outer("invoke", func(ctx context.Context, r *betterauth.Request, in resumeInput) (*pipeResult, error) {
				return inner.Invoke(ctx, r, &in)
			}),
			outer("dispatch", func(ctx context.Context, r *betterauth.Request, in resumeInput) (*pipeResult, error) {
				return inner.Dispatch(ctx, r, in)
			}))
	}))
	post := func(path string) *betterauthtest.Reply {
		hooks.Reset()
		c := srv.Client()
		c.SetCookie("a", "b")
		return c.Post(t, path, nil)
	}
	cookies := func(r *betterauthtest.Reply) string {
		var names []string
		for _, c := range r.Cookies() {
			names = append(names, c.Name)
		}
		return strings.Join(names, " ")
	}

	r := post("/invoke?client=x").Want(t, 200)
	if got := hooks.All(); !slices.Equal(got, []string{"/invoke"}) || cookies(r) != "outer inner" {
		t.Error(got, r.Header)
	}
	r = post("/dispatch?client=x").Want(t, 200)
	if got := hooks.All(); !slices.Equal(got, []string{"/dispatch", "/authorize"}) || cookies(r) != "outer inner" ||
		r.Header.Get("X-Hooked-Authorize") != "1" || string(r.Body) != `{"client":"x","cookie":"b","path":"/authorize"}` {
		t.Errorf("%v %s %v", got, r.Body, r.Header)
	}
	r = post("/dispatch?client=redirect").Want(t, 302)
	if r.Location() != "https://client.example.com/cb" || cookies(r) != "outer inner" {
		t.Error(r.Header)
	}
	r = post("/dispatch?client=refuse").WantError(t, 401, betterauth.ErrInvalidToken)
	if cookies(r) != "outer inner error" {
		t.Error(r.Header)
	}
}

func TestOnError(t *testing.T) {
	t.Parallel()
	bug := errors.New("table user does not exist")
	fail := pipeWith(func(reg *betterauth.Registry) {
		reg.Endpoint(
			pipeEndpoint("/fail", func(context.Context, *betterauth.Request) (any, error) { return nil, bug }),
			pipeEndpoint("/refuse", func(context.Context, *betterauth.Request) (any, error) {
				return nil, betterauth.ErrInvalidToken.WithStatus(400)
			}),
			pipeEndpoint("/wait", func(ctx context.Context, _ *betterauth.Request) (any, error) { return nil, ctx.Err() }),
			pipeEndpoint("/move", func(context.Context, *betterauth.Request) (any, error) { return nil, betterauth.Redirect("/x") }),
		)
	})
	t.Run("Handle", func(t *testing.T) {
		t.Parallel()
		var seen betterauthtest.Recorder[error]
		srv := pipeNoUser.New(t, fail, func(c *betterauth.Config) {
			c.OnError.Handle = func(ctx context.Context, err error) {
				if _, ok := betterauth.RequestFrom(ctx); !ok {
					t.Error("no request in the context")
				}
				_ = seen.Record(ctx, err)
			}
		})
		if r := srv.Client().Get(t, "/fail").Want(t, 500); len(r.Body) != 0 {
			t.Errorf("body %s", r.Body)
		}
		srv.Client().Get(t, "/refuse").Want(t, 400)
		srv.Client().Get(t, "/move").Want(t, 302)
		srv.Client().Post(t, "/refuse", betterauthtest.Raw{ContentType: "application/json", Data: "{"}).Want(t, 400)
		if got := seen.All(); len(got) != 2 || got[0] != bug || got[1].Error() != "Invalid JSON in request body" {
			t.Error(got)
		}
	})
	t.Run("Propagate", func(t *testing.T) {
		t.Parallel()
		srv := pipeNoUser.New(t, fail, func(c *betterauth.Config) {
			c.OnError.Propagate = true
			c.OnError.Handle = func(context.Context, error) { t.Error("Handle was called") }
		})
		srv.Client().Get(t, "/refuse").Want(t, 400)
		defer func() {
			if got := recover(); got != any(bug) {
				t.Errorf("panic value %v", got)
			}
		}()
		srv.Client().Get(t, "/fail")
	})
	t.Run("log", func(t *testing.T) {
		t.Parallel()
		var log pipeLog
		srv := pipeNoUser.New(t, fail, func(c *betterauth.Config) { c.Logger = log.logger() })
		srv.Client().Get(t, "/fail").Want(t, 500)
		srv.Client().Post(t, "/refuse", betterauthtest.Raw{ContentType: "application/json", Data: "{"}).Want(t, 400)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		srv.Client().Get(t, "/wait", func(r *http.Request) { *r = *r.WithContext(ctx) }).Want(t, 500)
		if got := log.String(); strings.Count(got, "level=ERROR") != 1 || !strings.Contains(got, bug.Error()) {
			t.Error(got)
		}
	})
}

// pipeLog collects log output.
type pipeLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *pipeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *pipeLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *pipeLog) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestErrorCause(t *testing.T) {
	t.Parallel()
	cause := errors.New("connection to 10.0.0.1 refused")
	srv := pipeNoUser.New(t, pipeWith(func(reg *betterauth.Registry) {
		reg.Endpoint(pipeEndpoint("/fail", func(context.Context, *betterauth.Request) (any, error) {
			return nil, betterauth.ErrFailedToGetSession.WithStatus(500).Because(cause)
		}))
	}))
	r := srv.Client().Get(t, "/fail").WantError(t, 500, betterauth.ErrFailedToGetSession)
	if string(r.Body) != `{"code":"FAILED_TO_GET_SESSION","message":"Failed to get session"}` {
		t.Errorf("body %s", r.Body)
	}
	err := error(betterauth.ErrFailedToGetSession.Because(cause))
	if !errors.Is(err, cause) || !errors.Is(err, betterauth.ErrFailedToGetSession) || betterauth.ErrFailedToGetSession.Unwrap() != nil {
		t.Error(err)
	}
}

// Requests of one server that run at the same time do not see each other's
// state.
func TestRequestsAreIsolated(t *testing.T) {
	t.Parallel()
	type key struct{}
	started, release := make(chan struct{}), make(chan struct{})
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.BaseURL, c.DynamicBaseURL = "", &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"*.example.com"}, Protocol: "https"}
		c.TrustedOriginsFunc = func(ctx context.Context) ([]string, error) {
			r, _ := betterauth.RequestFrom(ctx)
			if r.HTTP == nil {
				return nil, nil
			}
			return []string{"https://" + r.HTTP.Host + ".partner.test"}, nil
		}
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
			tenant := r.HTTP.Header.Get("X-Tenant")
			if r.Value(key{}) != nil {
				t.Error("state of another request")
			}
			r.SetValue(key{}, tenant)
			r.SetRequestCookie("tenant", tenant)
			r.ResponseHeader().Set("X-Tenant", tenant)
			return nil
		}
		c.Hooks.After = func(ctx context.Context, r *betterauth.Request) error {
			state, _ := betterauth.RequestFrom(ctx)
			if state != r {
				t.Error("the context leads to another request")
			}
			r.SetResult(pipeResult{
				"value": r.Value(key{}), "cookie": r.Cookie("tenant"), "base": r.BaseURL(),
				"own":   r.TrustsURL("https://" + r.HTTP.Host + ".partner.test"),
				"other": r.TrustsURL("https://slow.example.com.partner.test") && r.HTTP.Host != "slow.example.com",
			})
			return nil
		}
	}, pipeWith(func(reg *betterauth.Registry) {
		reg.Wrap(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host == "slow.example.com" {
					close(started)
					<-release
				}
				next.ServeHTTP(w, r)
			})
		})
	}))
	check := func(tenant string) {
		r := srv.Client().Get(t, "/ok", betterauthtest.WithHeader("Host", tenant+".example.com"), betterauthtest.WithHeader("X-Tenant", tenant))
		want := fmt.Sprintf(`{"base":"https://%[1]s.example.com/api/auth","cookie":"%[1]s","other":false,"own":true,"value":"%[1]s"}`, tenant)
		if string(r.Body) != want || r.Header.Get("X-Tenant") != tenant {
			t.Errorf("%s: %s %v", tenant, r.Body, r.Header)
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { check("slow") })
	<-started
	for i := range 32 {
		wg.Go(func() { check(fmt.Sprintf("t%d", i)) })
	}
	time.AfterFunc(time.Millisecond, func() { close(release) })
	wg.Wait()
}

func TestRequestFrom(t *testing.T) {
	t.Parallel()
	if r, ok := betterauth.RequestFrom(t.Context()); ok || r != nil {
		t.Error("a request outside of any request")
	}
}

func TestBodies(t *testing.T) {
	t.Parallel()
	type input struct {
		_    struct{} `check:"optional"`
		Name string   `json:"name" check:"optional"`
	}
	srv := pipeNoUser.New(t, func(c *betterauth.Config) { c.Advanced.MaxBodyBytes = 200 }, pipeWith(func(reg *betterauth.Registry) {
		for name, media := range map[string][]string{"json": nil, "form": {"application/x-www-form-urlencoded", "application/json"}, "scim": {"application/scim+json"}, "multipart": {"multipart/form-data"}, "text": {"text/plain"}} {
			reg.Endpoint(betterauth.NewEndpoint(betterauth.Spec{Name: name, Methods: []string{"POST"}, Path: "/" + name, MediaTypes: media},
				func(_ context.Context, r *betterauth.Request, in *input) (string, error) {
					return in.Name + "|" + string(r.RawBody()), nil
				}))
		}
		reg.Endpoint(betterauth.NewEndpoint(betterauth.Spec{Name: "raw", Methods: []string{"POST"}, Path: "/raw", IgnoreBody: true},
			func(_ context.Context, r *betterauth.Request, _ *betterauth.None) (string, error) {
				return string(r.RawBody()), nil
			}))
	}))
	const ada = `{"name":"Ada"}`
	form := "--b\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nAda\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\nxx\r\n--b--\r\n"
	for _, tc := range []struct {
		name, path, media, data string
		status                  int
		want                    string
	}{
		{"json", "/json", "application/json", ada, 200, "Ada|" + ada},
		{"parameters and case", "/json", "Application/JSON; charset=utf-8", ada, 200, "Ada|" + ada},
		{"byte order mark", "/json", "application/json", "\ufeff" + ada, 200, "Ada|\ufeff" + ada},
		{"last duplicate wins", "/json", "application/json", `{"name":"Eve","name":"Ada"}`, 200, `Ada|{"name":"Eve","name":"Ada"}`},
		{"other json type", "/json", "application/scim+json", ada, 415, `Content-Type "application/scim+json" is not allowed. Allowed types: application/json`},
		{"text", "/json", `text/plain; x="y"`, ada, 415, `Content-Type "text/plain; x="y"" is not allowed. Allowed types: application/json`},
		{"no type", "/json", "", ada, 415, "Content-Type is required. Allowed types: application/json"},
		{"no type and empty", "/json", "", "", 200, "|"},
		{"empty json", "/json", "application/json", "", 400, "Invalid JSON in request body"},
		{"malformed", "/json", "application/json", "{", 400, "Invalid JSON in request body"},
		{"trailing data", "/json", "application/json", ada + "{}", 400, "Invalid JSON in request body"},
		{"null", "/json", "application/json", "null", 400, "[body] Invalid input: expected object, received null"},
		{"too large", "/json", "application/json", `{"name":"` + strings.Repeat("x", 200) + `"}`, 413, "Request body is too large"},
		{"form", "/form", "application/x-www-form-urlencoded", "name=Eve&name=A%64a", 200, "Ada|name=Eve&name=A%64a"},
		{"form or json", "/form", "application/json", ada, 200, "Ada|" + ada},
		{"json suffix", "/scim", "application/scim+json", ada, 200, "Ada|" + ada},
		{"multipart", "/multipart", "multipart/form-data; boundary=b", form, 200, "Ada|" + form},
		{"broken multipart", "/multipart", "multipart/form-data; boundary=b", "--b", 400, "Invalid form data"},
		{"text body", "/text", "text/plain", "x", 400, "[body] Invalid input: expected object, received string"},
		{"raw", "/raw", "application/whatever", "{", 200, "{"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := srv.Client().Post(t, tc.path, betterauthtest.Raw{ContentType: tc.media, Data: tc.data}).Want(t, tc.status)
			got := string(r.Body)
			if tc.status != 200 {
				got = r.Message()
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("GET ignores a body", func(t *testing.T) {
		t.Parallel()
		srv.Client().Do(t, "GET", "/ok", betterauthtest.Raw{Data: "x"}).Want(t, 200)
	})
	t.Run("aborted", func(t *testing.T) {
		t.Parallel()
		srv.Client().Post(t, "/json", map[string]string{"name": "Ada"}, func(r *http.Request) { r.Body = failingBody{} }).Want(t, 400)
	})
	if q := srv.Client().Get(t, "/ok?"+url.Values{"a": {"1", "2"}}.Encode()); q.Status != 200 {
		t.Error(q.Status)
	}
}

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
func (failingBody) Close() error             { return nil }

func TestRequestCookieWithoutHeader(t *testing.T) {
	t.Parallel()
	read := betterauth.NewEndpoint(betterauth.Spec{Name: "read"}, func(_ context.Context, r *betterauth.Request, _ *betterauth.None) (string, error) {
		return r.Cookie("a") + r.Header.Get("Cookie"), nil
	})
	pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error { r.SetRequestCookie("a", "b"); return nil }
	}, pipeWith(func(reg *betterauth.Registry) { reg.Endpoint(read) }))
	given := http.Header{"X": {"1"}}
	for _, opts := range [][]betterauth.CallOption{nil, {betterauth.WithHeader(given)}} {
		if out, err := read.Call(t.Context(), betterauth.None{}, opts...); err != nil || out != "ba=b" {
			t.Error(out, err)
		}
	}
	if len(given) != 1 {
		t.Error("the caller's headers changed", given)
	}
}

func TestSetNewSession(t *testing.T) {
	t.Parallel()
	s := &betterauth.SessionUser{User: betterauth.User{ID: "u"}}
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
			if r.NewSession() != nil || r.Session() != nil {
				t.Error("a request starts with a session")
			}
			r.SetNewSession(s)
			return nil
		}
		c.Hooks.After = func(_ context.Context, r *betterauth.Request) error {
			if got := r.NewSession(); got == nil || got.User.ID != s.User.ID || got.Method != "" {
				t.Error("the new session is lost")
			}
			r.SetNewSession(nil)
			if r.NewSession() != nil {
				t.Error("the new session is not withdrawn")
			}
			return nil
		}
	})
	srv.Client().Get(t, "/ok").Want(t, 200)
}
