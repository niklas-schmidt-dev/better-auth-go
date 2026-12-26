package betterauth_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
)

// TestCallHooks calls an endpoint from Go through hooks that answer, change and
// refuse, both of the application and of a plugin.
func TestCallHooks(t *testing.T) {
	t.Parallel()
	type input struct {
		Mode    string `query:"mode" check:"optional"`
		Message string `query:"message" check:"optional"`
	}
	type output struct {
		From string `json:"from"`
	}
	refused := betterauth.NewError("REFUSED", "from the handler").WithStatus(http.StatusBadRequest)
	bug := errors.New("a bug")
	test := betterauth.NewEndpoint(betterauth.Spec{Name: "test", Methods: []string{"GET"}, Path: "/test"},
		func(_ context.Context, r *betterauth.Request, in *input) (*output, error) {
			r.ResponseHeader().Set("X-Handler", "yes")
			if err := r.SetCookie(pipeCookie("handler", "1")); err != nil {
				return nil, err
			}
			switch {
			case strings.HasPrefix(in.Mode, "refuse"):
				return nil, refused
			case in.Mode == "bug":
				return nil, bug
			case in.Mode == "redirect":
				return nil, betterauth.Redirect("/elsewhere")
			}
			return &output{"handler" + in.Message}, nil
		})
	pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
			if r.Query.Get("mode") == "global before" {
				r.Respond(output{"global before"})
			}
			return nil
		}
		c.Hooks.After = func(_ context.Context, r *betterauth.Request) error {
			if r.Query.Get("mode") == "global after" {
				r.SetResult(output{"global after"})
			}
			return nil
		}
	}, pipeWith(func(reg *betterauth.Registry) {
		reg.Endpoint(test)
		reg.Before(betterauth.Paths("/test"), func(_ context.Context, r *betterauth.Request) error {
			switch r.Query.Get("mode") {
			case "before":
				r.Respond(output{"before"})
			case "change":
				r.Query.Set("message", ", changed")
			}
			return nil
		})
		reg.After(betterauth.Paths("/test"), func(_ context.Context, r *betterauth.Request) error {
			switch r.Query.Get("mode") {
			case "after":
				r.SetResult(output{"after"})
			case "after cookie":
				return r.SetCookie(pipeCookie("after", "2"))
			case "refuse in after", "refuse in both":
				if !errors.Is(r.Err(), refused) {
					t.Errorf("the hook sees %v", r.Err())
				}
				return betterauth.NewError("AFTER", "from hook 1").WithStatus(http.StatusBadRequest)
			}
			return nil
		})
		reg.After(betterauth.Paths("/test"), func(_ context.Context, r *betterauth.Request) error {
			if e, ok := errors.AsType[*betterauth.Error](r.Err()); ok && r.Query.Get("mode") == "refuse in both" {
				return betterauth.NewError("AFTER", strings.Replace(e.Message, "1", "2", 1)).WithStatus(http.StatusBadRequest)
			}
			return nil
		})
	}))

	for mode, want := range map[string]struct{ from, cookies string }{
		"":              {"handler", "handler"},
		"before":        {"before", ""},
		"change":        {"handler, changed", "handler"},
		"after":         {"after", "handler"},
		"after cookie":  {"handler", "handler after"},
		"global before": {"global before", ""},
		"global after":  {"global after", "handler"},
	} {
		var h http.Header
		out, err := test.Call(t.Context(), input{Mode: mode}, betterauth.WithResponseHeader(&h))
		if err != nil || out == nil || out.From != want.from {
			t.Errorf("%s: %+v, %v", mode, out, err)
		}
		if got := callCookies(h); got != want.cookies {
			t.Errorf("%s: cookies %q, want %q", mode, got, want.cookies)
		}
	}
	for mode, message := range map[string]string{
		"refuse": "from the handler", "refuse in after": "from hook 1", "refuse in both": "from hook 2",
	} {
		out, err := test.Call(t.Context(), input{Mode: mode})
		if e, ok := errors.AsType[*betterauth.Error](err); !ok || out != nil || e.Status != http.StatusBadRequest || e.Message != message {
			t.Errorf("%s: %+v, %v", mode, out, err)
		}
	}
	if _, err := test.Call(t.Context(), input{Mode: "bug"}); !errors.Is(err, bug) {
		t.Errorf("a bug: %v", err)
	}
	var h http.Header
	_, err := test.Call(t.Context(), input{Mode: "redirect"}, betterauth.WithResponseHeader(&h))
	if to, ok := betterauth.RedirectLocation(err); !ok || to != "/elsewhere" || h.Get("X-Handler") != "yes" || callCookies(h) != "handler" {
		t.Errorf("a redirect: %v, header %v", err, h)
	}
}

func callCookies(h http.Header) string {
	var names []string
	for _, c := range h["Set-Cookie"] {
		name, _, _ := strings.Cut(c, "=")
		names = append(names, name)
	}
	return strings.Join(names, " ")
}

// A hook that changes the input of an operation called from Go decides what is
// stored.
func TestCallSignUpHook(t *testing.T) {
	t.Parallel()
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, bearer.New(bearer.Config{}))
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
			if r.Path == "/sign-up/email" {
				body := r.Body()
				body["email"] = "changed@test.com"
				r.SetBody(body)
			}
			return nil
		}
	})
	up, err := srv.API.SignUpEmail.Call(t.Context(), betterauth.SignUpEmailInput{Name: "a", Email: "own@test.com", Password: "password1234"})
	if err != nil || up.Token == nil {
		t.Fatal(up, err)
	}
	s, err := srv.API.GetSession.Call(t.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(http.Header{"Authorization": {"Bearer " + *up.Token}}))
	if err != nil || s == nil || s.User.Email != "changed@test.com" {
		t.Errorf("session %+v, %v", s, err)
	}
	srv.Client().SignIn(t, "changed@test.com", "password1234")
}

// TestTraceDatabase checks the operations that requests run on the database.
func TestTraceDatabase(t *testing.T) {
	t.Parallel()
	var l traceRecorder
	forUser := func(context.Context, *betterauth.User) error { return nil }
	forSession := func(context.Context, *betterauth.Session) error { return nil }
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Trace = l.trace
		c.DatabaseHooks.User = betterauth.Hooks[betterauth.User]{
			BeforeCreate: forUser, AfterCreate: forUser, AfterUpdate: forUser,
			BeforeUpdate: func(context.Context, *betterauth.Update[betterauth.User]) error { return nil },
		}
		c.DatabaseHooks.Session = betterauth.Hooks[betterauth.Session]{BeforeDelete: forSession, AfterDelete: forSession}
	})
	browser := srv.SignIn(t)
	other := srv.SignIn(t)
	hook := func(op, kind, table string) string {
		return "db " + op + "." + kind + " " + table + " [better_auth.context=user better_auth.hook.type=" + op + "." + kind + " db.collection.name=" + table + "]"
	}
	for _, tc := range []struct {
		name, op, table string
		run             func()
		rows            int
		hooks           []string
	}{
		{"sign up", "create", "user", func() {
			srv.Client().SignUp(t, betterauthtest.Credentials{Name: "a", Email: "traced@test.com", Password: "password1234"})
		}, 1, []string{hook("create", "before", "user"), hook("create", "after", "user")}},
		{"get a session", "findOne", "session", func() { browser.Get(t, "/get-session").Want(t, 200) }, 1, nil},
		{"list sessions", "findMany", "session", func() { browser.Get(t, "/list-sessions").Want(t, 200) }, 1, nil},
		{"update the user", "update", "user", func() {
			browser.Post(t, "/update-user", map[string]any{"name": "b"}).Want(t, 200)
		}, 1, []string{hook("update", "before", "user"), hook("update", "after", "user")}},
		{"revoke a session", "delete", "session", func() {
			token := currentSession(t, other, "").Session["token"]
			l.take()
			browser.Post(t, "/revoke-session", map[string]any{"token": token}).Want(t, 200)
		}, 1, []string{hook("delete", "before", "session"), hook("delete", "after", "session")}},
		{"revoke all sessions", "deleteMany", "session", func() {
			browser.Post(t, "/revoke-sessions", nil).Want(t, 200)
		}, 2, []string{hook("delete", "before", "session"), hook("delete", "after", "session")}},
	} {
		l.take()
		tc.run()
		got := l.take()
		for i := range got {
			got[i] = strings.TrimLeft(got[i], "> ")
		}
		times := map[string]int{"db " + tc.op + " " + tc.table + " [db.collection.name=" + tc.table + " db.operation.name=" + tc.op + "]": 1}
		for _, h := range tc.hooks {
			times[h] = tc.rows
		}
		for want, times := range times {
			n := 0
			for _, line := range got {
				if line == want {
					n++
				}
			}
			if n != times {
				t.Errorf("%s: %d times %s in\n%s", tc.name, n, want, strings.Join(got, "\n"))
			}
		}
	}
}

// Tracing belongs to one server. Another one in the same process, called with
// the context of a traced operation, stays silent.
func TestTracePerServer(t *testing.T) {
	t.Parallel()
	var l traceRecorder
	silent := betterauthtest.New(t)
	traced := pipeNoUser.New(t, func(c *betterauth.Config) { c.Trace = l.trace },
		pipeWith(func(reg *betterauth.Registry) {
			reg.Endpoint(pipeEndpoint("/both", func(ctx context.Context, _ *betterauth.Request) (any, error) {
				_, err := silent.API.SignInEmail.Call(ctx, betterauth.SignInEmailInput{Email: betterauthtest.TestUser().Email, Password: betterauthtest.TestUser().Password})
				return nil, err
			}))
		}))
	l.take()
	traced.Client().Get(t, "/both").Want(t, 200)
	if got := l.take(); len(got) != 2 {
		t.Errorf("traced %s", strings.Join(got, "\n"))
	}
	silent.SignIn(t)
	if got := l.take(); len(got) != 0 {
		t.Errorf("traced %s", strings.Join(got, "\n"))
	}
}

// A hook that answers with something else must not look like an empty success.
func TestReplacedResult(t *testing.T) {
	t.Parallel()
	type short struct {
		OK bool `json:"ok"`
	}
	refusal := betterauth.ErrInvalidToken.WithStatus(http.StatusForbidden)
	for name, tt := range map[string]struct {
		result   any
		replaced bool
		err      error
	}{
		"the same type":      {result: betterauth.OKResult{OK: true}},
		"the same shape":     {result: short{OK: true}},
		"a map":              {result: map[string]any{"ok": true}},
		"a response":         {result: &betterauth.Response{Body: []byte(`{"ok":true}`)}},
		"another shape":      {result: map[string]any{"ok": true, "more": 1}, replaced: true},
		"no object":          {result: "ok", replaced: true},
		"nothing":            {result: nil, replaced: true},
		"an empty response":  {result: &betterauth.Response{Status: 204}, replaced: true},
		"a page":             {result: betterauth.HTML(200, "<p>"), replaced: true},
		"an error as result": {result: refusal, err: betterauth.ErrInvalidToken},
	} {
		srv := pipeNoUser.New(t, func(c *betterauth.Config) {
			c.Hooks.After = func(_ context.Context, r *betterauth.Request) error { r.SetResult(tt.result); return nil }
		})
		out, err := srv.API.OK.Call(t.Context(), betterauth.None{})
		got, replaced := errors.AsType[*betterauth.ReplacedError](err)
		switch {
		case replaced != tt.replaced, replaced && (got.Endpoint != "ok" || !reflect.DeepEqual(got.Result, tt.result)):
			t.Errorf("%s: %v", name, err)
		case tt.err != nil && !errors.Is(err, tt.err):
			t.Errorf("%s: %v", name, err)
		case out.OK != (err == nil):
			t.Errorf("%s: %+v, %v", name, out, err)
		}
	}
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Hooks.After = func(_ context.Context, r *betterauth.Request) error { r.SetResult(nil); return nil }
	})
	if out, err := srv.API.GetSession.Call(t.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(http.Header{})); out != nil || err != nil {
		t.Errorf("null is an answer of get-session: %v, %v", out, err)
	}
}
