package betterauth_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// traceRecorder writes one line per operation: its depth, name, attributes and
// outcome.
type traceRecorder struct {
	mu    sync.Mutex
	lines []string
}

type traceDepth struct{}

func (l *traceRecorder) trace(ctx context.Context, op betterauth.Operation) (context.Context, func(betterauth.Outcome)) {
	depth, _ := ctx.Value(traceDepth{}).(int)
	l.mu.Lock()
	defer l.mu.Unlock()
	i := len(l.lines)
	var attrs []string
	for _, k := range slices.Sorted(maps.Keys(op.Attributes)) {
		attrs = append(attrs, fmt.Sprintf("%s=%v", k, op.Attributes[k]))
	}
	l.lines = append(l.lines, strings.Repeat("> ", depth)+op.Name+" ["+strings.Join(attrs, " ")+"]")
	return context.WithValue(ctx, traceDepth{}, depth+1), func(o betterauth.Outcome) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if o.Status != 0 {
			l.lines[i] += fmt.Sprintf(" status %d", o.Status)
		}
		if o.Err != nil {
			l.lines[i] += " error " + o.Err.Error()
		}
	}
}

func (l *traceRecorder) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	lines := l.lines
	l.lines = nil
	return lines
}

func TestTrace(t *testing.T) {
	t.Parallel()
	var l traceRecorder
	bug := errors.New("bug")
	item := betterauth.NewEndpoint(betterauth.Spec{Name: "getItem", Methods: []string{"GET"}, Path: "/items/{id}", Doc: betterauth.Doc{OperationID: "readItem"}},
		func(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (string, error) {
			switch r.Params["id"] {
			case "moved":
				return "", betterauth.Redirect("/x")
			case "gone":
				return "", betterauth.ErrUserNotFound.With(404)
			case "broken":
				return "", bug
			}
			_, err := r.Auth().DB().Count[betterauth.User](ctx)
			return "x", err
		})
	virtual := betterauth.NewEndpoint(betterauth.Spec{Name: "virtual"},
		func(context.Context, *betterauth.Request, *betterauth.None) (string, error) { return "", nil })
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Trace = l.trace
		c.Hooks.Before = func(context.Context, *betterauth.Request) error { return nil }
	}, pipeWith(func(reg *betterauth.Registry) {
		reg.Endpoints(item, virtual)
		reg.OnRequest(func(context.Context, *http.Request) (*http.Request, *betterauth.Response, error) {
			return nil, nil, nil
		})
		reg.OnResponse(func(context.Context, *http.Request, *betterauth.Response) error { return nil })
		reg.Middleware("/items/**", func(context.Context, *betterauth.Request) error { return nil })
		reg.After(betterauth.Always, func(context.Context, *betterauth.Request) error { return nil })
		reg.After(betterauth.Paths("/other"), func(context.Context, *betterauth.Request) error { return nil })
	}))
	const (
		before = "better_auth.context=plugin:test better_auth.hook.type="
		op     = "better_auth.operation_id=readItem"
		route  = "http.route=/items/:id"
	)
	outcome := func(id, handler, whole string, status int) {
		t.Helper()
		srv.Client().Get(t, "/items/"+id)
		want := []string{
			"onRequest test [" + before + "onRequest]",
			"middleware /items/** test [" + before + "middleware http.route=/items/**]",
			"GET /items/:id [" + op + " " + route + "]" + whole,
			"> hook before /items/:id user [better_auth.context=user better_auth.hook.type=before " + op + " " + route + "]",
			"> handler /items/:id [" + op + " " + route + "]" + handler,
		}
		if id == "1" {
			want = append(want, "> > db count user [db.collection.name=user db.operation.name=count]")
		}
		if id != "broken" {
			want = append(want, "> hook after /items/:id plugin:test ["+before+"after "+op+" "+route+"]")
		}
		want = append(want, fmt.Sprintf("onResponse test [%sonResponse http.response.status_code=%d]", before, status))
		if got := l.take(); !slices.Equal(got, want) {
			t.Errorf("%s: got\n%s\nwant\n%s", id, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	l.take()
	outcome("1", "", "", 200)
	outcome("moved", " status 302", " status 302", 302) // no error
	outcome("gone", " error User not found", " error User not found", 404)
	outcome("broken", " error bug", " error bug", 500)

	if _, err := virtual.Call(t.Context(), betterauth.None{}); err != nil {
		t.Fatal(err)
	}
	if got := l.take(); got[0] != "? /:virtual [better_auth.operation_id=virtual http.route=/:virtual]" {
		t.Errorf("%q", got)
	}
}

func TestTraceAttributes(t *testing.T) {
	t.Parallel()
	// The keys of OpenTelemetry's semantic conventions.
	for got, want := range map[string]string{
		betterauth.AttrRoute: "http.route", betterauth.AttrResponseStatus: "http.response.status_code",
		betterauth.AttrDBCollection: "db.collection.name", betterauth.AttrDBOperation: "db.operation.name",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// Trace functions may return nothing to call.
func TestTraceWithoutEnd(t *testing.T) {
	t.Parallel()
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Trace = func(ctx context.Context, _ betterauth.Operation) (context.Context, func(betterauth.Outcome)) {
			return ctx, nil
		}
	})
	srv.Client().Get(t, "/ok").Want(t, 200)
}

type note struct {
	ID     string `db:"id"`
	UserID string `db:"userId"`
}

func (note) TableKey() string { return "note" }

func TestOwned(t *testing.T) {
	t.Parallel()
	var id string
	srv := pipeNoUser.New(t, pipeWith(func(reg *betterauth.Registry) {
		reg.Tables(db.TableOf[note]())
		reg.Endpoints(pipeEndpoint("/note", func(ctx context.Context, r *betterauth.Request) (any, error) {
			if user, ok := r.Query["user"].(string); ok {
				r.SetSession(&betterauth.SessionUser{User: betterauth.User{ID: user}})
			}
			n, err := betterauth.Owned(ctx, r, r.Query["id"].(string), func(n *note) string { return n.UserID })
			if err != nil {
				return nil, err
			}
			return n.ID == id, nil
		}))
	}))
	n := note{UserID: "ada"}
	if err := srv.DB().Insert(t.Context(), &n); err != nil {
		t.Fatal(err)
	}
	id = n.ID
	for query, want := range map[string]int{"id=" + id: 401, "id=" + id + "&user=ada": 200, "id=" + id + "&user=eve": 403, "id=x&user=ada": 404} {
		srv.Client().Get(t, "/note?"+query).Want(t, want)
	}
}

func BenchmarkOK(b *testing.B) {
	benchmarkServer(b)
}

func BenchmarkHooks(b *testing.B) {
	benchmarkServer(b, func(c *betterauth.Config) {
		c.Hooks.Before = func(context.Context, *betterauth.Request) error { return nil }
		for i := range 10 {
			c.Plugins = append(c.Plugins, &pipePlugin{fmt.Sprint(i), func(reg *betterauth.Registry) {
				reg.OnRequest(func(context.Context, *http.Request) (*http.Request, *betterauth.Response, error) {
					return nil, nil, nil
				})
				reg.Before(betterauth.Paths("/ok"), func(_ context.Context, r *betterauth.Request) error {
					r.ResponseHeader().Set("X-Before", "1")
					return nil
				})
				reg.Before(betterauth.Paths("/other"), func(context.Context, *betterauth.Request) error { return nil })
				reg.After(betterauth.Always, func(_ context.Context, r *betterauth.Request) error { return nil })
				reg.OnResponse(func(context.Context, *http.Request, *betterauth.Response) error { return nil })
			}})
		}
	})
}

func benchmarkServer(b *testing.B, configure ...func(*betterauth.Config)) {
	srv := betterauthtest.Options{Database: "memory", NoTestUser: true}.New(b, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.RateLimit.Mode, c.RateLimit.Max = betterauth.RateLimitOn, 1<<40
	}}, configure...)...)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		req, _ := http.NewRequest("GET", "/api/auth/ok", nil)
		req.Host, req.RemoteAddr = "localhost:3000", "198.51.100.7:4711"
		req.Header = srv.Client().Header()
		for pb.Next() {
			w := discardResponse{http.Header{}}
			srv.ServeHTTP(w, req)
		}
	})
}

type discardResponse struct{ header http.Header }

func (w discardResponse) Header() http.Header         { return w.header }
func (w discardResponse) Write(p []byte) (int, error) { return len(p), nil }
func (w discardResponse) WriteHeader(int)             {}
