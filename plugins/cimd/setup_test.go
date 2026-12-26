package cimd_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"log"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const (
	clientID = "https://client.example.com/client.json"
	callback = "http://127.0.0.1:5199/callback"
	verifier = "verifier-0123456789-0123456789-0123456789-abc"
)

type (
	browser = *betterauthtest.Client
	reply   = *betterauthtest.Reply
	client  = oauthprovider.Client
)

func ptr[T any](v T) *T { return &v }

// page is what the server of a client answers.
type page func(req *http.Request) (*http.Response, error)

// web is a transport to the servers of clients, by URL.
type web struct {
	mu       sync.Mutex
	pages    map[string]page
	requests []*http.Request
}

func (w *web) set(address string, p page) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pages == nil {
		w.pages = map[string]page{}
	}
	w.pages[address] = p
}

// queue answers one request with each page, and all later ones with the last.
func (w *web) queue(address string, pages ...page) {
	n := 0
	w.set(address, func(req *http.Request) (*http.Response, error) {
		w.mu.Lock()
		p := pages[min(n, len(pages)-1)]
		n++
		w.mu.Unlock()
		return p(req)
	})
}

// count returns how often a URL was asked for.
func (w *web) count(address string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, r := range w.requests {
		if r.URL.String() == address {
			n++
		}
	}
	return n
}

func (w *web) last() *http.Request {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.requests[len(w.requests)-1]
}

func (w *web) RoundTrip(req *http.Request) (*http.Response, error) {
	w.mu.Lock()
	w.requests = append(w.requests, req)
	p := w.pages[req.URL.String()]
	w.mu.Unlock()
	if p == nil {
		p = status(http.StatusNotFound)
	}
	return p(req)
}

// respond returns a page. The headers are names and values in turn.
func respond(code int, body string, headers ...string) page {
	return func(req *http.Request) (*http.Response, error) {
		h := http.Header{}
		for i := 0; i < len(headers); i += 2 {
			h.Add(headers[i], headers[i+1])
		}
		return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1, Request: req}, nil
	}
}

func status(code int, headers ...string) page { return respond(code, "", headers...) }

func failing(err error) page {
	return func(*http.Request) (*http.Response, error) { return nil, err }
}

// hanging never answers. sent is whether the request has reached the server.
func hanging(sent bool) page {
	return func(req *http.Request) (*http.Response, error) {
		if trace := httptrace.ContextClientTrace(req.Context()); sent && trace != nil {
			trace.ConnectStart("tcp", "93.184.216.34:443")
		}
		<-req.Context().Done()
		return nil, req.Context().Err()
	}
}

// after answers like p when the channel is closed, whatever happens to the
// request meanwhile.
func after(released <-chan struct{}, p page) page {
	return func(req *http.Request) (*http.Response, error) {
		<-released
		return p(req)
	}
}

// jsonPage answers with any JSON.
func jsonPage(v any, headers ...string) page {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return respond(200, string(b), append([]string{"Content-Type", "application/json"}, headers...)...)
}

// document answers with a valid document for the URL of the request, with
// changes; nil removes a member.
func document(change object, headers ...string) page {
	return func(req *http.Request) (*http.Response, error) {
		doc := object{
			"client_id": req.URL.String(), "client_name": "Client", "redirect_uris": []string{callback}, "application_type": "native",
			"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code"}, "response_types": []string{"code"},
		}
		maps.Copy(doc, change)
		maps.DeleteFunc(doc, func(_ string, v any) bool { return v == nil })
		return jsonPage(doc, headers...)(req)
	}
}

func named(name string, headers ...string) page {
	return document(object{"client_name": name}, headers...)
}

// always makes the server ask for documents each time and without limits.
func always(c *cimd.Config) {
	c.RevalidateAfter, c.Limits.RetryInterval = -1, -1
}

type env struct {
	*betterauthtest.Instance
	provider *oauthprovider.Plugin
	web      *web
	tap      *tap
	logs     *logs
	user     browser
	app      browser // has no cookies and no Origin, like a backend
}

type options struct {
	provider func(c *oauthprovider.Config)
	server   func(c *betterauth.Config)
	// database is one of betterauthtest.Options instead of one in memory.
	database string
}

func start(tb testing.TB, configure func(c *cimd.Config), opts ...options) *env {
	tb.Helper()
	var o options
	if len(opts) > 0 {
		o = opts[0]
	}
	e := &env{web: &web{}, tap: &tap{}, logs: &logs{}}
	c := cimd.Config{Transport: e.web}
	if configure != nil {
		configure(&c)
	}
	pc := oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}
	if o.provider != nil {
		o.provider(&pc)
	}
	e.provider = oauthprovider.New(pc)
	e.Instance = betterauthtest.Options{Database: betterauthtest.Database(o.database)}.New(tb, func(bc *betterauth.Config) {
		bc.Plugins = append(bc.Plugins, jwt.New(jwt.Config{}), e.provider, cimd.New(c))
		bc.Logger = slog.New(slog.NewTextHandler(e.logs, nil))
		if o.database == "" {
			bc.Database = e.tap
		}
		if o.server != nil {
			o.server(bc)
		}
	})
	e.user, e.app = e.SignIn(tb), e.Client()
	return e
}

// inTime runs a test with its own clock.
func inTime(t *testing.T, name string, f func(t *testing.T)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, f)
	})
}

// find is what the provider does for every request of a client.
func (e *env) find(ctx context.Context, id string) (*client, error) {
	return e.provider.Client(ctx, id)
}

func (e *env) want(t *testing.T, id string) *client {
	t.Helper()
	c, err := e.find(t.Context(), id)
	if err != nil || c == nil {
		t.Fatalf("no client but %v", err)
	}
	return c
}

func (e *env) wantName(t *testing.T, id, name string) {
	t.Helper()
	if c := e.want(t, id); *c.Name != name {
		t.Errorf("client is %q, want %q", *c.Name, name)
	}
}

func description(err error) string {
	if e, ok := errors.AsType[*betterauth.Error](err); ok {
		s, _ := e.Extra["error_description"].(string)
		return s
	}
	return ""
}

func wantRefused(t *testing.T, err error, code int, name, reason string) {
	t.Helper()
	e, ok := errors.AsType[*betterauth.Error](err)
	if !ok || e.Status != code || oauthprovider.ErrorCode(err) != name || description(err) != reason {
		t.Errorf("error is %v (%s)\nwant %d %s (%s)", err, description(err), code, name, reason)
	}
}

const (
	noAnswer = "Failed to fetch metadata document (network error or redirect blocked)"
	timedOut = "Metadata document fetch timed out after 5000ms"
	paused   = "metadata document fetch is within the per-client minimum interval"
)

// refused looks for a client that must not be found.
func (e *env) refused(t *testing.T, id, reason string) {
	t.Helper()
	c, err := e.find(t.Context(), id)
	if c != nil {
		t.Errorf("there is a client, but should be %q", reason)
		return
	}
	wantRefused(t, err, 400, "invalid_client", reason)
}

// busy looks for a client that a limit refuses.
func (e *env) busy(t *testing.T, id, reason string) {
	t.Helper()
	c, err := e.find(t.Context(), id)
	if c != nil {
		t.Errorf("there is a client, but should be %q", reason)
		return
	}
	wantRefused(t, err, 429, "temporarily_unavailable", reason)
}

func (e *env) fetched(t *testing.T, id string, want int) {
	t.Helper()
	if n := e.web.count(id); n != want {
		t.Errorf("%d requests for %s, want %d", n, id, want)
	}
}

// stored returns the row of a client, or nil.
func (e *env) stored(t *testing.T, id string) *client {
	t.Helper()
	c, err := e.DB().First[client](t.Context(), db.Eq("clientId", id))
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		t.Fatal(err)
	}
	return c
}

func (e *env) patch(t *testing.T, id string, set db.Patch) {
	t.Helper()
	if _, err := e.DB().Update[client](t.Context(), set, db.Eq("clientId", id)); err != nil {
		t.Fatal(err)
	}
}

func authorizePath(id string, change map[string]string) string {
	q := url.Values{}
	base := map[string]string{
		"response_type": "code", "client_id": id, "redirect_uri": callback, "scope": "openid", "state": "state-1",
		"code_challenge": oauth.CodeChallenge(verifier), "code_challenge_method": "S256",
	}
	maps.Copy(base, change)
	for name, v := range base {
		q.Set(name, v)
	}
	return "/oauth2/authorize?" + q.Encode()
}

func (e *env) authorize(t *testing.T, id string, change map[string]string) reply {
	t.Helper()
	return e.user.Open(t, authorizePath(id, change))
}

func location(t *testing.T, r reply) *url.URL {
	t.Helper()
	u, err := url.Parse(r.Location())
	if err != nil || r.Location() == "" {
		t.Fatalf("no redirect but %d %s", r.Status, r.Body)
	}
	return u
}

// code goes through the consent, if there is none yet.
func (e *env) code(t *testing.T, id string, change map[string]string) string {
	t.Helper()
	u := location(t, e.authorize(t, id, change))
	if u.Path == "/consent" {
		r := e.user.Post(t, "/oauth2/consent", object{"accept": true, "oauth_query": u.RawQuery}).Want(t, 200)
		var err error
		if u, err = url.Parse(r.Decode[oauthprovider.RedirectResult](t).URL); err != nil {
			t.Fatal(err)
		}
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatalf("no code but %s", u)
	}
	return code
}

// post sends a form like a backend.
func (e *env) post(t *testing.T, path string, form map[string]string) reply {
	t.Helper()
	body := url.Values{}
	for name, v := range form {
		body.Set(name, v)
	}
	return e.app.Post(t, path, body, func(r *http.Request) {
		for name := range r.Header {
			if strings.HasPrefix(name, "Sec-") || name == "Origin" {
				delete(r.Header, name)
			}
		}
	})
}

func (e *env) exchange(t *testing.T, id, code string, change map[string]string) reply {
	t.Helper()
	form := map[string]string{"grant_type": "authorization_code", "code": code, "redirect_uri": callback, "client_id": id, "code_verifier": verifier}
	maps.Copy(form, change)
	return e.post(t, "/oauth2/token", form)
}

// tap is a database in memory that calls a function before each statement.
type tap struct {
	mu     sync.Mutex
	before func(ctx context.Context, statement string) error
}

// on sets the function. A statement is named like "insert oauthClient".
func (t *tap) on(before func(ctx context.Context, statement string) error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.before = before
}

// next calls f before the next statement that stores a client.
func (t *tap) next(f func(ctx context.Context) error) {
	var done atomic.Bool // not a sync.Once, on which others would have to wait
	t.on(func(ctx context.Context, statement string) error {
		if (statement == "insert oauthClient" || statement == "update oauthClient") && done.CompareAndSwap(false, true) {
			return f(ctx)
		}
		return nil
	})
}

// hold stops the next statement that stores a client until the function it
// returns is called. begun is closed when there is one.
func (t *tap) hold() (begun <-chan struct{}, release func()) {
	b, r := make(chan struct{}), make(chan struct{})
	t.next(func(ctx context.Context) error {
		close(b)
		select {
		case <-r:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	return b, func() { close(r) }
}

func (t *tap) Open(ctx context.Context, o db.OpenOptions) (db.Driver, error) {
	d, err := memory.New().Open(ctx, o)
	return &tapped{d, t}, err
}

type tapped struct {
	db.Driver
	t *tap
}

func (d *tapped) run(ctx context.Context, statement string) error {
	d.t.mu.Lock()
	f := d.t.before
	d.t.mu.Unlock()
	if f == nil {
		return nil
	}
	return f(ctx, statement)
}

func (d *tapped) Begin(context.Context) (db.Tx, error) { return nil, db.ErrNoTransactions }

func (d *tapped) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	if err := d.run(ctx, "insert "+q.Table.Key); err != nil {
		return nil, err
	}
	return d.Driver.Insert(ctx, q)
}

func (d *tapped) Update(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	if err := d.run(ctx, "update "+q.Table.Key); err != nil {
		return nil, 0, err
	}
	return d.Driver.Update(ctx, q)
}

var errDatabase = errors.New("the database is gone")

// logs keeps what the server logs.
type logs struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logs) want(t *testing.T, text string) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if !strings.Contains(l.b.String(), text) {
		t.Errorf("%q was not logged but\n%s", text, l.b.String())
	}
}

// result is that of a find in another goroutine.
type result struct {
	done   chan struct{}
	client *client
	err    error
}

func (e *env) begin(ctx context.Context, id string) *result {
	r := &result{done: make(chan struct{})}
	go func() {
		defer close(r.done)
		r.client, r.err = e.find(ctx, id)
	}()
	synctest.Wait()
	return r
}

func (r *result) name(t *testing.T) string {
	t.Helper()
	<-r.done
	if r.err != nil || r.client == nil {
		t.Fatalf("no client but %v", r.err)
	}
	return *r.client.Name
}

func (r *result) pending() bool {
	synctest.Wait()
	select {
	case <-r.done:
		return false
	default:
		return true
	}
}

const minute = time.Minute

func notFound(host string) error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}}
}

var discard = log.New(io.Discard, "", 0)
