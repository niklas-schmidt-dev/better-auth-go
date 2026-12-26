package oauthprovider_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// tap is an in-memory database without transactions that calls a function
// before each statement. Tests use it to let another request happen in the
// middle of the first, and to make statements fail.
type tap struct {
	opener db.Opener // another database than an empty one
	mu     sync.Mutex
	before func(ctx context.Context, statement string) error
	done   func(statement string)
}

// on sets the function. A statement is named like "insert oauthAccessToken".
func (t *tap) on(before func(ctx context.Context, statement string) error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.before = before
}

// once calls f before the next statement with the name.
func (t *tap) once(name string, f func()) {
	var done atomic.Bool
	t.on(func(_ context.Context, statement string) error {
		if statement == name && done.CompareAndSwap(false, true) {
			f()
		}
		return nil
	})
}

// after calls f once, when the next statement with the name is done.
func (t *tap) after(name string, f func()) {
	var done atomic.Bool
	t.mu.Lock()
	defer t.mu.Unlock()
	t.done = func(statement string) {
		if statement == name && done.CompareAndSwap(false, true) {
			f()
		}
	}
}

func (t *tap) run(ctx context.Context, op string, table *db.Table) error {
	t.mu.Lock()
	f := t.before
	t.mu.Unlock()
	if f == nil {
		return nil
	}
	return f(ctx, op+" "+table.Key)
}

func (t *tap) use(c *betterauth.Config) { c.Database = t }

func (t *tap) Open(ctx context.Context, o db.OpenOptions) (db.Driver, error) {
	opener := t.opener
	if opener == nil {
		opener = memory.New()
	}
	d, err := opener.Open(ctx, o)
	return &tapped{d, t}, err
}

type tapped struct {
	db.Driver
	t *tap
}

func (d *tapped) Begin(context.Context) (db.Tx, error) { return nil, db.ErrNoTransactions }

func (d *tapped) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	if err := d.t.run(ctx, "insert", q.Table); err != nil {
		return nil, err
	}
	return d.Driver.Insert(ctx, q)
}

func (d *tapped) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	if err := d.t.run(ctx, "select", q.Table); err != nil {
		return nil, err
	}
	rows, err := d.Driver.Select(ctx, q)
	d.t.mu.Lock()
	done := d.t.done
	d.t.mu.Unlock()
	if done != nil {
		done("select " + q.Table.Key)
	}
	return rows, err
}

func (d *tapped) Update(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	if err := d.t.run(ctx, "update", q.Table); err != nil {
		return nil, 0, err
	}
	return d.Driver.Update(ctx, q)
}

func (d *tapped) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	if err := d.t.run(ctx, "delete", q.Table); err != nil {
		return nil, 0, err
	}
	return d.Driver.Delete(ctx, q)
}

var errStore = errors.New("private store details")

// logs keeps what a server logs.
type logs struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logs) use(c *betterauth.Config) {
	c.Logger = slog.New(slog.NewTextHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *logs) want(tb testing.TB, text string) {
	tb.Helper()
	if !strings.Contains(l.String(), text) {
		tb.Errorf("%q was not logged but\n%s", text, l)
	}
}

// proofKey is a client's key for DPoP.
type proofKey struct{ *jose.Key }

func newProofKey(tb testing.TB) proofKey {
	tb.Helper()
	k, err := jose.GenerateKey(jose.ES256)
	if err != nil {
		tb.Fatal(err)
	}
	return proofKey{k}
}

func (k proofKey) thumbprint(tb testing.TB) string {
	tb.Helper()
	jwk, err := k.PublicJWK()
	if err != nil {
		tb.Fatal(err)
	}
	s, err := jwk.Thumbprint()
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

func (k proofKey) proof(tb testing.TB, method, url, accessToken string) string {
	tb.Helper()
	s, err := oauth.NewDPoPProof(k.Key, oauth.DPoPProofRequest{Method: method, URL: url, AccessToken: accessToken})
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

// forToken is a request option with a new proof for the token endpoint.
func (k proofKey) forToken(tb testing.TB, e *env) betterauthtest.RequestOption {
	tb.Helper()
	return withProof(k.proof(tb, "POST", e.BaseURL+"/oauth2/token", ""))
}

func withProof(proof string) betterauthtest.RequestOption {
	return betterauthtest.WithHeader("DPoP", proof)
}

// expire ends a session without deleting it.
func (e *env) expire(tb testing.TB, sessionID string) {
	tb.Helper()
	patch[betterauth.Session](tb, e, db.Patch{"expiresAt": time.Now().Add(-time.Minute)}, db.Eq("id", sessionID))
}

// parallel runs f n times at once and returns the replies.
func parallel(n int, f func(i int) reply) []reply {
	out := make([]reply, n)
	begin := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-begin
			out[i] = f(i)
		})
	}
	close(begin)
	wg.Wait()
	return out
}

// patchConsent lets a client skip the consent.
func patchConsent(tb testing.TB, e *env, clientID string) {
	tb.Helper()
	patch[oauthprovider.Client](tb, e, db.Patch{"skipConsent": true}, db.Eq("clientId", clientID))
}

type netURL = netx.URL

// wantStartError starts a server and compares the error, "" for none.
func wantStartError(tb testing.TB, server func(c *betterauth.Config), change func(c *config), want string) {
	tb.Helper()
	c := config{LoginPage: "/login", ConsentPage: "/consent"}
	if change != nil {
		change(&c)
	}
	bc := betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Database: memory.New()}
	if !c.OpaqueTokens {
		bc.Plugins = append(bc.Plugins, jwt.New(jwt.Config{}))
	}
	bc.Plugins = append(bc.Plugins, oauthprovider.New(c))
	if server != nil {
		server(&bc)
	}
	a, err := betterauth.New(tb.Context(), bc)
	if err == nil {
		_ = a.Close(tb.Context())
	}
	if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
		tb.Errorf("error %v, want %q", err, want)
	}
}
