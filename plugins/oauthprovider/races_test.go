package oauthprovider_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// interleaver is a database that runs two requests, the issuer of tokens and the one
// who revokes them, in a chosen order: the first statements of the issuer, the first of
// the revoker, the rest of the issuer, the rest of the revoker. Beginning and committing
// a transaction count as statements. Whoever should wait goes on early if the other one
// is stuck because it needs a lock.
type interleaver struct {
	opener          db.Opener
	issuer, revoker party
	revoke          func() // starts the revoker, and returns when it has finished
}

type party struct {
	left atomic.Int64 // statements until it stops, or 0 for never
	busy atomic.Int64 // the time since which it waits for a statement, or 0
	mu   sync.Mutex
	seen []string
	// withSession says that an access token was stored with a session.
	withSession atomic.Bool

	stopped, finished chan struct{}
}

func (p *party) reset(stopBefore int) {
	p.left.Store(int64(stopBefore))
	p.busy.Store(0)
	p.withSession.Store(false)
	p.seen, p.stopped, p.finished = nil, make(chan struct{}), make(chan struct{})
}

// stuck reports whether the party waits for a lock.
func (p *party) stuck() bool {
	since := p.busy.Load()
	return since != 0 && time.Since(time.Unix(0, since)) > stuckAfter
}

const (
	// stuckAfter is how long a statement has to take to count as waiting.
	stuckAfter = 40 * time.Millisecond
	// retryingAfter is the same for all statements. MongoDB refuses them instead of
	// letting them wait, and they are repeated.
	retryingAfter = 300 * time.Millisecond
)

type partyKey struct{}

// as marks a request as one of the parties.
func (p *party) request(r *http.Request) { *r = *r.WithContext(p.context(r.Context())) }

func (p *party) context(ctx context.Context) context.Context {
	return context.WithValue(ctx, partyKey{}, p)
}

// before is called for each statement. The result says that it is done.
func (i *interleaver) before(ctx context.Context, name string) (done func()) {
	p, _ := ctx.Value(partyKey{}).(*party)
	if p == nil {
		return func() {}
	}
	p.mu.Lock()
	p.seen = append(p.seen, name)
	p.mu.Unlock()
	if p.left.Load() > 0 && p.left.Add(-1) == 0 {
		other, until := &i.revoker, []chan struct{}{i.revoker.stopped, i.revoker.finished}
		if p == &i.issuer {
			go func() { defer close(other.finished); i.revoke() }()
		} else {
			close(p.stopped)
			other = &i.issuer
			until = []chan struct{}{i.issuer.finished, i.issuer.finished}
		}
		retrying := time.After(retryingAfter)
		for waiting := true; waiting && !other.stuck(); {
			select {
			case <-until[0]:
				waiting = false
			case <-until[1]:
				waiting = false
			case <-retrying:
				waiting = false
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	p.busy.Store(time.Now().UnixNano())
	return func() { p.busy.Store(0) }
}

func (i *interleaver) Open(ctx context.Context, o db.OpenOptions) (db.Driver, error) {
	d, err := i.opener.Open(ctx, o)
	w := &interleaved{d, i}
	m, ok := d.(db.Migrator)
	if !ok {
		return w, err
	}
	if ids, ok := d.(db.IDGenerator); ok {
		return identified{migrated{w, m}, ids}, err
	}
	return migrated{w, m}, err
}

type interleaved struct {
	db.Driver
	i *interleaver
}

func (d *interleaved) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	if p, _ := ctx.Value(partyKey{}).(*party); p != nil && q.Table.Key == "oauthAccessToken" {
		p.withSession.Store(slices.ContainsFunc(q.Values, func(a db.Assign) bool { return a.Column.Name == "sessionId" && a.Value != nil }))
	}
	defer d.i.before(ctx, "insert "+q.Table.Key)()
	return d.Driver.Insert(ctx, q)
}

func (d *interleaved) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	defer d.i.before(ctx, "select "+q.Table.Key)()
	return d.Driver.Select(ctx, q)
}

func (d *interleaved) Count(ctx context.Context, t *db.Table, where []db.Cond) (int64, error) {
	defer d.i.before(ctx, "count "+t.Key)()
	return d.Driver.Count(ctx, t, where)
}

func (d *interleaved) Update(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	defer d.i.before(ctx, "update "+q.Table.Key)()
	return d.Driver.Update(ctx, q)
}

func (d *interleaved) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	defer d.i.before(ctx, "delete "+q.Table.Key)()
	return d.Driver.Delete(ctx, q)
}

func (d *interleaved) Begin(ctx context.Context) (db.Tx, error) {
	defer d.i.before(ctx, "begin")()
	tx, err := d.Driver.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &interleavedTx{interleaved{tx, d.i}, tx}, nil
}

// Drivers have more abilities, which the wrapped one must not lose or gain.
type (
	migrated struct {
		*interleaved
		m db.Migrator
	}
	identified struct {
		migrated
		db.IDGenerator
	}
)

func (d migrated) PlanMigration(ctx context.Context) (*db.Migration, error) {
	return d.m.PlanMigration(ctx)
}

type interleavedTx struct {
	interleaved
	tx db.Tx
}

func (t *interleavedTx) Commit(ctx context.Context) error {
	defer t.i.before(ctx, "commit")()
	return t.tx.Commit(ctx)
}

func (t *interleavedTx) Rollback(ctx context.Context) error { return t.tx.Rollback(ctx) }

// race has two servers on one database: tokens are issued by the first and revoked by
// the second.
type race struct {
	*env
	other *env
	i     *interleaver
}

func newRace(t *testing.T, on betterauthtest.Database) *race {
	r := &race{i: &interleaver{}}
	server := func(c *betterauth.Config) { c.Session.CookieCache.Enabled = false }
	r.env = start(t, anyResource, options{on: on, server: func(c *betterauth.Config) {
		server(c)
		r.i.opener = c.Database
		c.Database = r.i
	}})
	r.other = start(t, anyResource, options{noUser: true, second: true, server: func(c *betterauth.Config) {
		server(c)
		c.Database = r.i
	}})
	return r
}

// victim is what the attempts of a race are about. Every one has a user and a client of
// its own.
type victim struct {
	*race
	browser browser
	client  *oauthprovider.ClientInfo
	code    string
	current *tokens
	sibling *tokens // of another grant of the user to the client
}

func (r *race) victim(t *testing.T, tc raceCase) *victim {
	t.Helper()
	v := &victim{race: r, browser: r.SignInAs(t, betterauthtest.AddUser(t, r.Auth).ID), client: r.env.client(t)}
	code := func() string {
		u := r.open(t, v.browser, v.client, params{"scope": "openid offline_access", "resource": tc.resource})
		code := u.Query().Get("code")
		if code == "" {
			t.Fatalf("no code but %s", u)
		}
		return code
	}
	v.sibling = decodeTokens(t, r.token(t, v.client, exchange(code())))
	v.code = code()
	if tc.rotation {
		v.current = decodeTokens(t, r.token(t, v.client, exchange(v.code)))
	}
	return v
}

type raceCase struct {
	resource string
	rotation bool // or else the redemption of a code
}

func (c raceCase) String() string {
	grant, format := "code", "opaque"
	if c.rotation {
		grant = "refresh"
	}
	if c.resource == api {
		format = "JWT"
	}
	return format + "/" + grant
}

func isJWT(token string) bool { return strings.Count(token, ".") == 2 }

func wants(r reply, status int, code string) string {
	if r.Status != status || code != "" && !strings.Contains(string(r.Body), `"`+code+`"`) {
		return fmt.Sprintf("status %d: %s", r.Status, r.Body)
	}
	return ""
}

// TestSessionEndRaces ends a session at every moment while tokens are being issued for
// it. No access token that was issued for the session works afterwards, while a grant
// with offline_access goes on. It runs on every database that has an address, since they
// differ in what a transaction sees, or only on BETTERAUTH_TEST_DB.
func TestSessionEndRaces(t *testing.T) {
	t.Parallel()
	databases := []betterauthtest.Database{betterauthtest.Memory, betterauthtest.SQLite, betterauthtest.Postgres, betterauthtest.MySQL, betterauthtest.MongoDB}
	if name := os.Getenv("BETTERAUTH_TEST_DB"); name != "" {
		databases = []betterauthtest.Database{betterauthtest.Database(name)}
	}
	for _, on := range databases {
		for _, tc := range []raceCase{{resource: "-"}, {resource: "-", rotation: true}, {resource: api}, {resource: api, rotation: true}} {
			t.Run(string(on)+"/"+tc.String(), func(t *testing.T) {
				t.Parallel()
				newRace(t, on).endSessions(t, tc)
			})
		}
	}
}

func (r *race) endSessions(t *testing.T, tc raceCase) {
	// once returns false if the issuer or the revoker has fewer statements.
	once := func(first, second int) (issuer, revoker bool) {
		v := r.victim(t, tc)
		request := exchange(v.code)
		if tc.rotation {
			request = refresh(v.current.RefreshToken)
		}
		problem := ""
		r.i.issuer.reset(first)
		r.i.revoker.reset(second)
		r.i.revoke = func() {
			b := r.other.Client()
			b.SetHeader("Cookie", v.browser.Header().Get("Cookie"))
			problem = wants(b.Post(t, "/sign-out", map[string]any{}, r.i.revoker.request), 200, "")
		}
		answer := r.token(t, v.client, request, r.i.issuer.request)
		close(r.i.issuer.finished)
		if r.i.issuer.left.Load() > 0 {
			return false, true
		}
		<-r.i.revoker.finished
		where := fmt.Sprintf("issuer stopped before statement %d of %q, revoker before %d of %q", first, r.i.issuer.seen, second, r.i.revoker.seen)
		if problem != "" {
			t.Errorf("%s: signing out has failed: %s", where, problem)
		}
		dead, live := []*tokens{v.sibling}, v.sibling
		if tc.rotation {
			dead, live = append(dead, v.current), v.current
		}
		switch answer.Status {
		case http.StatusOK:
			issued := decodeTokens(t, answer)
			live = issued
			if r.i.issuer.withSession.Load() || isJWT(issued.AccessToken) && claimsOf(t, issued.AccessToken)["sid"] != nil {
				dead = append(dead, issued)
			}
		case http.StatusBadRequest, http.StatusServiceUnavailable:
		default:
			t.Errorf("%s: answered with %d %s", where, answer.Status, answer.Body)
		}
		for _, tokens := range dead {
			if in := r.introspect(t, v.client, tokens.AccessToken); in["active"] == true {
				t.Errorf("%s: answered with %d, an access token of the session is still active", where, answer.Status)
			}
		}
		if again := r.token(t, v.client, refresh(live.RefreshToken)); again.Status != http.StatusOK {
			t.Errorf("%s: answered with %d, the grant has ended with the session: %d %s", where, answer.Status, again.Status, again.Body)
		} else if in := r.introspect(t, v.client, decodeTokens(t, again).AccessToken); in["active"] != true {
			t.Errorf("%s: a token from after the session is not active", where)
		}
		return true, r.i.revoker.left.Load() <= 0
	}
	for first := 1; !t.Failed(); first++ {
		if ok, _ := once(first, 0); !ok {
			break
		}
		for second := 1; !t.Failed(); second++ {
			if _, ok := once(first, second); !ok {
				break
			}
		}
	}
}

// TestRowsGoneDuringIssuance deletes what new tokens refer to right before they are
// stored. Databases with foreign keys refuse them then, which is no failure of the server.
func TestRowsGoneDuringIssuance(t *testing.T) {
	t.Parallel()
	var between func()
	e := start(t, func(c *config) {
		c.GenerateRefreshToken = func(context.Context) (string, error) {
			if f := between; f != nil {
				between = nil
				f()
			}
			return secret.RandomString(32), nil
		}
	})
	const ended = "grant revoked during token issuance"
	endSession := func(t *testing.T, user, _ string) { remove[betterauth.Session](t, e, db.Eq("userId", user)) }
	for name, tc := range map[string]struct {
		gone              func(t *testing.T, user, client string)
		rotation          bool
		status            int
		code, description string
	}{
		"session of a code":    {endSession, false, 400, "invalid_request", "session no longer exists"},
		"session of a refresh": {endSession, true, 503, "temporarily_unavailable", ""},
		"user":                 {func(t *testing.T, user, _ string) { remove[betterauth.User](t, e, db.Eq("id", user)) }, false, 400, "invalid_grant", ended},
		"client":               {func(t *testing.T, _, client string) { remove[oauthprovider.Client](t, e, db.Eq("clientId", client)) }, false, 400, "invalid_grant", ended},
	} {
		t.Run(name, func(t *testing.T) {
			// Without foreign keys only the session is looked up again: whoever has ended it
			// may have ended the grants of the user as well.
			if d := e.DB().Driver().Name(); d != "sqlite" && d != "postgres" && name != "session of a code" {
				t.Skip("without foreign keys the tokens are stored")
			}
			user := betterauthtest.AddUser(t, e.Auth).ID
			c := e.client(t)
			request := exchange(e.open(t, e.SignInAs(t, user), c, params{"scope": "openid offline_access"}).Query().Get("code"))
			if tc.rotation {
				request = refresh(decodeTokens(t, e.token(t, c, request)).RefreshToken)
			}
			between = func() { tc.gone(t, user, c.ClientID) }
			wantError(t, e.token(t, c, request), tc.status, tc.code, tc.description)
			if !tc.rotation {
				if n := count[oauthprovider.RefreshToken](t, e, db.Eq("userId", user)) + count[oauthprovider.AccessToken](t, e, db.Eq("userId", user)); n != 0 {
					t.Errorf("%d tokens are stored", n)
				}
				return
			}
			// The grant goes on without the session, and nothing was used up.
			if in := e.introspect(t, c, decodeTokens(t, e.token(t, c, request)).AccessToken); in["active"] != true || in["sid"] != nil {
				t.Errorf("the next access token is %v", in)
			}
		})
	}
}
