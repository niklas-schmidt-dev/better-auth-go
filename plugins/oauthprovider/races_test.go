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
	configure := func(c *config) {
		anyResource(c)
		c.RevocableJWTs, c.ReuseInterval = true, 30*time.Second
	}
	r := &race{i: &interleaver{}}
	server := func(c *betterauth.Config) {
		c.EmailPassword.RevokeSessionsOnReset = true
		c.Session.CookieCache.Enabled = false
	}
	r.env = start(t, configure, options{on: on, server: func(c *betterauth.Config) {
		server(c)
		r.i.opener = c.Database
		c.Database = r.i
	}})
	r.other = start(t, configure, options{noUser: true, second: true, server: func(c *betterauth.Config) {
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
	userID  string
	client  *oauthprovider.ClientInfo
	consent *oauthprovider.Consent
	code    string
	old     *tokens // whose refresh token was rotated
	current *tokens
	also    *tokens
	sibling *tokens // of another grant of the user to the client
}

func (r *race) victim(t *testing.T, tc raceCase) *victim {
	t.Helper()
	user := betterauthtest.AddUser(t, r.Auth)
	v := &victim{race: r, userID: user.ID, browser: r.SignInAs(t, user.ID)}
	v.client = r.env.client(t, needsConsent)
	v.consent = betterauthtest.Add(t, r.Auth, &oauthprovider.Consent{
		ClientID: v.client.ClientID, UserID: &user.ID, Scopes: []string{"openid", "offline_access"}, Resources: []string{api},
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})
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
		v.old = decodeTokens(t, r.token(t, v.client, exchange(v.code)))
		v.current = decodeTokens(t, r.token(t, v.client, refresh(v.old.RefreshToken)))
	}
	if tc.legacy {
		of := db.Eq("clientId", v.client.ClientID)
		patch[oauthprovider.RefreshToken](t, r.env, db.Patch{"grantId": nil}, of)
		if tc.resource == "-" {
			patch[oauthprovider.AccessToken](t, r.env, db.Patch{"grantId": nil}, of)
		}
	}
	return v
}

type raceCase struct {
	resource string
	rotation bool // or else the redemption of a code
	legacy   bool // the tokens are from before there were grant ids
	name     string
}

func (c raceCase) String() string {
	grant, format := "code", "opaque"
	if c.rotation {
		grant = "refresh"
	}
	if c.legacy {
		grant = "refresh of an old token"
	}
	if c.resource == api {
		format = "JWT"
	}
	return format + "/" + grant + "/" + c.name
}

// revocation ends the grant of a victim on the second server. It returns what went wrong,
// and runs in another goroutine than the test.
type revocation func(t *testing.T, v *victim) string

// wide are those that end all grants of the user to the client.
var wide = map[string]bool{"consent deleted": true, "password reset": true, "client deleted": true}

var revocations = map[string]revocation{
	"code used again": func(t *testing.T, v *victim) string {
		r := v.other.token(t, v.client, exchange(v.code), v.i.revoker.request)
		if r.Status == 200 {
			// It was the first one after all. Then the other request is the second.
			v.also = decodeTokens(t, r)
			return ""
		}
		return wants(r, 400, "invalid_grant")
	},
	"consent deleted": func(t *testing.T, v *victim) string {
		b := v.other.Client()
		b.SetHeader("Cookie", v.browser.Header().Get("Cookie"))
		return wants(b.Post(t, "/oauth2/delete-consent", object{"id": v.consent.ID}, v.i.revoker.request), 200, "")
	},
	"password reset": func(_ *testing.T, v *victim) string {
		if err := v.other.ResetPassword(v.i.revoker.context(context.Background()), v.userID, "hash", nil); err != nil {
			return err.Error()
		}
		return ""
	},
	"client deleted": func(t *testing.T, v *victim) string {
		owner := v.other.Client()
		owner.SetHeader("Cookie", v.user.Header().Get("Cookie"))
		return wants(owner.Post(t, "/oauth2/delete-client", object{"client_id": v.client.ClientID}, v.i.revoker.request), 200, "")
	},
	"token revoked": func(t *testing.T, v *victim) string {
		return wants(v.other.post(t, "/oauth2/revoke", v.client, form{"token": v.current.RefreshToken}, v.i.revoker.request), 200, "")
	},
	"older token revoked": func(t *testing.T, v *victim) string {
		return wants(v.other.post(t, "/oauth2/revoke", v.client, form{"token": v.old.RefreshToken}, v.i.revoker.request), 200, "")
	},
}

func wants(r reply, status int, code string) string {
	if r.Status != status || code != "" && !strings.Contains(string(r.Body), `"`+code+`"`) {
		return fmt.Sprintf("status %d: %s", r.Status, r.Body)
	}
	return ""
}

// TestRevocationRaces ends a grant at every moment while its tokens are being issued.
// Whatever the order, none of them works afterwards. It runs on every database that has
// an address, since they differ in what a transaction sees, or only on BETTERAUTH_TEST_DB.
func TestRevocationRaces(t *testing.T) {
	t.Parallel()
	databases := []betterauthtest.Database{betterauthtest.Memory, betterauthtest.SQLite, betterauthtest.Postgres, betterauthtest.MySQL, betterauthtest.MongoDB}
	if name := os.Getenv("BETTERAUTH_TEST_DB"); name != "" {
		databases = []betterauthtest.Database{betterauthtest.Database(name)}
	}
	var cases []raceCase
	for name := range revocations {
		for _, resource := range []string{"-", api} {
			if !strings.Contains(name, "token revoked") {
				cases = append(cases, raceCase{resource, false, false, name})
			}
			cases = append(cases, raceCase{resource, true, false, name}, raceCase{resource, true, true, name})
		}
	}
	for _, on := range databases {
		for _, tc := range cases {
			t.Run(string(on)+"/"+tc.String(), func(t *testing.T) {
				t.Parallel()
				newRace(t, on).run(t, tc)
			})
		}
	}
}

func (r *race) run(t *testing.T, tc raceCase) {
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
		r.i.revoke = func() { problem = revocations[tc.name](t, v) }
		answer := r.token(t, v.client, request, r.i.issuer.request)
		close(r.i.issuer.finished)
		if r.i.issuer.left.Load() > 0 {
			return false, true
		}
		<-r.i.revoker.finished
		where := fmt.Sprintf("issuer stopped before statement %d of %q, revoker before %d of %q", first, r.i.issuer.seen, second, r.i.revoker.seen)
		if problem != "" {
			t.Errorf("%s: the revocation has failed: %s", where, problem)
		}
		// A token without a grant id does not say which grant it is from.
		v.wantEnded(t, where, answer, wide[tc.name], tc.legacy)
		return true, r.i.revoker.left.Load() <= 0
	}
	stored := 0
	for first := 1; !t.Failed(); first++ {
		if ok, _ := once(first, 0); !ok {
			if stored == 0 {
				t.Errorf("the request has only the statements %q", r.i.issuer.seen)
			}
			break
		}
		// The revoker only needs to be stopped while the tokens are being stored.
		// Without tokens nobody has to stop, and later it does the same as here.
		inserts := func(at int) bool { return at >= 0 && strings.HasPrefix(r.i.issuer.seen[at], "insert oauth") }
		if at := first - 1; !inserts(at) && !(r.i.issuer.seen[at] == "commit" && inserts(at-1)) {
			continue
		}
		stored++
		for second := 1; !t.Failed(); second++ {
			if _, ok := once(first, second); !ok {
				break
			}
		}
	}
}

// wantEnded checks that nothing of the grant works. The other grant has to go on, unless
// siblings says that it has ended as well, or nobody can tell.
func (v *victim) wantEnded(t *testing.T, where string, answer reply, siblings, either bool) {
	t.Helper()
	issued := []*tokens{}
	switch {
	case v.current == nil:
	case !either:
		issued = append(issued, v.current, v.old)
	case !isJWT(v.current.AccessToken): // nobody can revoke an old JWT
		issued = append(issued, v.current)
	}
	if v.also != nil {
		issued = append(issued, v.also)
	}
	switch answer.Status {
	case http.StatusOK: // before the revocation, or so late that the client got them
		issued = append(issued, decodeTokens(t, answer))
	case http.StatusBadRequest, http.StatusServiceUnavailable:
	case http.StatusUnauthorized: // the client is gone
		if !strings.Contains(string(answer.Body), "client not found") {
			t.Errorf("%s: answered with %d %s", where, answer.Status, answer.Body)
		}
	default:
		t.Errorf("%s: answered with %d %s", where, answer.Status, answer.Body)
	}
	active := func(tokens *tokens) bool {
		in, err := v.p.Introspect(t.Context(), tokens.AccessToken)
		if err != nil {
			t.Error(err)
		}
		return in["active"] == true
	}
	for _, tokens := range issued {
		if active(tokens) {
			t.Errorf("%s: an access token is still active", where)
		}
	}
	mine := db.Eq("userId", v.userID)
	want := 1
	if siblings {
		want = 0
	}
	refresh, access := count[oauthprovider.RefreshToken](t, v.env, mine, db.Eq("revoked", nil)), count[oauthprovider.AccessToken](t, v.env, mine)
	if refresh != want && !(either && refresh < want) {
		t.Errorf("%s: %d refresh tokens are left, want %d, answered with %d %s", where, refresh, want, answer.Status, answer.Body)
	}
	if isJWT(v.sibling.AccessToken) {
		want = 0
	}
	if access != want && !either {
		t.Errorf("%s: %d access tokens are left, want %d, answered with %d %s", where, access, want, answer.Status, answer.Body)
	}
	if !either && active(v.sibling) == siblings {
		t.Errorf("%s: the tokens of the other grant are active: %v", where, !siblings)
	}
}

// TestSessionEndRaces ends a session at every moment while tokens are being issued for
// it. No access token that was issued for the session works afterwards, while a grant
// with offline_access goes on.
func TestSessionEndRaces(t *testing.T) {
	t.Parallel()
	databases := []betterauthtest.Database{betterauthtest.Memory, betterauthtest.SQLite, betterauthtest.Postgres, betterauthtest.MySQL, betterauthtest.MongoDB}
	if name := os.Getenv("BETTERAUTH_TEST_DB"); name != "" {
		databases = []betterauthtest.Database{betterauthtest.Database(name)}
	}
	for _, on := range databases {
		for _, tc := range []raceCase{{resource: "-"}, {resource: "-", rotation: true}, {resource: api}, {resource: api, rotation: true}} {
			tc.name = "session ended"
			t.Run(string(on)+"/"+tc.String(), func(t *testing.T) {
				t.Parallel()
				newRace(t, on).endSessions(t, tc)
			})
		}
	}
}

func (r *race) endSessions(t *testing.T, tc raceCase) {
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
			problem = wants(b.Post(t, "/sign-out", object{}, r.i.revoker.request), 200, "")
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
			in, err := r.p.Introspect(t.Context(), tokens.AccessToken)
			if err != nil || in["active"] == true {
				t.Errorf("%s: answered with %d, an access token of the session is still active: %v", where, answer.Status, err)
			}
		}
		if again := r.token(t, v.client, refresh(live.RefreshToken)); again.Status != http.StatusOK {
			t.Errorf("%s: answered with %d, the grant has ended with the session: %d %s", where, answer.Status, again.Status, again.Body)
		} else if in, err := r.p.Introspect(t.Context(), decodeTokens(t, again).AccessToken); err != nil || in["active"] != true {
			t.Errorf("%s: a token from after the session is not active: %v", where, err)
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
