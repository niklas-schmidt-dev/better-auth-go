package scim_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

const (
	token      = "test-scim-token"
	otherToken = "other-scim-token"
)

// object is a JSON object.
type object = map[string]any

// list is a JSON array.
type list = []any

func person(userName string, members ...object) object {
	return with(object{"schemas": list{scim.UserSchema}, "userName": userName}, members...)
}

func team(displayName string, ids ...string) object {
	return object{"schemas": list{scim.GroupSchema}, "displayName": displayName, "members": refs(ids...)}
}

func refs(ids ...string) list {
	out := list{}
	for _, id := range ids {
		out = append(out, object{"value": id})
	}
	return out
}

func with(o object, members ...object) object {
	o = maps.Clone(o)
	for _, m := range members {
		maps.Copy(o, m)
	}
	return o
}

func patch(operations ...object) object {
	return object{"schemas": list{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": operations}
}

func replace(path string, value any) object {
	return object{"op": "replace", "path": path, "value": value}
}

func add(path string, value any) object { return object{"op": "add", "path": path, "value": value} }

func remove(path string) object { return object{"op": "remove", "path": path} }

// fixture is a server with the connections "workforce" and "other".
type fixture struct {
	*betterauthtest.Instance
	scim *scim.Plugin
	directory
}

// configure adds the default connections to a configuration.
func configure(c scim.Config) scim.Config {
	if c.Connections == nil {
		c.Connections = []scim.Connection{
			{ID: "workforce", Credentials: []scim.Credential{{ID: "primary", Token: token}}},
			{ID: "other", Credentials: []scim.Credential{{ID: "primary", Token: otherToken}}},
		}
	}
	return c
}

func start(t testing.TB, c scim.Config, change ...func(*betterauth.Config)) *fixture {
	t.Helper()
	return startWith(t, betterauthtest.Options{DisableTestUser: true}, configure(c), change...)
}

func startWith(t testing.TB, o betterauthtest.Options, c scim.Config, change ...func(*betterauth.Config)) *fixture {
	t.Helper()
	p := scim.New(c)
	srv := o.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) { c.Plugins = append(c.Plugins, p) }}, change...)...)
	f := &fixture{Instance: srv, scim: p}
	f.directory = f.as(token)
	return f
}

// directory sends requests with a token.
type directory struct {
	client *betterauthtest.Client
	token  string
}

func (f *fixture) as(token string) directory { return directory{f.Client(), token} }

func (d directory) send(t testing.TB, method, path string, body any) *betterauthtest.Reply {
	t.Helper()
	var opts []betterauthtest.RequestOption
	if d.token != "" {
		opts = append(opts, betterauthtest.WithHeader("Authorization", "Bearer "+d.token))
	}
	if body != nil {
		opts = append(opts, betterauthtest.WithHeader("Content-Type", "application/scim+json"))
	}
	return d.client.Do(t, method, "/scim/v2"+path, body, opts...)
}

// create returns the id of a new resource.
func (d directory) create(t testing.TB, path string, body object) string {
	t.Helper()
	return d.send(t, http.MethodPost, path, body).Want(t, http.StatusCreated).Decode[object](t)["id"].(string)
}

func (d directory) get(t testing.TB, path string) object {
	t.Helper()
	return d.send(t, http.MethodGet, path, nil).Want(t, http.StatusOK).Decode[object](t)
}

func (d directory) patch(t testing.TB, path string, operations ...object) object {
	t.Helper()
	return d.send(t, http.MethodPatch, path, patch(operations...)).Want(t, http.StatusOK).Decode[object](t)
}

// wantError checks a SCIM error. An empty type means that there must be none.
func wantError(t testing.TB, res *betterauthtest.Reply, status int, typ, detail string) {
	t.Helper()
	res.Want(t, status)
	if got := res.Header.Get("Content-Type"); got != "application/scim+json" {
		t.Errorf("Content-Type is %q", got)
	}
	body := res.Decode[object](t)
	want := object{"schemas": list{"urn:ietf:params:scim:api:messages:2.0:Error"}, "status": strconv.Itoa(status), "detail": detail}
	if typ != "" {
		want["scimType"] = typ
	}
	if !equal(body, want) {
		t.Errorf("got  %v\nwant %v", body, want)
	}
}

// credentials returns what a call from Go needs to act as a connection.
func credentials(token string) betterauth.CallOption {
	return betterauth.WithHeader(http.Header{"Authorization": {"Bearer " + token}})
}

// rows returns all rows of a table.
func rows[T db.Model](t testing.TB, f *fixture, where ...db.Query) []T {
	t.Helper()
	list, err := f.DB().Find[T](context.WithoutCancel(t.Context()), append(where, db.NoLimit())...)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// row returns the only row of a table.
func row[T db.Model](t testing.TB, f *fixture, where ...db.Query) T {
	t.Helper()
	list := rows[T](t, f, where...)
	if len(list) != 1 {
		t.Fatalf("%s has %d rows, want 1", (*new(T)).TableKey(), len(list))
	}
	return list[0]
}

func insert[T db.Model](t testing.TB, f *fixture, v *T) *T {
	t.Helper()
	if err := f.DB().InsertWithID(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	return v
}

// user stores a user of the application.
func (f *fixture) user(t testing.TB, email string) *betterauth.User {
	t.Helper()
	u := &betterauth.User{Email: email, Name: "Existing", EmailVerified: true}
	if err := f.Users.Create(t.Context(), u, betterauth.ProvisioningSource{Method: "test"}); err != nil {
		t.Fatal(err)
	}
	return u
}

func (f *fixture) session(t testing.TB, userID string) *betterauth.Session {
	t.Helper()
	s, err := f.Sessions.Create(t.Context(), betterauth.SessionParams{UserID: userID})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// tracer calls a function before every statement: "create", "find", "count",
// "update" or "delete" with the key of the table.
type tracer struct {
	db.Opener
	// maxValues makes statements fail that bind more values, as old versions of
	// SQLite do.
	maxValues int

	mu     sync.Mutex
	before func(ctx context.Context, op, table string) error
	// selected has the columns of the last read of each table.
	selected map[string][]string
}

func countValues(where []db.Cond) int {
	n := 0
	for _, c := range where {
		if values, ok := c.Value.([]any); ok {
			n += len(values)
		} else {
			n++
		}
		n += countValues(c.Group)
	}
	return n
}

func (o *tracer) set(f func(ctx context.Context, op, table string) error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.before = f
}

func (o *tracer) call(ctx context.Context, op string, t *db.Table, where []db.Cond) error {
	if n := countValues(where); o.maxValues > 0 && n > o.maxValues {
		return fmt.Errorf("too many SQL variables: %d", n)
	}
	o.mu.Lock()
	f := o.before
	o.mu.Unlock()
	if f == nil {
		return nil
	}
	return f(ctx, op, t.Key)
}

func (o *tracer) note(q *db.Select) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.selected == nil {
		o.selected = map[string][]string{}
	}
	names := make([]string, len(q.Columns))
	for i, c := range q.Columns {
		names[i] = c.Name
	}
	o.selected[q.Table.Key] = names
}

func (o *tracer) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	d, err := o.Opener.Open(ctx, opts)
	return &tracedDriver{d, o}, err
}

type tracedDriver struct {
	db.Driver
	o *tracer
}

func (d *tracedDriver) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	if err := d.o.call(ctx, "create", q.Table, nil); err != nil {
		return nil, err
	}
	return d.Driver.Insert(ctx, q)
}

func (d *tracedDriver) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	if err := d.o.call(ctx, "find", q.Table, q.Where); err != nil {
		return nil, err
	}
	d.o.note(q)
	return d.Driver.Select(ctx, q)
}

func (d *tracedDriver) Count(ctx context.Context, t *db.Table, where []db.Cond) (int64, error) {
	if err := d.o.call(ctx, "count", t, where); err != nil {
		return 0, err
	}
	return d.Driver.Count(ctx, t, where)
}

func (d *tracedDriver) Update(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	if err := d.o.call(ctx, "update", q.Table, q.Where); err != nil {
		return nil, 0, err
	}
	return d.Driver.Update(ctx, q)
}

func (d *tracedDriver) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	if err := d.o.call(ctx, "delete", q.Table, q.Where); err != nil {
		return nil, 0, err
	}
	return d.Driver.Delete(ctx, q)
}

func (d *tracedDriver) Begin(ctx context.Context) (db.Tx, error) {
	tx, err := d.Driver.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &tracedTx{tracedDriver{tx, d.o}, tx}, nil
}

type tracedTx struct {
	tracedDriver
	tx db.Tx
}

func (t *tracedTx) Commit(ctx context.Context) error   { return t.tx.Commit(ctx) }
func (t *tracedTx) Rollback(ctx context.Context) error { return t.tx.Rollback(ctx) }

// once returns a function that runs f for the first statement of a kind.
func once(op, table string, f func(ctx context.Context) error) func(ctx context.Context, op, table string) error {
	var done atomic.Bool // f may run the same kind of statement
	return func(ctx context.Context, o, tbl string) error {
		if o == op && tbl == table && done.CompareAndSwap(false, true) {
			return f(db.WithoutTx(ctx))
		}
		return nil
	}
}

func sorted[T interface{ ~string }](v []T) []T { return slices.Sorted(slices.Values(v)) }

func equal(a, b any) bool { return reflect.DeepEqual(normal(a), normal(b)) }

// normal turns Go values into those that JSON decoding returns.
func normal(v any) any {
	text, err := jsonx.Marshal(v)
	if err != nil {
		panic(err)
	}
	out, err := jsonx.Decode(text)
	if err != nil {
		panic(err)
	}
	return out
}

func asSCIM(err error) (*scim.Error, bool) { return errors.AsType[*scim.Error](err) }

func refuseEve(_ context.Context, src betterauth.Provisioning) error {
	u := src.User
	if src.Method != "scim" || strings.HasPrefix(u.Email, "eve@") {
		return &betterauth.Rejection{Reason: "no_eve", Description: "Nobody called Eve"}
	}
	return nil
}

func rawJSON(text string) betterauthtest.Raw {
	return betterauthtest.Raw{ContentType: "application/scim+json", Data: text}
}

func authorized(token string) betterauthtest.RequestOption {
	return betterauthtest.WithHeader("Authorization", "Bearer "+token)
}

// epoch is a time at which nothing was written, and the first that MySQL stores.
var epoch = time.Unix(1, 0).UTC()

// everyoneIs gives members of all Groups one role.
func everyoneIs(role string) scim.Projection {
	return scim.Projection{
		MapRoles:   func(context.Context, scim.RoleMapping) ([]string, error) { return []string{role}, nil },
		RoleExists: func(context.Context, scim.RoleQuery) (bool, error) { return true, nil },
		Reconcile:  func(context.Context, scim.AccessState) error { return nil },
	}
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()
	text, err := jsonx.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return text
}
