package scim_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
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
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

// recorder is an application that keeps the access it is told to give.
type recorder struct {
	mu     sync.Mutex
	states []scim.AccessState
	fail   func(scim.AccessState) error
}

func (r *recorder) reconcile(_ context.Context, s scim.AccessState) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states = append(r.states, s)
	if r.fail != nil {
		return r.fail(s)
	}
	return nil
}

func (r *recorder) take() []scim.AccessState {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.states
	r.states = nil
	return s
}

func (r *recorder) users() (ids []string) {
	for _, s := range r.take() {
		ids = append(ids, s.UserID)
	}
	return sorted(ids)
}

// byName maps a Group to a role of its name, unless that starts with "no".
func byName(r *recorder) scim.Projection {
	return scim.Projection{
		MapRoles: func(_ context.Context, m scim.RoleMapping) ([]string, error) {
			return []string{strings.ToLower(m.Group.DisplayName), " " + strings.ToLower(m.Group.DisplayName) + " ", ""}, nil
		},
		RoleExists: func(_ context.Context, q scim.RoleQuery) (bool, error) { return !strings.HasPrefix(q.Role, "no"), nil },
		Reconcile:  r.reconcile,
	}
}

func roles(grants []scim.GrantRow) (roles []string) {
	for _, g := range grants {
		roles = append(roles, g.Role)
	}
	return sorted(roles)
}

func quiet(c *betterauth.Config) { c.OnError.Handle = func(context.Context, error) {} }

func TestRoles(t *testing.T) {
	t.Parallel()
	app := &recorder{}
	var mapped []scim.RoleMapping
	projection := byName(app)
	inner := projection.MapRoles
	projection.MapRoles = func(ctx context.Context, m scim.RoleMapping) ([]string, error) {
		mapped = append(mapped, m)
		if !db.InTransaction(ctx) {
			t.Error("MapRoles runs outside the transaction")
		}
		return inner(ctx, m)
	}
	f := start(t, scim.Config{Projection: projection, Connections: []scim.Connection{{ID: "workforce", ProvisioningDomainID: "acme", Credentials: []scim.Credential{{ID: "a", Token: token}}}}})
	id := f.create(t, "/Users", person("a@example.com"))
	user := row[betterauth.User](t, f).ID
	if s := app.take(); len(s) != 1 || s[0].ProvisioningDomainID != "acme" || s[0].UserID != user || !s[0].Active || len(s[0].Grants) != 0 ||
		!slices.Equal(s[0].Sources, []scim.Source{{ID: id, ConnectionID: "workforce", ProvisioningDomainID: "acme", Active: true}}) {
		t.Errorf("without Groups: %+v", s)
	}
	group := f.create(t, "/Groups", with(team("Admin", id), object{"externalId": "ext"}))
	f.create(t, "/Groups", team("Nobody", id))
	source := scim.GroupSource{ID: group, ExternalID: "ext", DisplayName: "Admin"}
	if mapped[0] != (scim.RoleMapping{ConnectionID: "workforce", ProvisioningDomainID: "acme", SCIMUserID: id, UserID: user, Group: source}) {
		t.Errorf("mapped %+v", mapped[0])
	}
	states := app.take()
	if last := states[len(states)-1]; !slices.Equal(last.Grants, []scim.Grant{{Role: "admin", Group: source}}) {
		t.Errorf("grants %+v", last.Grants)
	}
	g := row[scim.GrantRow](t, f)
	if g.Role != "admin" || g.SourceID != group || g.SourceKind != "group" || *g.SourceValue != "ext" || g.UserID != user || g.SCIMUserID != id || g.ConnectionID != "workforce" || g.ProvisioningDomainID != "acme" {
		t.Errorf("stored %+v", g)
	}

	// The role follows the name of the Group, the member and whether the User is
	// active. A grant that stays is not written again.
	f.patch(t, "/Groups/"+group, replace("externalId", "other"))
	if again := row[scim.GrantRow](t, f); !equal(again, g) {
		t.Errorf("the grant was written again: %+v", again)
	}
	f.patch(t, "/Groups/"+group, replace("displayName", "Editor"))
	if got := roles(rows[scim.GrantRow](t, f)); !slices.Equal(got, []string{"editor"}) {
		t.Errorf("after the rename: %v", got)
	}
	f.patch(t, "/Users/"+id, replace("active", false))
	states = app.take()
	if last := states[len(states)-1]; last.Active || len(last.Grants) != 0 || last.Sources[0].Active || len(rows[scim.GrantRow](t, f)) != 0 {
		t.Errorf("inactive: %+v", last)
	}
	f.patch(t, "/Users/"+id, replace("active", true))
	if got := roles(rows[scim.GrantRow](t, f)); !slices.Equal(got, []string{"editor"}) {
		t.Errorf("active again: %v", got)
	}
	f.send(t, "DELETE", "/Groups/"+group, nil).Want(t, 204)
	states = app.take()
	if last := states[len(states)-1]; !last.Active || len(last.Grants) != 0 || len(rows[scim.GrantRow](t, f)) != 0 {
		t.Errorf("without the Group: %+v", last)
	}
	f.send(t, "DELETE", "/Users/"+id, nil).Want(t, 204)
	if s := app.take(); len(s) != 1 || s[0].Active || len(s[0].Sources) != 0 || s[0].UserID != user {
		t.Errorf("without the User: %+v", s)
	}
}

// Two connections of one domain add up.
func TestRolesOfTwoConnections(t *testing.T) {
	t.Parallel()
	app := &recorder{}
	var user string
	f := start(t, scim.Config{
		Projection: byName(app),
		Identity:   scim.Identity{Resolve: func(context.Context, scim.ResolveInput) (*scim.Link, error) { return &scim.Link{UserID: user}, nil }},
		Connections: []scim.Connection{
			{ID: "one", ProvisioningDomainID: "acme", Credentials: []scim.Credential{{ID: "a", Token: token}}},
			{ID: "two", ProvisioningDomainID: "acme", Credentials: []scim.Credential{{ID: "a", Token: otherToken}}},
		},
	})
	user = f.user(t, "a@example.com").ID
	other := f.as(otherToken)
	first, second := f.create(t, "/Users", person("a@one.example")), other.create(t, "/Users", person("a@two.example"))
	f.create(t, "/Groups", team("Admin", first))
	other.create(t, "/Groups", team("Editor", second))
	last := func() scim.AccessState {
		states := app.take()
		return states[len(states)-1]
	}
	if s := last(); len(s.Grants) != 2 || len(s.Sources) != 2 || !slices.IsSortedFunc(s.Sources, func(a, b scim.Source) int { return cmp.Compare(a.ID, b.ID) }) {
		t.Errorf("both: %+v", s)
	}
	f.patch(t, "/Users/"+first, replace("active", false))
	if s := last(); !s.Active || len(s.Grants) != 1 || s.Grants[0].Role != "editor" {
		t.Errorf("one inactive: %+v", s)
	}
	if got := roles(rows[scim.GrantRow](t, f)); !slices.Equal(got, []string{"editor"}) {
		t.Errorf("stored %v", got)
	}
}

func TestProjectionFails(t *testing.T) {
	t.Parallel()
	app := &recorder{}
	projection := byName(app)
	var mapErr, existsErr error
	mapRoles, exists := projection.MapRoles, projection.RoleExists
	projection.MapRoles = func(ctx context.Context, m scim.RoleMapping) ([]string, error) {
		if mapErr != nil {
			return nil, mapErr
		}
		return mapRoles(ctx, m)
	}
	projection.RoleExists = func(ctx context.Context, q scim.RoleQuery) (bool, error) {
		if existsErr != nil {
			return false, existsErr
		}
		return exists(ctx, q)
	}
	f := start(t, scim.Config{Projection: projection}, quiet)
	id := f.create(t, "/Users", person("a@example.com"))
	group := f.create(t, "/Groups", team("Team"))
	boom := errors.New("secret details")

	app.fail = func(scim.AccessState) error { return boom }
	const detail = "SCIM projection reconciliation failed"
	wantError(t, f.send(t, "POST", "/Users", person("b@example.com")), 500, "", detail)
	wantError(t, f.send(t, "PATCH", "/Groups/"+group, patch(add("members", refs(id)))), 500, "", detail)
	wantError(t, f.send(t, "PUT", "/Groups/"+group, team("Renamed", id)), 500, "", detail)
	wantError(t, f.send(t, "DELETE", "/Users/"+id, nil), 500, "", detail)
	app.fail = nil
	mapErr = boom
	wantError(t, f.send(t, "PATCH", "/Groups/"+group, patch(add("members", refs(id)))), 500, "", "SCIM role mapping failed")
	mapErr, existsErr = nil, boom
	wantError(t, f.send(t, "PATCH", "/Groups/"+group, patch(add("members", refs(id)))), 500, "", "SCIM role validation failed")
	existsErr = betterauth.StatusError(409, "Not now")
	wantError(t, f.send(t, "PATCH", "/Groups/"+group, patch(add("members", refs(id)))), 409, "", "Not now")

	if u, a, m, s := len(rows[scim.UserRow](t, f)), len(rows[betterauth.User](t, f)), len(rows[scim.MemberRow](t, f)), len(rows[scim.SubjectRow](t, f)); u != 1 || a != 1 || m != 0 || s != 1 {
		t.Errorf("%d Users, %d users, %d members and %d subjects", u, a, m, s)
	}
	checkMembers(t, f.get(t, "/Groups/"+group), object{"displayName": "Team"})
}

func decommission(t testing.TB, f *fixture, connection, domain string) *scim.DecommissionResult {
	t.Helper()
	res, err := f.scim.API.Decommission.Call(t.Context(), scim.DecommissionInput{ConnectionID: connection, ProvisioningDomainID: domain})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestDecommission(t *testing.T) {
	t.Parallel()
	app := &recorder{}
	var lifecycle []scim.LifecycleState
	var user string
	f := start(t, scim.Config{
		Projection: byName(app),
		Identity: scim.Identity{
			Resolve: func(context.Context, scim.ResolveInput) (*scim.Link, error) {
				return &scim.Link{UserID: user}, nil
			},
			Reconcile: func(_ context.Context, s scim.LifecycleState) error { lifecycle = append(lifecycle, s); return nil },
		},
		Connections: []scim.Connection{
			{ID: "one", ProvisioningDomainID: "acme", Credentials: []scim.Credential{{ID: "a", Token: token}}},
			{ID: "two", ProvisioningDomainID: "acme", Credentials: []scim.Credential{{ID: "a", Token: otherToken}}},
		},
	})
	user = f.user(t, "a@example.com").ID
	other := f.as(otherToken)
	first, second := f.create(t, "/Users", person("a@one.example")), other.create(t, "/Users", person("a@two.example"))
	f.create(t, "/Groups", team("Admin", first))
	other.create(t, "/Groups", team("Editor", second))
	f.session(t, user)

	res := decommission(t, f, "one", "")
	if res.Status != scim.Complete || res.ProvisioningDomainID != "acme" || res.ReconciledUsers != 1 || res.Batches != 1 || res.RetryAfter != nil || res.CompletedAt == nil || res.DecommissionedAt == nil {
		t.Errorf("result %+v", res)
	}
	if last := lifecycle[len(lifecycle)-1]; !last.Active || len(last.Sources) != 1 || last.Sources[0].ID != second {
		t.Errorf("lifecycle %+v", last)
	}
	if n := len(rows[betterauth.Session](t, f)); n != 1 {
		t.Errorf("%d sessions of a user who is active elsewhere", n)
	}
	if got := roles(rows[scim.GrantRow](t, f)); !slices.Equal(got, []string{"editor"}) {
		t.Errorf("grants %v", got)
	}
	wantError(t, f.send(t, "GET", "/Users", nil), 401, "", "SCIM connection is decommissioned")

	// The other connection goes on, and nothing brings the retired one back.
	other.patch(t, "/Users/"+second, replace("displayName", "New"))
	if _, err := f.scim.API.Reconcile.Call(t.Context(), scim.ReconcileInput{ProvisioningDomainID: "acme"}); err != nil {
		t.Fatal(err)
	}
	if got := roles(rows[scim.GrantRow](t, f)); !slices.Equal(got, []string{"editor"}) {
		t.Errorf("grants %v", got)
	}
	if again := decommission(t, f, "one", "acme"); !equal(again, res) {
		t.Errorf("again: %+v, want %+v", again, res)
	}
	if n := len(rows[scim.UserRow](t, f)) + len(rows[scim.GroupRow](t, f)) + len(rows[scim.MemberRow](t, f)); n != 6 {
		t.Errorf("%d resources are left", n)
	}
	decommission(t, f, "two", "")
	if last := lifecycle[len(lifecycle)-1]; last.Active || len(last.Sources) != 0 || len(rows[betterauth.Session](t, f)) != 0 || len(rows[scim.GrantRow](t, f)) != 0 {
		t.Errorf("after both: %+v", last)
	}
}

func TestDecommissionWithoutProjection(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	id := f.create(t, "/Users", person("a@example.com"))
	user := row[betterauth.User](t, f)
	f.session(t, user.ID)
	insert(t, f, &scim.GrantRow{ID: "stale", ConnectionID: "workforce", ProvisioningDomainID: "workforce", SCIMUserID: id, UserID: user.ID, SourceKind: "group", SourceID: "old", Role: "old", Key: "stale", CreatedAt: epoch, UpdatedAt: epoch})
	decommission(t, f, "workforce", "")
	if s := row[scim.SubjectRow](t, f); s.ProfileSourceID != nil || len(rows[betterauth.Session](t, f)) != 0 || len(rows[scim.GrantRow](t, f)) != 0 || len(rows[scim.UserRow](t, f)) != 1 {
		t.Errorf("subject %+v", s)
	}
	if _, err := f.scim.API.Reconcile.Call(t.Context(), scim.ReconcileInput{ProvisioningDomainID: "workforce"}); err == nil || !strings.Contains(err.Error(), "Projection is not set") {
		t.Errorf("Reconcile: %v", err)
	}
}

func TestDecommissionUnused(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	_, err := f.scim.API.Decommission.Call(t.Context(), scim.DecommissionInput{ConnectionID: "workforce"})
	if !errors.Is(err, scim.ErrUnknownConnection) || len(rows[scim.ConnectionRow](t, f)) != 0 {
		t.Errorf("without a domain: %v", err)
	}
	res := decommission(t, f, "workforce", "workforce")
	if res.Status != scim.Complete || res.Batches != 0 || res.CompletedAt == nil {
		t.Errorf("result %+v", res)
	}
	if again := decommission(t, f, "workforce", "workforce"); !equal(again, res) || !equal(decommission(t, f, "workforce", ""), res) {
		t.Errorf("again: %+v", again)
	}
	if _, err := f.scim.API.Decommission.Call(t.Context(), scim.DecommissionInput{ConnectionID: "workforce", ProvisioningDomainID: "elsewhere"}); !errors.Is(err, scim.ErrDomainMismatch) {
		t.Errorf("another domain: %v", err)
	}
	f.send(t, "GET", "/Users", nil).Want(t, 401)

	f.as(otherToken).get(t, "/Users")
	before := row[scim.ConnectionRow](t, f, db.Eq("connectionId", "other"))
	if _, err := f.scim.API.Decommission.Call(t.Context(), scim.DecommissionInput{ConnectionID: "other", ProvisioningDomainID: "elsewhere"}); !errors.Is(err, scim.ErrDomainMismatch) {
		t.Errorf("another domain: %v", err)
	}
	if after := row[scim.ConnectionRow](t, f, db.Eq("connectionId", "other")); !equal(after, before) {
		t.Errorf("the connection has changed: %+v", after)
	}
}

// domain fills a provisioning domain with users, whose ids are in order.
func (f *fixture) domain(t testing.TB, connection, domain string, n int) []string {
	t.Helper()
	ids := make([]string, n)
	for i := range n {
		id := fmt.Sprintf("user-%03d", i)
		insert(t, f, &betterauth.User{ID: id, Email: id + "@example.com", Name: id})
		insert(t, f, &scim.SubjectRow{ID: "subject-" + id, UserID: id, CreatedAt: epoch, UpdatedAt: epoch})
		insert(t, f, &scim.UserRow{
			ID: "scim-" + id, ConnectionID: connection, ProvisioningDomainID: domain, UserID: id, ConnectionUserKey: id, UserName: id, UserNameKey: id,
			PrimaryEmail: id + "@example.com", DisplayName: id, FormattedName: id, Emails: `[{"value":"` + id + `@example.com","primary":true}]`, Active: true, OrderKey: id, CreatedAt: epoch, UpdatedAt: epoch,
		})
		ids[i] = id
	}
	return ids
}

func TestDecommissionInBatches(t *testing.T) {
	t.Parallel()
	app := &recorder{}
	f := start(t, scim.Config{Projection: scim.Projection{Reconcile: app.reconcile}}, quiet)
	f.get(t, "/Users")
	ids := f.domain(t, "workforce", "workforce", 51)
	app.fail = func(s scim.AccessState) error {
		if s.UserID == ids[50] {
			return errors.New("not now")
		}
		return nil
	}
	_, err := f.scim.API.Decommission.Call(t.Context(), scim.DecommissionInput{ConnectionID: "workforce"})
	if e, ok := asSCIM(err); !ok || e.Detail != "SCIM projection reconciliation failed" {
		t.Fatalf("got %v", err)
	}
	c := row[scim.ConnectionRow](t, f)
	if c.Status != scim.Reconciling || *c.Cursor != ids[49] || c.ReconciledUsers != 50 || c.Batches != 1 || c.LeaseID != nil || c.LeaseExpiresAt != nil || c.RetiredAt == nil || c.CompletedAt != nil {
		t.Errorf("after the failure: %+v", c)
	}
	f.send(t, "GET", "/Users", nil).Want(t, 401)
	if got := app.users(); !slices.Equal(got, ids) {
		t.Errorf("reconciled %v", got)
	}
	app.fail = nil
	res := decommission(t, f, "workforce", "")
	if res.Status != scim.Complete || res.ReconciledUsers != 51 || res.Batches != 2 || !res.DecommissionedAt.Equal(*c.RetiredAt) {
		t.Errorf("result %+v", res)
	}
	if got := app.users(); !slices.Equal(got, ids[50:]) {
		t.Errorf("the second call has reconciled %v", got)
	}
}

func TestReconcileInBatches(t *testing.T) {
	t.Parallel()
	app := &recorder{}
	f := start(t, scim.Config{Projection: scim.Projection{Reconcile: app.reconcile}})
	ids := f.domain(t, "workforce", "acme", 51)
	res, err := f.scim.API.Reconcile.Call(t.Context(), scim.ReconcileInput{ProvisioningDomainID: " acme "})
	if err != nil || *res != (scim.ReconcileResult{ProvisioningDomainID: "acme", ReconciledUsers: 51, Batches: 2}) {
		t.Errorf("got %+v, %v", res, err)
	}
	if got := app.users(); !slices.Equal(got, ids) {
		t.Errorf("reconciled %v", got)
	}
	for _, e := range f.Endpoints() {
		if s := e.Describe(); (s.Name == "reconcileSCIMProjection" || strings.Contains(s.Name, "ecommissionSCIM") || strings.Contains(s.Name, "SCIMManaged")) && s.Path != "" {
			t.Errorf("%s is reachable at %s", s.Name, s.Path)
		}
	}
	if res, err := f.scim.API.Reconcile.Call(t.Context(), scim.ReconcileInput{ProvisioningDomainID: "empty"}); err != nil || res.Batches != 0 {
		t.Errorf("an empty domain: %+v, %v", res, err)
	}
}

func TestDecommissionLease(t *testing.T) {
	t.Parallel()
	lease := func(t *testing.T, f *fixture, expires time.Time) {
		c := row[scim.ConnectionRow](t, f)
		if _, err := f.DB().Update[scim.ConnectionRow](t.Context(), db.Patch{
			"decommissionStatus": scim.Reconciling, "decommissionCursorUserId": "user-049", "decommissionReconciledUserCount": 50, "decommissionBatchCount": 1,
			"decommissionedAt": epoch, "decommissionLeaseId": "stopped", "decommissionLeaseExpiresAt": expires,
		}, db.Eq("id", c.ID)); err != nil {
			t.Fatal(err)
		}
	}
	app := &recorder{}
	f := start(t, scim.Config{Projection: scim.Projection{Reconcile: app.reconcile}})
	f.get(t, "/Users")
	ids := f.domain(t, "workforce", "workforce", 51)

	expires := time.Now().Add(time.Minute).Truncate(time.Millisecond)
	lease(t, f, expires)
	res := decommission(t, f, "workforce", "")
	if res.Status != scim.Reconciling || res.RetryAfter == nil || !res.RetryAfter.Equal(expires) || res.CompletedAt != nil || len(app.take()) != 0 {
		t.Errorf("while another process works: %+v", res)
	}
	lease(t, f, time.Now().Add(-time.Minute))
	res = decommission(t, f, "workforce", "")
	if res.Status != scim.Complete || res.ReconciledUsers != 51 || res.Batches != 2 || !res.DecommissionedAt.Equal(epoch) {
		t.Errorf("after it has stopped: %+v", res)
	}
	if got := app.users(); !slices.Equal(got, ids[50:]) {
		t.Errorf("reconciled %v", got)
	}
}

// A callback that takes longer than the lease does not let a second process in,
// since the transaction holds the row of the connection.
func TestLeaseWhileCallbacksRun(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		var order []string
		trace := &tracer{Opener: memory.New()}
		f := start(t, scim.Config{Projection: scim.Projection{Reconcile: func(context.Context, scim.AccessState) error {
			calls.Add(1)
			order = append(order, "callback")
			time.Sleep(10 * time.Minute)
			return nil
		}}}, func(c *betterauth.Config) { c.Database = trace })
		f.get(t, "/Users")
		f.domain(t, "workforce", "workforce", 1)
		trace.set(func(_ context.Context, op, table string) error {
			if op == "update" && len(order) < 4 {
				order = append(order, table)
			}
			return nil
		})
		done := make(chan *scim.DecommissionResult)
		go func() { done <- decommission(t, f, "workforce", "") }()
		synctest.Wait()
		trace.set(nil)
		if !slices.Equal(order, []string{"scimConnectionBinding", "scimSubject", "scimConnectionBinding", "callback"}) {
			t.Errorf("order %v", order)
		}
		time.Sleep(time.Minute)
		if res := decommission(t, f, "workforce", ""); res.Status != scim.Reconciling {
			t.Errorf("a second call during the lease: %+v", res)
		}
		first := <-done
		if first.Status != scim.Complete || first.ReconciledUsers != 1 || first.Batches != 1 || calls.Load() != 1 {
			t.Errorf("%d calls, %+v", calls.Load(), first)
		}
	})
}

// The same with a database that makes the second process wait.
func TestTakeoverWaits(t *testing.T) {
	t.Parallel()
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	f := startWith(t, betterauthtest.Options{Database: "postgres", DisableTestUser: true}, configure(scim.Config{Projection: scim.Projection{Reconcile: func(context.Context, scim.AccessState) error {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return nil
	}}}))
	f.get(t, "/Users")
	f.domain(t, "workforce", "workforce", 1)
	results := make(chan *scim.DecommissionResult, 2)
	go func() { results <- decommission(t, f, "workforce", "") }()
	<-started
	// The lease looks expired to the second process.
	go func() {
		_, err := f.DB().UpdateAll[scim.ConnectionRow](t.Context(), db.Patch{"decommissionLeaseExpiresAt": epoch}, db.Eq("decommissionStatus", scim.Reconciling))
		if err != nil {
			t.Error(err)
		}
		results <- decommission(t, f, "workforce", "")
	}()
	select {
	case res := <-results:
		t.Errorf("one call did not wait: %+v", res)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	for range 2 {
		if res := <-results; res.Status != scim.Complete || res.ReconciledUsers != 1 || res.Batches != 1 {
			t.Errorf("result %+v", res)
		}
	}
	if calls.Load() != 1 {
		t.Errorf("%d calls", calls.Load())
	}
}

// Whatever a request does, it fails if its connection has been retired since it
// was authenticated.
func TestFence(t *testing.T) {
	t.Parallel()
	for name, send := range map[string]func(t *testing.T, f *fixture, user, group string) *betterauthtest.Reply{
		"create": func(t *testing.T, f *fixture, _, _ string) *betterauthtest.Reply {
			return f.send(t, "POST", "/Users", person("b@example.com"))
		},
		"replace": func(t *testing.T, f *fixture, user, _ string) *betterauthtest.Reply {
			return f.send(t, "PUT", "/Users/"+user, person("b@example.com"))
		},
		"patch": func(t *testing.T, f *fixture, user, _ string) *betterauthtest.Reply {
			return f.send(t, "PATCH", "/Users/"+user, patch(replace("active", false)))
		},
		"no change": func(t *testing.T, f *fixture, user, _ string) *betterauthtest.Reply {
			return f.send(t, "PATCH", "/Users/"+user, patch(replace("active", true)))
		},
		"delete": func(t *testing.T, f *fixture, user, _ string) *betterauthtest.Reply {
			return f.send(t, "DELETE", "/Users/"+user, nil)
		},
		"create a group": func(t *testing.T, f *fixture, user, _ string) *betterauthtest.Reply {
			return f.send(t, "POST", "/Groups", team("New", user))
		},
		"replace a group": func(t *testing.T, f *fixture, user, group string) *betterauthtest.Reply {
			return f.send(t, "PUT", "/Groups/"+group, team("New", user))
		},
		"patch a group": func(t *testing.T, f *fixture, user, group string) *betterauthtest.Reply {
			return f.send(t, "PATCH", "/Groups/"+group, patch(add("members", refs(user))))
		},
		"no group change": func(t *testing.T, f *fixture, _, group string) *betterauthtest.Reply {
			return f.send(t, "PATCH", "/Groups/"+group, patch())
		},
		"delete a group": func(t *testing.T, f *fixture, _, group string) *betterauthtest.Reply {
			return f.send(t, "DELETE", "/Groups/"+group, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			trace := &tracer{Opener: memory.New()}
			f := start(t, scim.Config{}, func(c *betterauth.Config) { c.Database = trace })
			user := f.create(t, "/Users", person("a@example.com", object{"externalId": "x"}))
			group := f.create(t, "/Groups", team("Team"))
			before := []any{rows[scim.UserRow](t, f), rows[scim.GroupRow](t, f), rows[scim.MemberRow](t, f), rows[betterauth.User](t, f)}
			// The retirement commits right before the request checks the connection.
			trace.set(once("update", "scimConnectionBinding", func(ctx context.Context) error {
				_, err := f.DB().UpdateAll[scim.ConnectionRow](ctx, db.Patch{"decommissionStatus": scim.Complete}, db.Everything())
				return err
			}))
			wantError(t, send(t, f, user, group), 401, "", "SCIM connection is decommissioned")
			trace.set(nil)
			after := []any{rows[scim.UserRow](t, f), rows[scim.GroupRow](t, f), rows[scim.MemberRow](t, f), rows[betterauth.User](t, f)}
			if !equal(after, before) {
				t.Errorf("got  %+v\nwant %+v", after, before)
			}
		})
	}
	// Any status but "active" counts as retired, also without the other columns.
	t.Run("unknown status", func(t *testing.T) {
		t.Parallel()
		f := start(t, scim.Config{Projection: everyoneIs("member")})
		id := f.create(t, "/Users", person("a@example.com"))
		f.create(t, "/Groups", team("Team", id))
		if _, err := f.DB().UpdateAll[scim.ConnectionRow](t.Context(), db.Patch{"decommissionStatus": scim.Reconciling}, db.Everything()); err != nil {
			t.Fatal(err)
		}
		f.send(t, "GET", "/Users", nil).Want(t, 401)
		if _, err := f.scim.API.Reconcile.Call(t.Context(), scim.ReconcileInput{ProvisioningDomainID: "workforce"}); err != nil {
			t.Fatal(err)
		}
		if n := len(rows[scim.GrantRow](t, f)); n != 0 {
			t.Errorf("%d grants", n)
		}
	})
}
