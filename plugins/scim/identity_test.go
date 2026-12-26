package scim_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

// links resolves external ids like "manage:<user id>" and "preserve:<user id>".
func links(_ context.Context, in scim.ResolveInput) (*scim.Link, error) {
	profile, user, ok := strings.Cut(in.User.ExternalID, ":")
	if !ok {
		return nil, nil
	}
	return &scim.Link{UserID: user, Profile: scim.ProfileAuthority(profile)}, nil
}

func TestResolveSeesTheUser(t *testing.T) {
	t.Parallel()
	var got scim.ResolveInput
	f := start(t, scim.Config{Identity: scim.Identity{Resolve: func(_ context.Context, in scim.ResolveInput) (*scim.Link, error) {
		got = in
		return nil, nil
	}}})
	f.create(t, "/Users", person("Ada", object{
		"schemas": list{scim.EnterpriseSchema, scim.UserSchema}, "externalId": "x", "active": false, "emails": list{object{"value": "H@example.com", "type": "Home"}, object{"value": "W@example.com", "type": "WORK"}},
		"name": object{"givenName": "Ada", "familyName": "Lovelace"}, "roles": list{object{"value": "engineer"}},
		scim.EnterpriseSchema: object{"department": "R&D", "manager": list{object{"value": "m", "displayName": "dropped"}}},
	}))
	u := got.User
	if got.ConnectionID != "workforce" || got.ProvisioningDomainID != "workforce" || u.ID != "" || u.UserName != "Ada" || u.ExternalID != "x" || u.Active {
		t.Errorf("got %+v, %+v", got, u)
	}
	if u.PrimaryEmail() != "w@example.com" || u.Emails[0].Type != "home" || u.DisplayName != "Ada Lovelace" || u.Name.Formatted != "Ada Lovelace" || u.Schemas[0] != scim.UserSchema {
		t.Errorf("not normalized: %+v", u)
	}
	if e := u.Enterprise; e.Department != "R&D" || *e.Manager != (scim.Manager{Value: "m"}) || u.Roles[0].Value != "engineer" {
		t.Errorf("extension %+v", e)
	}
}

func TestLinkPreservingTheProfile(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{Identity: scim.Identity{Resolve: links}})
	user := f.user(t, "existing@example.com")
	id := f.create(t, "/Users", person("a@directory.example", object{"externalId": "preserve:" + user.ID, "displayName": "Other"}))
	f.patch(t, "/Users/"+id, replace("displayName", "Another"), replace("emails.value", "b@directory.example"))
	if got := row[betterauth.User](t, f); !equal(got, user) {
		t.Errorf("the user has changed to %+v", got)
	}
	checkMembers(t, f.get(t, "/Users/"+id), object{"displayName": "Another", "emails": list{email("b@directory.example", "", true)}})
	if s := row[scim.SubjectRow](t, f); s.UserID != user.ID || s.ProfileSourceID != nil {
		t.Errorf("subject %+v", s)
	}
	if n := len(rows[betterauth.Account](t, f)); n != 0 {
		t.Errorf("%d accounts", n)
	}
}

// Nobody has proved to own an address that a directory sets.
func TestNewAddressIsNotVerified(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(t *testing.T, f *fixture, path, externalID string){
		"PUT": func(t *testing.T, f *fixture, path, externalID string) {
			f.send(t, "PUT", path, person("new@example.com", object{"externalId": externalID})).Want(t, 200)
		},
		"PATCH": func(t *testing.T, f *fixture, path, _ string) {
			f.patch(t, path, replace("emails.value", "new@example.com"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := start(t, scim.Config{Identity: scim.Identity{Resolve: links}})
			user := f.user(t, "existing@example.com")
			external := "manage:" + user.ID
			path := "/Users/" + f.create(t, "/Users", person("existing@example.com", object{"externalId": external, "displayName": "Managed"}))
			if got := row[betterauth.User](t, f); got.Name != "Managed" || !got.EmailVerified {
				t.Errorf("with the same address: %+v", got)
			}
			change(t, f, path, external)
			if got := row[betterauth.User](t, f); got.Email != "new@example.com" || got.EmailVerified {
				t.Errorf("with a new address: %+v", got)
			}
		})
	}
	t.Run("POST", func(t *testing.T) {
		t.Parallel()
		f := start(t, scim.Config{Identity: scim.Identity{Resolve: links}})
		user := f.user(t, "existing@example.com")
		f.create(t, "/Users", person("new@example.com", object{"externalId": "manage:" + user.ID}))
		if got := row[betterauth.User](t, f); got.ID != user.ID || got.Email != "new@example.com" || got.EmailVerified {
			t.Errorf("got %+v", got)
		}
	})
}

// failingKV is secondary storage that can go down.
type failingKV struct {
	db.KV
	down atomic.Bool
}

func (kv *failingKV) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if kv.down.Load() {
		return errStoreDown
	}
	return kv.KV.Set(ctx, key, value, ttl)
}

func TestHooksAndCachedSessions(t *testing.T) {
	t.Parallel()
	var before, after atomic.Int32
	var reject atomic.Bool
	kv := &failingKV{KV: db.NewMemoryKV()}
	f := start(t, scim.Config{Identity: scim.Identity{Resolve: links, Reconcile: func(context.Context, scim.LifecycleState) error {
		if reject.Load() {
			return errors.New("rejected with details")
		}
		return nil
	}}}, func(c *betterauth.Config) {
		c.SecondaryStorage = kv
		c.DatabaseHooks.User.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.User]) error { before.Add(1); return nil }
		c.DatabaseHooks.User.AfterUpdate = func(context.Context, *betterauth.User) error { after.Add(1); return nil }
		c.OnError.Handle = func(context.Context, error) {}
	})
	user := f.user(t, "existing@example.com")
	session := f.session(t, user.ID)
	cached := func() string {
		t.Helper()
		s, err := f.Sessions.Get(t.Context(), session.Token)
		if err != nil {
			t.Fatal(err)
		}
		return s.User.Name
	}
	path := "/Users/" + f.create(t, "/Users", person("a@example.com", object{"externalId": "manage:" + user.ID, "displayName": "Committed"}))
	if before.Load() != 1 || after.Load() != 1 || cached() != "Committed" {
		t.Errorf("%d and %d calls, cached name %s", before.Load(), after.Load(), cached())
	}

	reject.Store(true)
	wantError(t, f.send(t, "PATCH", path, patch(replace("displayName", "Undone"))), 500, "", "SCIM identity reconciliation failed")
	if before.Load() != 2 || after.Load() != 1 || cached() != "Committed" || row[betterauth.User](t, f).Name != "Committed" {
		t.Errorf("after the rollback: %d and %d calls, cached name %s", before.Load(), after.Load(), cached())
	}

	// What is committed counts, whether or not the cache can be refreshed.
	reject.Store(false)
	kv.down.Store(true)
	checkMembers(t, f.patch(t, path, replace("displayName", "Without cache")), object{"displayName": "Without cache"})
	if got := row[betterauth.User](t, f); got.Name != "Without cache" {
		t.Errorf("stored name %s", got.Name)
	}
}

func TestProfileHasOneSource(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{Identity: scim.Identity{Resolve: links}})
	user := f.user(t, "existing@example.com")
	f.create(t, "/Users", person("a@example.com", object{"externalId": "manage:" + user.ID}))
	other := f.as(otherToken)
	wantError(t, other.send(t, "POST", "/Users", person("b@example.com", object{"externalId": "manage:" + user.ID})), 409, "uniqueness", "Another SCIM source already manages this User profile")
	if got := row[betterauth.User](t, f); got.Email != "a@example.com" || len(rows[scim.UserRow](t, f)) != 1 {
		t.Errorf("the refused request has left traces: %+v", got)
	}
	id := other.create(t, "/Users", person("b@example.com", object{"externalId": "preserve:" + user.ID}))
	if u := row[scim.UserRow](t, f, db.Eq("id", id)); u.UserID != user.ID || row[betterauth.User](t, f).Email != "a@example.com" {
		t.Errorf("the second source is %+v", u)
	}
	row[scim.SubjectRow](t, f)
	wantError(t, other.send(t, "POST", "/Users", person("c@example.com", object{"externalId": "preserve:" + user.ID + " "})), 409, "uniqueness", "SCIM User externalId already exists")
}

func TestLinkErrors(t *testing.T) {
	t.Parallel()
	var user string
	f := start(t, scim.Config{Identity: scim.Identity{Resolve: func(_ context.Context, in scim.ResolveInput) (*scim.Link, error) {
		switch in.User.ExternalID {
		case "missing":
			return &scim.Link{UserID: "nobody"}, nil
		case "broken":
			return nil, errors.New("secret details")
		case "refused":
			return nil, betterauth.StatusError(422, "Ask your administrator")
		}
		return &scim.Link{UserID: user, Profile: scim.PreserveProfile}, nil
	}}}, func(c *betterauth.Config) { c.OnError.Handle = func(context.Context, error) {} })
	user = f.user(t, "existing@example.com").ID
	f.create(t, "/Users", person("a@example.com"))
	for external, c := range map[string]struct {
		status      int
		typ, detail string
	}{
		"same":    {409, "uniqueness", "This connection already provisions the resolved Better Auth User"},
		"missing": {409, "", "The resolved Better Auth User does not exist"},
		"broken":  {500, "", "SCIM identity resolution failed"},
		"refused": {422, "", "Ask your administrator"},
	} {
		wantError(t, f.send(t, "POST", "/Users", person("b@example.com", object{"externalId": external})), c.status, c.typ, c.detail)
	}
	if u, s, a := len(rows[scim.UserRow](t, f)), len(rows[scim.SubjectRow](t, f)), len(rows[betterauth.User](t, f)); u != 1 || s != 1 || a != 1 {
		t.Errorf("%d Users, %d subjects and %d users", u, s, a)
	}
}

func TestReprovisioning(t *testing.T) {
	t.Parallel()
	t.Run("after deletion", func(t *testing.T) {
		t.Parallel()
		f := start(t, scim.Config{})
		first := f.create(t, "/Users", person("a@example.com", object{"externalId": "x"}))
		user := row[betterauth.User](t, f)
		f.send(t, "DELETE", "/Users/"+first, nil).Want(t, 204)
		if b := row[scim.TombstoneRow](t, f); b.ExternalID != "x" || b.UserID != user.ID || b.Profile != scim.ManageProfile {
			t.Errorf("tombstone %+v", b)
		}
		second := f.create(t, "/Users", person("b@example.com", object{"externalId": "x", "displayName": "Back"}))
		if got := row[betterauth.User](t, f); second == first || got.ID != user.ID || got.Email != "b@example.com" || got.Name != "Back" {
			t.Errorf("the user is %+v", got)
		}
		if n := len(rows[scim.TombstoneRow](t, f)); n != 0 {
			t.Errorf("%d tombstones", n)
		}
		// Without an external id there is nothing to recognize the User by.
		f.patch(t, "/Users/"+second, remove("externalId"))
		f.send(t, "DELETE", "/Users/"+second, nil).Want(t, 204)
		if n := len(rows[scim.TombstoneRow](t, f)); n != 0 {
			t.Errorf("%d tombstones", n)
		}
		wantError(t, f.send(t, "POST", "/Users", person("b@example.com", object{"externalId": "x"})), 409, "uniqueness", "A Better Auth User already uses this email")
	})
	t.Run("while inactive", func(t *testing.T) {
		t.Parallel()
		resolved := 0
		f := start(t, scim.Config{Identity: scim.Identity{Resolve: func(context.Context, scim.ResolveInput) (*scim.Link, error) { resolved++; return nil, nil }}})
		id := f.create(t, "/Users", person("a@example.com", object{"externalId": "x", "title": "Old"}))
		group := f.create(t, "/Groups", team("Team", id))
		wantError(t, f.send(t, "POST", "/Users", person("b@example.com", object{"externalId": "x"})), 409, "uniqueness", "SCIM User externalId already exists")
		f.patch(t, "/Users/"+id, replace("active", false))
		f.create(t, "/Users", person("other@example.com"))

		wantError(t, f.send(t, "POST", "/Users", person("Other@example.com", object{"externalId": "x"})), 409, "uniqueness", "SCIM User userName already exists")
		checkMembers(t, f.get(t, "/Users/"+id), object{"active": false, "userName": "a@example.com"})
		res := f.send(t, "POST", "/Users", person("b@example.com", object{"externalId": "x"})).Want(t, 201)
		got := res.Decode[object](t)
		checkMembers(t, got, object{"id": id, "active": true, "userName": "b@example.com", "title": nil})
		if !strings.HasSuffix(res.Header.Get("Content-Location"), id) || resolved != 2 {
			t.Errorf("headers %v, %d calls of Resolve", res.Header, resolved)
		}
		if members := memberIDs(f.get(t, "/Groups/"+group)); len(members) != 1 || members[0] != id {
			t.Errorf("members %v", members)
		}
	})
}

func TestSessionsEnd(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*betterauth.Config){
		"in the database":      func(*betterauth.Config) {},
		"in secondary storage": func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var states []scim.LifecycleState
			f := start(t, scim.Config{Identity: scim.Identity{Resolve: links, Reconcile: func(_ context.Context, s scim.LifecycleState) error {
				states = append(states, s)
				s.UserID = "somebody else" // a copy
				for i := range s.Sources {
					s.Sources[i].Active = true
				}
				return nil
			}}}, configure)
			user, bystander := f.user(t, "existing@example.com"), f.user(t, "bystander@example.com")
			session, other := f.session(t, user.ID), f.session(t, bystander.ID)
			signedIn := func(s *betterauth.Session) bool {
				_, err := f.Sessions.Get(t.Context(), s.Token)
				return err == nil
			}
			first := f.create(t, "/Users", person("a@example.com", object{"externalId": "manage:" + user.ID}))
			second := f.as(otherToken).create(t, "/Users", person("a@example.com", object{"externalId": "preserve:" + user.ID}))
			f.patch(t, "/Users/"+first, replace("active", false))
			if last := states[len(states)-1]; !last.Active || last.ProfileSourceID != first || len(last.Sources) != 2 || !signedIn(session) {
				t.Errorf("active in one directory: %+v, signed in: %t", last, signedIn(session))
			}
			f.as(otherToken).patch(t, "/Users/"+second, replace("active", false))
			if last := states[len(states)-1]; last.Active || signedIn(session) || !signedIn(other) {
				t.Errorf("active in none: %+v, signed in: %t, %t", last, signedIn(session), signedIn(other))
			}
		})
	}
}

func TestLifecycleIsUndone(t *testing.T) {
	t.Parallel()
	var reject atomic.Bool
	f := start(t, scim.Config{Identity: scim.Identity{Reconcile: func(context.Context, scim.LifecycleState) error {
		if reject.Load() {
			return errors.New("no")
		}
		return nil
	}}}, func(c *betterauth.Config) { c.OnError.Handle = func(context.Context, error) {} })
	path := "/Users/" + f.create(t, "/Users", person("a@example.com", object{"externalId": "x"}))
	user := row[betterauth.User](t, f)
	f.session(t, user.ID)
	before := f.get(t, path)
	reject.Store(true)
	for method, body := range map[string]any{"PATCH": patch(replace("active", false), replace("displayName", "New")), "PUT": person("b@example.com", object{"active": false}), "DELETE": nil} {
		wantError(t, f.send(t, method, path, body), 500, "", "SCIM identity reconciliation failed")
	}
	f.send(t, "POST", "/Users", person("c@example.com")).Want(t, 500)
	if !equal(f.get(t, path), before) || !equal(row[betterauth.User](t, f), user) || len(rows[betterauth.Session](t, f)) != 1 || len(rows[scim.TombstoneRow](t, f)) != 0 {
		t.Error("a failed request has left traces")
	}
}

func TestLinkedUser(t *testing.T) {
	t.Parallel()
	trace := &tracer{Opener: memory.New()}
	f := start(t, scim.Config{}, func(c *betterauth.Config) { c.Database = trace })
	id := f.create(t, "/Users", person("a@example.com", object{"externalId": "Directory-1"}))
	user := row[betterauth.User](t, f)
	acquire := func(connection, external string) (link *scim.UserLink, err error) {
		err = f.DB().InTx(t.Context(), func(ctx context.Context) error {
			link, err = f.scim.LinkedUser(ctx, connection, external)
			return err
		})
		return link, err
	}
	revisions := func() [2]int {
		return [2]int{row[scim.SubjectRow](t, f, db.Eq("userId", user.ID)).Revision, row[scim.ConnectionRow](t, f, db.Eq("connectionId", "workforce")).Revision}
	}
	none := func(t *testing.T, connection, external string) {
		t.Helper()
		if link, err := acquire(connection, external); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("got %+v, %v", link, err)
		}
	}

	if link, err := acquire("workforce", "Directory-1"); err != nil || *link != (scim.UserLink{SCIMUserID: id, UserID: user.ID}) {
		t.Fatalf("got %+v, %v", link, err)
	}
	f.as(otherToken).get(t, "/Users")
	none(t, "workforce", "directory-1")
	none(t, "workforce", "a@example.com")
	none(t, "workforce", "")
	none(t, "other", "Directory-1")
	none(t, "unknown", "Directory-1")
	if _, err := f.scim.LinkedUser(t.Context(), "workforce", "Directory-1"); err == nil {
		t.Error("worked without a transaction")
	}

	// Whatever changes between the first look and the lock is a conflict.
	before := revisions()
	for name, at := range map[string][2]string{
		"subject":    {"update", "scimSubject"},
		"connection": {"update", "scimConnectionBinding"},
	} {
		trace.set(func(_ context.Context, op, table string) error {
			if op == at[0] && table == at[1] {
				return db.ErrNotFound // as if the guard had not matched
			}
			return nil
		})
		_, err := acquire("workforce", "Directory-1")
		trace.set(nil)
		if e, ok := asSCIM(err); !ok || e.Status != 409 || errors.Is(err, db.ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	locked := false
	trace.set(func(_ context.Context, op, table string) error {
		locked = locked || op == "update" && table == "scimSubject"
		if locked && op == "find" && table == "scimUser" {
			return db.ErrNotFound
		}
		return nil
	})
	_, err := acquire("workforce", "Directory-1")
	trace.set(nil)
	if e, ok := asSCIM(err); !ok || e.Status != 409 {
		t.Errorf("source: %v", err)
	}
	if revisions() != before {
		t.Error("a conflict has left traces")
	}

	f.patch(t, "/Users/"+id, replace("active", false))
	none(t, "workforce", "Directory-1")
	f.patch(t, "/Users/"+id, replace("active", true))
	f.send(t, "DELETE", "/Users/"+id, nil).Want(t, 204)
	none(t, "workforce", "Directory-1")
	id = f.create(t, "/Users", person("a@example.com", object{"externalId": "Directory-1"}))
	if link, err := acquire("workforce", "Directory-1"); err != nil || link.SCIMUserID != id || link.UserID != user.ID {
		t.Errorf("after the return: %+v, %v", link, err)
	}

	u := row[scim.UserRow](t, f)
	change := func(t *testing.T, f *fixture, set db.Patch) {
		t.Helper()
		if _, err := f.DB().UpdateAll[scim.UserRow](t.Context(), set, db.Everything()); err != nil {
			t.Fatal(err)
		}
	}
	insert(t, f, &scim.TombstoneRow{ID: "t", ConnectionID: "workforce", ProvisioningDomainID: "workforce", ExternalID: *u.ExternalID, ExternalIDKey: *u.ExternalIDKey, UserID: u.UserID, Profile: scim.ManageProfile, DeletedAt: epoch})
	none(t, "workforce", "Directory-1")
	if _, err := f.DB().Delete[scim.TombstoneRow](t.Context(), db.Everything()); err != nil {
		t.Fatal(err)
	}
	change(t, f, db.Patch{"provisioningDomainId": "elsewhere"})
	none(t, "workforce", "Directory-1")
	change(t, f, db.Patch{"provisioningDomainId": "workforce", "userId": "nobody"})
	none(t, "workforce", "Directory-1")
	change(t, f, db.Patch{"userId": u.UserID})
	if _, err := acquire("workforce", "Directory-1"); err != nil {
		t.Errorf("after all is as before: %v", err)
	}
	if _, err := f.DB().Delete[scim.SubjectRow](t.Context(), db.Everything()); err != nil {
		t.Fatal(err)
	}
	none(t, "workforce", "Directory-1")
	insert(t, f, &scim.SubjectRow{ID: "s", UserID: u.UserID, Revision: 1, CreatedAt: epoch, UpdatedAt: epoch})
	if _, err := f.scim.API.Decommission.Call(t.Context(), scim.DecommissionInput{ConnectionID: "workforce"}); err != nil {
		t.Fatal(err)
	}
	none(t, "workforce", "Directory-1")
}

// Of several transactions that ask for the same link at once, one goes first. The
// others get it as well or a conflict, never a link that is not locked.
func TestLinkedUserConcurrently(t *testing.T) {
	t.Parallel()
	f := startWith(t, betterauthtest.Options{Database: "postgres", DisableTestUser: true}, configure(scim.Config{}))
	f.create(t, "/Users", person("a@example.com", object{"externalId": "x"}))
	before := row[scim.SubjectRow](t, f).Revision
	const n = 6
	results := make(chan error, n)
	for range n {
		go func() {
			results <- f.DB().InTx(t.Context(), func(ctx context.Context) error {
				_, err := f.scim.LinkedUser(ctx, "workforce", "x")
				return err
			})
		}()
	}
	won := 0
	for range n {
		err := <-results
		if e, ok := asSCIM(err); err != nil && (!ok || e.Status != 409) {
			t.Error(err)
		}
		if err == nil {
			won++
		}
	}
	if got := row[scim.SubjectRow](t, f).Revision - before; won == 0 || got != won {
		t.Errorf("%d succeeded, the revision has advanced by %d", won, got)
	}
}
