package scim_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

const managedSecret = "managed-test-secret-at-least-32-characters"

func catalog(change ...func(*scim.Config)) scim.Config {
	c := scim.Config{Connections: []scim.Connection{}, Managed: scim.ManagedConfig{Secret: managedSecret}}
	for _, f := range change {
		f(&c)
	}
	return c
}

func policy(scopes ...scim.Scope) scim.Policy {
	if scopes == nil {
		scopes = scim.AllScopes()
	}
	return scim.Policy{Scopes: scopes, ExpiresAt: time.Now().Add(24 * time.Hour).Truncate(time.Millisecond)}
}

var requests struct {
	sync.Mutex
	n int
}

func newRequest(domain string) scim.CreateConnectionInput {
	requests.Lock()
	defer requests.Unlock()
	requests.n++
	return scim.CreateConnectionInput{CreationRequestID: fmt.Sprintf("creation-request-%d", requests.n), ProvisioningDomainID: domain, ActorID: "admin", Policy: policy()}
}

func (f *fixture) connect(t testing.TB, domain string) (*scim.IssuedCredential, scim.ConnectionRef) {
	t.Helper()
	issued, err := f.scim.API.CreateConnection.Call(t.Context(), newRequest(domain))
	if err != nil {
		t.Fatal(err)
	}
	return issued, scim.ConnectionRef{ConnectionID: issued.Connection.ConnectionID, ProvisioningDomainID: domain}
}

func (f *fixture) rotate(t testing.TB, ref scim.ConnectionRef, p scim.Policy) *scim.IssuedCredential {
	t.Helper()
	issued, err := f.scim.API.RotateCredential.Call(t.Context(), scim.RotateCredentialInput{ConnectionRef: ref, ActorID: "admin", Policy: p})
	if err != nil {
		t.Fatal(err)
	}
	return issued
}

func (f *fixture) state(t testing.TB, ref scim.ConnectionRef) *scim.ConnectionState {
	t.Helper()
	s, err := f.scim.API.GetConnection.Call(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *fixture) events(t testing.TB, in scim.ListEventsInput) (types []string) {
	t.Helper()
	res, err := f.scim.API.ListEvents.Call(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range res.Events {
		types = append(types, fmt.Sprintf("%d %s", e.Sequence, e.Type))
	}
	return types
}

func statusOf(err error) int {
	if e, ok := errors.AsType[*betterauth.Error](err); ok {
		return e.Status
	}
	return 0
}

func TestManagedConnection(t *testing.T) {
	t.Parallel()
	f := start(t, catalog())
	in := newRequest(" acme ")
	issued, err := f.scim.API.CreateConnection.Call(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	c, credential := issued.Connection, issued.Credential
	if !strings.HasPrefix(c.ConnectionID, "ba_scim_connection_") || c.ProvisioningDomainID != "acme" || c.Status != scim.ManagedActive || c.CreatedBy != "admin" || c.CreationRequestID != in.CreationRequestID {
		t.Errorf("connection %+v", c)
	}
	if !strings.HasPrefix(issued.Token, credential.CredentialID+".") || len(issued.Token) != len(credential.CredentialID)+49 || credential.Status != scim.CredentialActive || !credential.ExpiresAt.Equal(in.ExpiresAt) {
		t.Errorf("credential %+v, token %s", credential, issued.Token)
	}
	ref := scim.ConnectionRef{ConnectionID: c.ConnectionID, ProvisioningDomainID: "acme"}
	if s := f.state(t, ref); !equal(s.Connection, c) || len(s.Credentials) != 1 || !equal(s.Credentials[0], credential) {
		t.Errorf("state %+v", s)
	}
	f.connect(t, "other")
	list, err := f.scim.API.ListConnections.Call(t.Context(), scim.ListConnectionsInput{ProvisioningDomainID: "acme"})
	if err != nil || len(list.Connections) != 1 || !equal(list.Connections[0], c) {
		t.Errorf("list %+v, %v", list, err)
	}

	// Only a digest of the token is stored, and no answer has it.
	stored := row[scim.ManagedCredentialRow](t, f, db.Eq("credentialId", credential.CredentialID))
	if text := fmt.Sprintf("%+v", stored); strings.Contains(text, issued.Token) || strings.Contains(text, strings.TrimPrefix(issued.Token, credential.CredentialID+".")) || len(stored.TokenDigest) != 43 {
		t.Errorf("stored %s", text)
	}
	if text := string(mustJSON(t, f.state(t, ref))); strings.Contains(text, stored.TokenDigest) || strings.Contains(text, "revision") {
		t.Errorf("state %s", text)
	}
	if !slices.ContainsFunc(f.Endpoints(), func(e betterauth.AnyEndpoint) bool {
		return e.Describe().Name == "createSCIMManagedConnection" && e.Describe().NoStore
	}) {
		t.Error("the answer with the token may be cached")
	}
}

func TestManyManagedConnections(t *testing.T) {
	t.Parallel()
	f := startWith(t, betterauthtest.Options{Database: "memory", DisableTestUser: true}, catalog(), func(c *betterauth.Config) { c.Advanced.DefaultFindLimit = 10 })
	for range 105 {
		f.connect(t, "acme")
	}
	list, err := f.scim.API.ListConnections.Call(t.Context(), scim.ListConnectionsInput{ProvisioningDomainID: "acme"})
	if err != nil || len(list.Connections) != 105 {
		t.Errorf("%d connections, %v", len(list.Connections), err)
	}
}

func TestManagedEvents(t *testing.T) {
	t.Parallel()
	f := start(t, catalog())
	issued, ref := f.connect(t, "acme")
	f.rotate(t, ref, policy())
	if _, err := f.scim.API.RevokeCredential.Call(t.Context(), scim.RevokeCredentialInput{ConnectionRef: ref, CredentialID: issued.Credential.CredentialID, ActorID: "eve"}); err != nil {
		t.Fatal(err)
	}
	all := []string{"1 connection.created", "2 credential.issued", "3 credential.rotated", "4 credential.revoked"}
	for name, c := range map[string]struct {
		in   scim.ListEventsInput
		want []string
	}{
		"default":    {scim.ListEventsInput{}, all},
		"latest":     {scim.ListEventsInput{Limit: 2}, all[2:]},
		"before":     {scim.ListEventsInput{Limit: 2, Offset: 2}, all[:2]},
		"ascending":  {scim.ListEventsInput{Limit: 3, SortDirection: "asc"}, all[:3]},
		"descending": {scim.ListEventsInput{Limit: 2, Offset: 1, SortDirection: "desc"}, []string{all[2], all[1]}},
		"beyond":     {scim.ListEventsInput{Offset: 9}, nil},
	} {
		c.in.ConnectionRef = ref
		if got := f.events(t, c.in); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	res, err := f.scim.API.ListEvents.Call(t.Context(), scim.ListEventsInput{ConnectionRef: ref, Limit: 1})
	if err != nil || res.Limit != 1 || res.Offset != 0 || res.Total != 4 || res.Events[0].ActorID != "eve" || *res.Events[0].CredentialID != issued.Credential.CredentialID {
		t.Errorf("page %+v, %v", res, err)
	}
	for name, in := range map[string]scim.ListEventsInput{"limit": {ConnectionRef: ref, Limit: 101}, "offset": {ConnectionRef: ref, Offset: -1}, "direction": {ConnectionRef: ref, SortDirection: "up"}} {
		if _, err := f.scim.API.ListEvents.Call(t.Context(), in); statusOf(err) != 400 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An application may put these operations into a transaction of its own.
func TestManagedInTransaction(t *testing.T) {
	t.Parallel()
	f := start(t, catalog())
	undo := errors.New("undo")
	inTx := func(what string, do func(ctx context.Context) error) {
		t.Helper()
		err := f.DB().InTx(t.Context(), func(ctx context.Context) error {
			if err := do(ctx); err != nil {
				return err
			}
			return undo
		})
		if err != undo {
			t.Errorf("%s: %v", what, err)
		}
	}
	in := newRequest("acme")
	inTx("create", func(ctx context.Context) error {
		_, err := f.scim.API.CreateConnection.Call(ctx, in)
		return err
	})
	if n := len(rows[scim.ManagedConnectionRow](t, f)) + len(rows[scim.ManagedCredentialRow](t, f)) + len(rows[scim.ManagedEventRow](t, f)); n != 0 {
		t.Errorf("%d rows", n)
	}
	issued, err := f.scim.API.CreateConnection.Call(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	ref := scim.ConnectionRef{ConnectionID: issued.Connection.ConnectionID, ProvisioningDomainID: "acme"}
	state, events := f.state(t, ref), f.events(t, scim.ListEventsInput{ConnectionRef: ref})
	inTx("rotate", func(ctx context.Context) error {
		_, err := f.scim.API.RotateCredential.Call(ctx, scim.RotateCredentialInput{ConnectionRef: ref, ActorID: "a", Policy: policy()})
		return err
	})
	inTx("revoke", func(ctx context.Context) error {
		s, err := f.scim.API.RevokeCredential.Call(ctx, scim.RevokeCredentialInput{ConnectionRef: ref, ActorID: "a", CredentialID: issued.Credential.CredentialID})
		if err == nil && s.Credentials[0].Status != scim.CredentialRevoked {
			t.Errorf("inside the transaction: %+v", s.Credentials[0])
		}
		return err
	})
	inTx("retire", func(ctx context.Context) error {
		s, err := f.scim.API.RetireConnection.Call(ctx, scim.RetireConnectionInput{ConnectionRef: ref, ActorID: "a"})
		if err == nil && s.Connection.Status != scim.ManagedDecommissioned {
			t.Errorf("inside the transaction: %+v", s.Connection)
		}
		return err
	})
	if !equal(f.state(t, ref), state) || !slices.Equal(f.events(t, scim.ListEventsInput{ConnectionRef: ref}), events) || len(rows[scim.ConnectionRow](t, f)) != 0 {
		t.Error("an undone transaction has left traces")
	}
	s, err := f.scim.API.RetireConnection.Call(t.Context(), scim.RetireConnectionInput{ConnectionRef: ref, ActorID: "a"})
	if err != nil || s.Connection.Status != scim.ManagedDecommissioned {
		t.Errorf("got %+v, %v", s, err)
	}
}

// A failure in the middle leaves nothing behind.
func TestManagedIsAtomic(t *testing.T) {
	t.Parallel()
	trace := &tracer{Opener: memory.New()}
	f := start(t, catalog(), func(c *betterauth.Config) { c.Database = trace }, quiet)
	fail := func(_ context.Context, op, table string) error {
		if op == "create" && table == "scimManagedConnectionEvent" {
			return errStoreDown
		}
		return nil
	}
	trace.set(fail)
	if _, err := f.scim.API.CreateConnection.Call(t.Context(), newRequest("acme")); !errors.Is(err, errStoreDown) {
		t.Errorf("create: %v", err)
	}
	trace.set(nil)
	if n := len(rows[scim.ManagedConnectionRow](t, f)) + len(rows[scim.ManagedCredentialRow](t, f)); n != 0 {
		t.Errorf("%d rows", n)
	}
	issued, ref := f.connect(t, "acme")
	before := rows[scim.ManagedCredentialRow](t, f)
	trace.set(fail)
	if _, err := f.scim.API.RotateCredential.Call(t.Context(), scim.RotateCredentialInput{ConnectionRef: ref, ActorID: "a", Policy: policy()}); !errors.Is(err, errStoreDown) {
		t.Errorf("rotate: %v", err)
	}
	if _, err := f.scim.API.RevokeCredential.Call(t.Context(), scim.RevokeCredentialInput{ConnectionRef: ref, ActorID: "a", CredentialID: issued.Credential.CredentialID}); !errors.Is(err, errStoreDown) {
		t.Errorf("revoke: %v", err)
	}
	trace.set(nil)
	if after := rows[scim.ManagedCredentialRow](t, f); !equal(after, before) || row[scim.ManagedConnectionRow](t, f).Revision != 2 {
		t.Errorf("got %+v", after)
	}
}

func TestCreationRequestID(t *testing.T) {
	t.Parallel()
	f := start(t, catalog())
	for _, id := range []string{"", "too-short", strings.Repeat("x", 256), "   padded-short   "} {
		in := newRequest("acme")
		in.CreationRequestID = id
		if _, err := f.scim.API.CreateConnection.Call(t.Context(), in); statusOf(err) != 400 {
			t.Errorf("%q: %v", id, err)
		}
	}
	in := newRequest("acme")
	first, err := f.scim.API.CreateConnection.Call(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	again := in
	again.ProvisioningDomainID, again.CreationRequestID = "other", " "+in.CreationRequestID+" "
	res, err := f.scim.API.CreateConnection.Call(t.Context(), again)
	if !errors.Is(err, scim.ErrCreationRequestUsed) || statusOf(err) != 409 || res != nil || strings.Contains(err.Error(), first.Token) {
		t.Errorf("again: %+v, %v", res, err)
	}
	if n := len(rows[scim.ManagedCredentialRow](t, f)); n != 1 {
		t.Errorf("%d credentials", n)
	}
}

func TestCreationRequestAtOnce(t *testing.T) {
	t.Parallel()
	f := startWith(t, betterauthtest.Options{Database: "postgres", DisableTestUser: true}, catalog())
	in := newRequest("acme")
	var wg sync.WaitGroup
	var mu sync.Mutex
	created := 0
	for range 6 {
		wg.Go(func() {
			_, err := f.scim.API.CreateConnection.Call(t.Context(), in)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				created++
			} else if !errors.Is(err, scim.ErrCreationRequestUsed) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if c, e := len(rows[scim.ManagedConnectionRow](t, f)), len(rows[scim.ManagedEventRow](t, f)); created != 1 || c != 1 || e != 2 {
		t.Errorf("%d calls succeeded, %d connections and %d events", created, c, e)
	}
}

func TestManagedTokens(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := startWith(t, betterauthtest.Options{Database: "memory", DisableTestUser: true}, catalog())
		first, ref := f.connect(t, "acme")
		second := f.rotate(t, ref, policy(scim.UsersRead))
		user := f.as(first.Token).create(t, "/Users", person("a@example.com"))
		f.as(second.Token).get(t, "/Users/"+user)
		wantError(t, f.as(second.Token).send(t, "POST", "/Users", person("b@example.com")), 403, "", "The SCIM bearer token is missing the scim.users.write scope")
		for name, token := range map[string]string{
			"another secret": second.Credential.CredentialID + "." + strings.Repeat("x", 48), "no secret": second.Credential.CredentialID, "empty secret": second.Credential.CredentialID + ".",
			"secret of the other": second.Credential.CredentialID + strings.TrimPrefix(first.Token, first.Credential.CredentialID), "unknown": "ba_scim_credential_x.y",
		} {
			if res := f.as(token).send(t, "GET", "/Users", nil); res.Status != 401 {
				t.Errorf("%s: %d", name, res.Status)
			}
		}

		lastUsed := func(c *scim.ManagedCredential) time.Time {
			for _, s := range f.state(t, ref).Credentials {
				if s.CredentialID == c.CredentialID && s.LastUsedAt != nil {
					return *s.LastUsedAt
				}
			}
			return time.Time{}
		}
		used := lastUsed(first.Credential)
		if used.IsZero() {
			t.Error("the use was not recorded")
		}
		time.Sleep(4 * time.Minute)
		f.as(first.Token).get(t, "/Users")
		if got := lastUsed(first.Credential); !got.Equal(used) {
			t.Errorf("recorded again after 4 minutes, at %v", got)
		}
		time.Sleep(time.Minute)
		f.as(first.Token).get(t, "/Users")
		if got := lastUsed(first.Credential); !got.Equal(used.Add(5 * time.Minute)) {
			t.Errorf("after 5 minutes it is %v", got)
		}

		s, err := f.scim.API.RevokeCredential.Call(t.Context(), scim.RevokeCredentialInput{ConnectionRef: ref, ActorID: "eve", CredentialID: first.Credential.CredentialID})
		if err != nil {
			t.Fatal(err)
		}
		if c := s.Credentials[slices.IndexFunc(s.Credentials, func(c *scim.ManagedCredential) bool { return c.CredentialID == first.Credential.CredentialID })]; c.Status != scim.CredentialRevoked || *c.RevokedBy != "eve" || c.RevokedAt == nil {
			t.Errorf("revoked %+v", c)
		}
		wantError(t, f.as(first.Token).send(t, "GET", "/Users", nil), 401, "", "Invalid SCIM bearer token")
		f.as(second.Token).get(t, "/Users")
		if _, err := f.scim.API.RevokeCredential.Call(t.Context(), scim.RevokeCredentialInput{ConnectionRef: ref, ActorID: "eve", CredentialID: first.Credential.CredentialID}); err != nil {
			t.Errorf("revoking again: %v", err)
		}
		if got := f.events(t, scim.ListEventsInput{ConnectionRef: ref}); len(got) != 4 {
			t.Errorf("events %v", got)
		}

		time.Sleep(24 * time.Hour)
		wantError(t, f.as(second.Token).send(t, "GET", "/Users", nil), 401, "", "Invalid SCIM bearer token")
		if c := f.state(t, ref).Credentials; !slices.ContainsFunc(c, func(c *scim.ManagedCredential) bool { return c.Status == scim.CredentialExpired }) {
			t.Error("no credential is shown as expired")
		}
	})
}

// A failure to record the use of a credential keeps nobody out.
func TestUseCannotBeRecorded(t *testing.T) {
	t.Parallel()
	trace := &tracer{Opener: memory.New()}
	f := start(t, catalog(), func(c *betterauth.Config) { c.Database = trace })
	issued, _ := f.connect(t, "acme")
	trace.set(func(_ context.Context, op, table string) error {
		if op == "update" && table == "scimManagedCredential" {
			return errStoreDown
		}
		return nil
	})
	f.as(issued.Token).get(t, "/Users")
}

func TestManagedNamespace(t *testing.T) {
	t.Parallel()
	asked := 0
	f := start(t, catalog(func(c *scim.Config) {
		c.Connections = []scim.Connection{{ID: "static", Credentials: []scim.Credential{{ID: "a", Token: "ba_scim_credential_static.token"}}}}
		c.VerifyToken = func(context.Context, *betterauth.Request, string) (*scim.Verification, error) {
			asked++
			return tenant("tenant", "workspace"), nil
		}
	}))
	f.as("ba_scim_credential_static.token").get(t, "/Users")
	f.as("ba_scim_credential_unknown.token").send(t, "GET", "/Users", nil).Want(t, 401)
	if asked != 0 {
		t.Error("the application was asked for a token of the catalog")
	}
	f.as("opaque").get(t, "/Users")
	if asked != 1 {
		t.Errorf("the application was asked %d times", asked)
	}
	if got := row[scim.ConnectionRow](t, f, db.Eq("connectionId", "static")); got.Status != scim.Active {
		t.Errorf("connection %+v", got)
	}
}

func TestManagedErrors(t *testing.T) {
	t.Parallel()
	f := start(t, catalog(func(c *scim.Config) { c.Managed.MaxActiveCredentials = 2 }))
	issued, ref := f.connect(t, "acme")
	foreign := scim.ConnectionRef{ConnectionID: ref.ConnectionID, ProvisioningDomainID: "other"}
	unknown := scim.ConnectionRef{ConnectionID: "ba_scim_connection_unknown", ProvisioningDomainID: "acme"}
	ctx := t.Context()
	for _, ref := range []scim.ConnectionRef{foreign, unknown} {
		_, get := f.scim.API.GetConnection.Call(ctx, ref)
		_, rotate := f.scim.API.RotateCredential.Call(ctx, scim.RotateCredentialInput{ConnectionRef: ref, ActorID: "a", Policy: policy()})
		_, revoke := f.scim.API.RevokeCredential.Call(ctx, scim.RevokeCredentialInput{ConnectionRef: ref, ActorID: "a", CredentialID: issued.Credential.CredentialID})
		_, events := f.scim.API.ListEvents.Call(ctx, scim.ListEventsInput{ConnectionRef: ref})
		_, retire := f.scim.API.RetireConnection.Call(ctx, scim.RetireConnectionInput{ConnectionRef: ref, ActorID: "a"})
		for i, err := range []error{get, rotate, revoke, events, retire} {
			if statusOf(err) != 404 || err.Error() != "Managed SCIM connection not found" {
				t.Errorf("%s in %s, call %d: %v", ref.ConnectionID, ref.ProvisioningDomainID, i, err)
			}
		}
	}
	if _, err := f.scim.API.RevokeCredential.Call(ctx, scim.RevokeCredentialInput{ConnectionRef: ref, ActorID: "a", CredentialID: "ba_scim_credential_unknown"}); statusOf(err) != 404 {
		t.Errorf("unknown credential: %v", err)
	}
	if _, err := f.scim.API.GetConnection.Call(ctx, scim.ConnectionRef{ConnectionID: "workforce", ProvisioningDomainID: "acme"}); statusOf(err) != 400 {
		t.Errorf("static id: %v", err)
	}

	for name, p := range map[string]scim.Policy{
		"past":     {Scopes: scim.AllScopes(), ExpiresAt: time.Now().Add(-time.Second)},
		"no end":   {Scopes: scim.AllScopes()},
		"none":     {ExpiresAt: time.Now().Add(time.Hour)},
		"repeated": {Scopes: []scim.Scope{scim.UsersRead, scim.UsersRead}, ExpiresAt: time.Now().Add(time.Hour)},
		"unknown":  {Scopes: []scim.Scope{"scim.all"}, ExpiresAt: time.Now().Add(time.Hour)},
	} {
		in := newRequest("acme")
		in.Policy = p
		if _, err := f.scim.API.CreateConnection.Call(ctx, in); statusOf(err) != 400 {
			t.Errorf("create, %s: %v", name, err)
		}
		if _, err := f.scim.API.RotateCredential.Call(ctx, scim.RotateCredentialInput{ConnectionRef: ref, ActorID: "a", Policy: p}); statusOf(err) != 400 {
			t.Errorf("rotate, %s: %v", name, err)
		}
	}

	f.rotate(t, ref, policy())
	const full = "Managed SCIM connection has the maximum number of active credentials"
	if _, err := f.scim.API.RotateCredential.Call(ctx, scim.RotateCredentialInput{ConnectionRef: ref, ActorID: "a", Policy: policy()}); statusOf(err) != 409 || err.Error() != full {
		t.Errorf("a third credential: %v", err)
	}
	off := start(t, scim.Config{})
	if _, err := off.scim.API.ListConnections.Call(ctx, scim.ListConnectionsInput{ProvisioningDomainID: "acme"}); statusOf(err) != 400 || err.Error() != "SCIM managed connections are not configured" {
		t.Errorf("without a catalog: %v", err)
	}
	if off.Schema().Table("scimManagedConnection") != nil {
		t.Error("the tables of the catalog exist without it")
	}
}

func TestCredentialSlots(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		database := memory.New()
		server := func(limit int) *fixture {
			return start(t, catalog(func(c *scim.Config) { c.Managed.MaxActiveCredentials = limit }), func(c *betterauth.Config) { c.Database = database })
		}
		f := server(3)
		_, ref := f.connect(t, "acme")
		short := policy()
		short.ExpiresAt = time.Now().Add(time.Minute)
		f.rotate(t, ref, short)
		f.rotate(t, ref, policy())
		in := scim.RotateCredentialInput{ConnectionRef: ref, ActorID: "a", Policy: policy()}
		if _, err := f.scim.API.RotateCredential.Call(t.Context(), in); statusOf(err) != 409 {
			t.Errorf("a fourth credential: %v", err)
		}
		// An expired credential makes room.
		time.Sleep(time.Minute)
		f.rotate(t, ref, policy())
		// A lower limit counts those that are there, wherever they are.
		lower := server(2)
		if _, err := lower.scim.API.RotateCredential.Call(t.Context(), in); statusOf(err) != 409 {
			t.Errorf("with a lower limit: %v", err)
		}
		active := func() (ids []string) {
			for _, c := range lower.state(t, ref).Credentials {
				if c.Status == scim.CredentialActive {
					ids = append(ids, c.CredentialID)
				}
			}
			return ids
		}
		for _, id := range active()[:2] {
			if _, err := lower.scim.API.RevokeCredential.Call(t.Context(), scim.RevokeCredentialInput{ConnectionRef: ref, ActorID: "a", CredentialID: id}); err != nil {
				t.Fatal(err)
			}
		}
		lower.rotate(t, ref, policy())
		if _, err := lower.scim.API.RotateCredential.Call(t.Context(), in); statusOf(err) != 409 || len(active()) != 2 {
			t.Errorf("%d active credentials, %v", len(active()), err)
		}
	})
}

func TestSlotsAtOnce(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"memory", "postgres"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const limit = 3
			f := startWith(t, betterauthtest.Options{Database: betterauthtest.Database(name), DisableTestUser: true}, catalog(func(c *scim.Config) { c.Managed.MaxActiveCredentials = limit }))
			first, ref := f.connect(t, "acme")
			var wg sync.WaitGroup
			for range 6 {
				wg.Go(func() {
					_, err := f.scim.API.RotateCredential.Call(t.Context(), scim.RotateCredentialInput{ConnectionRef: ref, ActorID: "a", Policy: policy()})
					if err != nil && statusOf(err) != 409 {
						t.Error(err)
					}
				})
			}
			wg.Go(func() {
				_, err := f.scim.API.RevokeCredential.Call(t.Context(), scim.RevokeCredentialInput{ConnectionRef: ref, ActorID: "a", CredentialID: first.Credential.CredentialID})
				if err != nil && statusOf(err) != 409 {
					t.Error(err)
				}
			})
			wg.Wait()
			active := rows[scim.ManagedCredentialRow](t, f, db.Eq("status", scim.CredentialActive))
			if len(active) == 0 || len(active) > limit {
				t.Errorf("%d active credentials", len(active))
			}
			events, revision := rows[scim.ManagedEventRow](t, f), row[scim.ManagedConnectionRow](t, f).Revision
			if len(events) != revision {
				t.Errorf("%d events at revision %d", len(events), revision)
			}
		})
	}
}

func TestRetireManagedConnection(t *testing.T) {
	t.Parallel()
	app := &recorder{}
	f := start(t, catalog(func(c *scim.Config) { c.Projection = scim.Projection{Reconcile: app.reconcile} }), quiet)
	issued, ref := f.connect(t, "acme")
	second := f.rotate(t, ref, policy())
	f.as(issued.Token).create(t, "/Users", person("a@example.com"))
	user := row[betterauth.User](t, f)
	f.session(t, user.ID)
	retire := func() (*scim.RetiredConnection, error) {
		return f.scim.API.RetireConnection.Call(t.Context(), scim.RetireConnectionInput{ConnectionRef: ref, ActorID: "root"})
	}

	app.fail = func(scim.AccessState) error {
		// The credentials are unusable before anything is reconciled.
		for _, token := range []string{issued.Token, second.Token} {
			if res := f.as(token).send(t, "GET", "/Schemas", nil); res.Status != 200 {
				t.Errorf("discovery needs a credential: %d", res.Status)
			}
		}
		return errors.New("not now")
	}
	if _, err := retire(); err == nil {
		t.Fatal("the failure was not reported")
	}
	state := f.state(t, ref)
	if state.Connection.Status != scim.ManagedDecommissioning || *state.Connection.DecommissionStartedBy != "root" || state.Connection.DecommissionedAt != nil {
		t.Errorf("after the failure: %+v", state.Connection)
	}
	for _, c := range state.Credentials {
		if c.Status != scim.CredentialDecommissioned {
			t.Errorf("credential %+v", c)
		}
	}
	f.as(issued.Token).send(t, "GET", "/Users", nil).Want(t, 401)
	if _, err := f.scim.API.RotateCredential.Call(t.Context(), scim.RotateCredentialInput{ConnectionRef: ref, ActorID: "a", Policy: policy()}); statusOf(err) != 409 {
		t.Errorf("rotating: %v", err)
	}
	if _, err := f.scim.API.RevokeCredential.Call(t.Context(), scim.RevokeCredentialInput{ConnectionRef: ref, ActorID: "a", CredentialID: issued.Credential.CredentialID}); statusOf(err) != 409 {
		t.Errorf("revoking: %v", err)
	}

	app.fail = nil
	res, err := retire()
	if err != nil || res.Connection.Status != scim.ManagedDecommissioned || *res.Connection.DecommissionedBy != "root" || res.Decommission.Status != scim.Complete || res.Decommission.ReconciledUsers != 1 {
		t.Errorf("got %+v, %v", res, err)
	}
	if n := len(rows[betterauth.Session](t, f)); n != 0 {
		t.Errorf("%d sessions", n)
	}
	again, err := retire()
	if err != nil || !equal(again.Connection, res.Connection) || !equal(again.Decommission, object{"status": "complete", "retryAfter": nil}) {
		t.Errorf("again: %s, %v", mustJSON(t, again), err)
	}
	want := []string{"1 connection.created", "2 credential.issued", "3 credential.rotated", "4 connection.decommissioning", "5 connection.decommissioned"}
	if got := f.events(t, scim.ListEventsInput{ConnectionRef: ref}); !slices.Equal(got, want) {
		t.Errorf("events %v", got)
	}
}
