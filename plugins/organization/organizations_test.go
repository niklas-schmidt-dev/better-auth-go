package organization_test

import (
	"context"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

func setActive(id string) organization.SetActiveOrganizationInput {
	return organization.SetActiveOrganizationInput{OrganizationID: opt.Of(id)}
}

var noOrganization = organization.SetActiveOrganizationInput{OrganizationID: opt.Null[string]()}

func TestCreateOrganization(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})

	t.Run("with a session", func(t *testing.T) {
		created := call(t, a.org.API.CreateOrganization, a.owner, organization.CreateOrganizationInput{
			Name: "Acme", Slug: "acme", Metadata: map[string]any{"plan": "pro"}, UserID: "somebody else",
		})
		if created.Name != "Acme" || created.Metadata["plan"] != "pro" || len(created.Members) != 1 || created.Members[0].Role != "owner" || created.Members[0].UserID != a.owner.ID {
			t.Errorf("created %+v", created)
		}
		if id, _ := a.active(t, a.owner); id != created.ID {
			t.Errorf("the active organization is %q", id)
		}
		call(t, a.org.API.CreateOrganization, a.owner, organization.CreateOrganizationInput{Name: "Second", Slug: "second", KeepCurrentActiveOrganization: true})
		if id, _ := a.active(t, a.owner); id != created.ID {
			t.Error("the active organization has changed")
		}
	})
	t.Run("from the server", func(t *testing.T) {
		created := call(t, a.org.API.CreateOrganization, nil, organization.CreateOrganizationInput{Name: "Server", Slug: "server", UserID: a.owner.ID})
		if len(created.Members) != 1 || created.Members[0].Role != "owner" || created.Members[0].UserID != a.owner.ID {
			t.Errorf("created %+v", created)
		}
		for _, id := range []string{"", "unknown"} {
			refused(t, a.org.API.CreateOrganization, nil, organization.CreateOrganizationInput{Name: "x", Slug: "x", UserID: id}, http.StatusUnauthorized, nil)
		}
		// Over HTTP or on behalf of somebody, a user id is no credential.
		a.Client().Post(t, "/organization/create", map[string]any{"name": "x", "slug": "x", "userId": a.owner.ID}).Want(t, http.StatusUnauthorized)
	})
	t.Run("slug", func(t *testing.T) {
		check := organization.CheckOrganizationSlugInput{Slug: "free"}
		if !call(t, a.org.API.CheckOrganizationSlug, a.owner, check).Status {
			t.Error("a free slug is reported as taken")
		}
		check.Slug = "acme"
		refused(t, a.org.API.CheckOrganizationSlug, a.owner, check, http.StatusBadRequest, organization.ErrSlugTaken)
		refused(t, a.org.API.CreateOrganization, a.owner, organization.CreateOrganizationInput{Name: "x", Slug: "acme"}, http.StatusBadRequest, organization.ErrOrganizationAlreadyExists)
	})
	t.Run("invalid input", func(t *testing.T) {
		for _, body := range []map[string]any{{"name": "x", "slug": ""}, {"name": "", "slug": "x"}, {"name": "x"}, {"name": "x", "slug": "x", "metadata": "text"}} {
			a.owner.Post(t, "/organization/create", body).WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
		}
	})
	t.Run("logo", func(t *testing.T) {
		body := a.owner.Post(t, "/organization/create", map[string]any{"name": "x", "slug": "no-logo", "logo": nil}).Want(t, 200).Decode[map[string]any](t)
		if logo, ok := body["logo"]; !ok || logo != nil {
			t.Errorf("logo is %v", logo)
		}
		if _, ok := body["metadata"]; ok {
			t.Error("metadata that nobody gave is in the response")
		}
	})
}

func TestWhoMayCreate(t *testing.T) {
	t.Parallel()
	create := func(slug string) organization.CreateOrganizationInput {
		return organization.CreateOrganizationInput{Name: slug, Slug: slug}
	}
	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		a := start(t, organization.Config{DisableCreation: true})
		refused(t, a.org.API.CreateOrganization, a.owner, create("a"), http.StatusForbidden, organization.ErrNotAllowedToCreateOrganization)
		in := create("internal")
		in.UserID = a.owner.ID
		call(t, a.org.API.CreateOrganization, nil, in)
	})
	t.Run("some", func(t *testing.T) {
		t.Parallel()
		a := start(t, organization.Config{AllowCreation: func(_ context.Context, u *betterauth.User) (bool, error) {
			return strings.HasPrefix(u.Email, "test@"), nil
		}})
		call(t, a.org.API.CreateOrganization, a.owner, create("a"))
		refused(t, a.org.API.CreateOrganization, a.person(t, "bob@example.com"), create("b"), http.StatusForbidden, organization.ErrNotAllowedToCreateOrganization)
	})
	t.Run("a number", func(t *testing.T) {
		t.Parallel()
		a := start(t, organization.Config{MaxOrganizations: 2})
		call(t, a.org.API.CreateOrganization, a.owner, create("a"))
		call(t, a.org.API.CreateOrganization, a.owner, create("b"))
		refused(t, a.org.API.CreateOrganization, a.owner, create("c"), http.StatusForbidden, organization.ErrTooManyOrganizations)
	})
	t.Run("a function", func(t *testing.T) {
		t.Parallel()
		reached := false
		a := start(t, organization.Config{OrganizationLimitReached: func(context.Context, *betterauth.User) (bool, error) { return reached, nil }})
		call(t, a.org.API.CreateOrganization, a.owner, create("a"))
		reached = true
		refused(t, a.org.API.CreateOrganization, a.owner, create("b"), http.StatusForbidden, organization.ErrTooManyOrganizations)
	})
}

func TestUpdateOrganization(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	a.create(t, a.owner, "other")
	logo := "https://example.com/logo.png"
	o := call(t, a.org.API.CreateOrganization, a.owner, organization.CreateOrganizationInput{Name: "Acme", Slug: "acme", Logo: &logo})
	update := func(u organization.OrganizationUpdate) organization.UpdateOrganizationInput {
		return organization.UpdateOrganizationInput{OrganizationID: o.ID, Data: u}
	}

	if got := call(t, a.org.API.UpdateOrganization, a.owner, update(organization.OrganizationUpdate{Name: new("Acme Inc")})); got.Name != "Acme Inc" || got.Slug != "acme" || got.Logo == nil {
		t.Errorf("after a new name: %+v", got)
	}
	refused(t, a.org.API.UpdateOrganization, a.owner, update(organization.OrganizationUpdate{Slug: new("other")}), http.StatusBadRequest, organization.ErrSlugTaken)
	call(t, a.org.API.UpdateOrganization, a.owner, update(organization.OrganizationUpdate{Slug: new("acme")})) // its own
	for _, metadata := range []map[string]any{{"test": "test2"}, {"constructor": "acme"}, {}} {
		got := call(t, a.org.API.UpdateOrganization, a.owner, update(organization.OrganizationUpdate{Metadata: metadata}))
		if !reflect.DeepEqual(got.Metadata, metadata) {
			t.Errorf("metadata is %v, want %v", got.Metadata, metadata)
		}
		if stored := a.first[organization.Organization](t, db.Eq("id", o.ID)); !reflect.DeepEqual(map[string]any(stored.Metadata), metadata) {
			t.Errorf("stored metadata is %v, want %v", stored.Metadata, metadata)
		}
	}
	if got := call(t, a.org.API.UpdateOrganization, a.owner, update(organization.OrganizationUpdate{Logo: opt.Null[string]()})); got.Logo != nil {
		t.Errorf("logo is %q", *got.Logo)
	}
	if got := call(t, a.org.API.UpdateOrganization, a.owner, update(organization.OrganizationUpdate{})); got.Name != "Acme Inc" {
		t.Errorf("after an update of nothing: %+v", got)
	}
	for _, data := range []map[string]any{{"slug": ""}, {"name": ""}, {"name": nil}} {
		a.owner.Post(t, "/organization/update", map[string]any{"organizationId": o.ID, "data": data}).WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
	}
	bob := a.person(t, "bob@example.com")
	refused(t, a.org.API.UpdateOrganization, bob, update(organization.OrganizationUpdate{Name: new("x")}), http.StatusBadRequest, organization.ErrUserNotMember)
	a.join(t, o.ID, bob, "member")
	refused(t, a.org.API.UpdateOrganization, bob, update(organization.OrganizationUpdate{Name: new("x")}), http.StatusForbidden, organization.ErrNotAllowedToUpdateOrganization)
}

func TestReadOrganization(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	first := a.create(t, a.owner, "first")
	second := call(t, a.org.API.CreateOrganization, a.owner, organization.CreateOrganizationInput{Name: "second", Slug: "second", Metadata: map[string]any{"plan": "free"}})
	a.invite(t, a.owner, "invited@example.com", nil, "member")
	outsider := a.person(t, "outsider@example.com")

	for _, tt := range []struct {
		name, id, slug, want string
	}{
		{"by id", first.ID, "", "first"},
		{"by slug", "", "first", "first"},
		{"the slug wins", first.ID, "second", "second"},
		{"the active one", "", "", "second"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := call(t, a.org.API.GetOrganization, a.owner, organization.GetOrganizationInput{OrganizationID: tt.id, OrganizationSlug: tt.slug})
			full := call(t, a.org.API.GetFullOrganization, a.owner, organization.GetFullOrganizationInput{OrganizationID: tt.id, OrganizationSlug: tt.slug})
			if got.Slug != tt.want || full.Slug != tt.want || full.ID != got.ID || len(full.Members) != 1 || full.Members[0].User.Email != a.owner.Email {
				t.Errorf("got %+v and %+v", got, full)
			}
		})
	}
	t.Run("content", func(t *testing.T) {
		short := a.owner.Get(t, "/organization/get-organization").Want(t, 200).Decode[map[string]any](t)
		full := a.owner.Get(t, "/organization/get-full-organization").Want(t, 200).Decode[map[string]any](t)
		if short["metadata"] != `{"plan":"free"}` || short["id"] != second.ID || full["name"] != short["name"] {
			t.Errorf("got %v", short)
		}
		for _, name := range []string{"members", "invitations", "teams"} {
			if _, ok := short[name]; ok {
				t.Errorf("get-organization has %s", name)
			}
		}
		if invitations := full["invitations"].([]any); len(invitations) != 1 || invitations[0].(map[string]any)["email"] != "invited@example.com" || invitations[0].(map[string]any)["role"] != "member" {
			t.Errorf("invitations: %v", full["invitations"])
		}
		if _, ok := full["teams"]; ok {
			t.Error("there are teams although they are not enabled")
		}
	})
	t.Run("members limit", func(t *testing.T) {
		a.join(t, second.ID, a.person(t, "bob@example.com"), "member")
		for limit, want := range map[any]int{nil: 2, 1: 1, "1": 1, "x": 2, 0: 2} {
			if got := call(t, a.org.API.GetFullOrganization, a.owner, organization.GetFullOrganizationInput{MembersLimit: limit}); len(got.Members) != want {
				t.Errorf("limit %v: %d members", limit, len(got.Members))
			}
		}
	})
	t.Run("refused", func(t *testing.T) {
		mine := a.create(t, outsider, "mine")
		refused(t, a.org.API.GetOrganization, outsider, organization.GetOrganizationInput{OrganizationID: "unknown"}, http.StatusBadRequest, organization.ErrOrganizationNotFound)
		refused(t, a.org.API.GetFullOrganization, outsider, organization.GetFullOrganizationInput{OrganizationID: "unknown"}, http.StatusBadRequest, organization.ErrOrganizationNotFound)
		if id, _ := a.active(t, outsider); id != mine.ID {
			t.Error("an unknown id has reset the active organization")
		}
		refused(t, a.org.API.GetOrganization, outsider, organization.GetOrganizationInput{OrganizationID: first.ID}, http.StatusForbidden, organization.ErrUserNotMember)
		if id, _ := a.active(t, outsider); id != "" {
			t.Error("the active organization was not reset")
		}
		refused(t, a.org.API.GetFullOrganization, outsider, organization.GetFullOrganizationInput{OrganizationSlug: "first"}, http.StatusForbidden, organization.ErrUserNotMember)
	})
	t.Run("no active organization", func(t *testing.T) {
		call(t, a.org.API.SetActiveOrganization, a.owner, noOrganization)
		for _, path := range []string{"get-organization", "get-full-organization"} {
			if body := string(a.owner.Get(t, "/organization/"+path).Want(t, 200).Body); body != "null" {
				t.Errorf("%s: %s", path, body)
			}
		}
	})
	t.Run("list", func(t *testing.T) {
		got := call(t, a.org.API.ListOrganizations, a.owner, betterauth.None{})
		equal(t, "organizations", each(got, func(o organization.Organization) string { return o.Slug }), []string{"first", "second"})
		if body := string(a.person(t, "nobody@example.com").Get(t, "/organization/list").Want(t, 200).Body); body != "[]" {
			t.Errorf("without organizations: %s", body)
		}
	})
}

func TestSetActiveOrganization(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	first, second := a.create(t, a.owner, "first"), a.create(t, a.owner, "second")
	want := func(id string) {
		t.Helper()
		if got, _ := a.active(t, a.owner); got != id {
			t.Errorf("the active organization is %q, want %q", got, id)
		}
	}
	if got := call(t, a.org.API.SetActiveOrganization, a.owner, setActive(first.ID)); got.ID != first.ID {
		t.Errorf("got %+v", got)
	}
	want(first.ID)
	call(t, a.org.API.SetActiveOrganization, a.owner, organization.SetActiveOrganizationInput{OrganizationSlug: "second"})
	want(second.ID)
	if got := call(t, a.org.API.SetActiveOrganization, a.owner, organization.SetActiveOrganizationInput{}); got.ID != second.ID {
		t.Errorf("without a value: %+v", got)
	}
	refused(t, a.org.API.SetActiveOrganization, a.owner, organization.SetActiveOrganizationInput{OrganizationSlug: "unknown"}, http.StatusBadRequest, organization.ErrOrganizationNotFound)
	want(second.ID)
	reply := a.owner.Post(t, "/organization/set-active", map[string]any{"organizationId": nil}).Want(t, 200)
	if _, ok := reply.Cookie("better-auth.session_token"); !ok || string(reply.Body) != "null" {
		t.Errorf("leaving the organization: %s, cookies %v", reply.Body, reply.Cookies())
	}
	want("")
	if got := call(t, a.org.API.SetActiveOrganization, a.owner, noOrganization); got != nil {
		t.Errorf("got %+v", got)
	}

	outsider := a.person(t, "outsider@example.com")
	a.create(t, outsider, "mine")
	refused(t, a.org.API.SetActiveOrganization, outsider, setActive(first.ID), http.StatusForbidden, organization.ErrUserNotMember)
	if id, _ := a.active(t, outsider); id != "" {
		t.Error("the active organization was not reset")
	}
}

// With the cookie cache a session is not read from the database, so changes must
// reach the cookie.
func TestActiveOrganizationInCookieCache(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{}, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true })
	active := func(p *person) any {
		body := p.Get(t, "/get-session").Want(t, 200).Decode[map[string]map[string]any](t)
		return body["session"]["activeOrganizationId"]
	}
	created := a.owner.Post(t, "/organization/create", map[string]any{"name": "Acme", "slug": "acme"}).Want(t, 200).Decode[map[string]any](t)
	if got := active(a.owner); got != created["id"] {
		t.Errorf("after creating: %v", got)
	}
	bob := a.person(t, "bob@example.com")
	if active(bob) != nil {
		t.Error("there is an active organization already")
	}
	i := a.invite(t, a.owner, bob.Email, nil, "member")
	bob.Post(t, "/organization/accept-invitation", map[string]any{"invitationId": i.ID}).Want(t, 200)
	if got := active(bob); got != created["id"] {
		t.Errorf("after accepting an invitation: %v", got)
	}
	bob.Post(t, "/organization/leave", map[string]any{"organizationId": created["id"]}).Want(t, 200)
	if got := active(bob); got != nil {
		t.Errorf("after leaving: %v", got)
	}
}

func TestDeleteOrganization(t *testing.T) {
	t.Parallel()
	for _, database := range databases {
		t.Run(database.name, func(t *testing.T) {
			t.Parallel()
			control := organization.DefaultControl
			a := startOn(t, database.options, organization.Config{
				Teams: organization.Teams{Enabled: true}, DynamicRoles: organization.DynamicRoles{Enabled: true}, Control: control,
			}, database.configure(t))
			o, kept := a.create(t, a.owner, "acme"), a.create(t, a.owner, "kept")
			call(t, a.org.API.SetActiveOrganization, a.owner, setActive(o.ID))
			bob := a.person(t, "bob@example.com")
			a.join(t, o.ID, bob, "admin")
			a.invite(t, a.owner, "carol@example.com", nil, "member")
			call(t, a.org.API.CreateRole, a.owner, organization.CreateRoleInput{Role: "auditor", Permission: map[string][]string{"ac": {"read"}}})
			in := organization.DeleteOrganizationInput{OrganizationID: o.ID}

			refused(t, a.org.API.DeleteOrganization, a.person(t, "outsider@example.com"), in, http.StatusBadRequest, organization.ErrUserNotMember)
			refused(t, a.org.API.DeleteOrganization, bob, in, http.StatusForbidden, organization.ErrNotAllowedToDeleteOrganization)
			if got := call(t, a.org.API.DeleteOrganization, a.owner, in); got.ID != o.ID {
				t.Errorf("deleted %+v", got)
			}
			of := db.Eq("organizationId", o.ID)
			left := a.count[organization.Member](t, of) + a.count[organization.Invitation](t, of) + a.count[organization.Team](t, of) +
				a.count[organization.DynamicRole](t, of) + a.count[organization.Organization](t, db.Eq("id", o.ID))
			if left != 0 || a.count[organization.TeamMember](t) != 1 || a.count[organization.Member](t) != 1 {
				t.Errorf("%d rows are left, %d team members, %d members", left, a.count[organization.TeamMember](t), a.count[organization.Member](t))
			}
			if id, _ := a.active(t, a.owner); id != "" {
				t.Error("the deleted organization is still active")
			}
			refused(t, a.org.API.GetFullOrganization, bob, organization.GetFullOrganizationInput{}, http.StatusBadRequest, organization.ErrOrganizationNotFound)
			call(t, a.org.API.GetOrganization, a.owner, organization.GetOrganizationInput{OrganizationID: kept.ID})
		})
	}
	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		a := start(t, organization.Config{DisableDeletion: true})
		o := a.create(t, a.owner, "acme")
		refused(t, a.org.API.DeleteOrganization, a.owner, organization.DeleteOrganizationInput{OrganizationID: o.ID}, http.StatusNotFound, organization.ErrDeletionDisabled)
	})
}

// The number of queries must not depend on the number of rows.
func TestQueryCount(t *testing.T) {
	t.Parallel()
	var queries atomic.Int32
	a := start(t, organization.Config{MaxMembers: 500, Teams: organization.Teams{Enabled: true}}, func(c *betterauth.Config) {
		c.Trace = func(ctx context.Context, op betterauth.Operation) (context.Context, func(betterauth.Outcome)) {
			if op.Attribute(betterauth.AttrDBOperation) != nil {
				queries.Add(1)
			}
			return ctx, func(betterauth.Outcome) {}
		}
	})
	o := a.create(t, a.owner, "acme")
	measure := func() (counts [5]int32) {
		for i, run := range []func(){
			func() { call(t, a.org.API.GetFullOrganization, a.owner, organization.GetFullOrganizationInput{}) },
			func() { call(t, a.org.API.ListMembers, a.owner, organization.ListMembersInput{}) },
			func() { call(t, a.org.API.ListOrganizations, a.owner, betterauth.None{}) },
			func() { call(t, a.org.API.ListUserTeams, a.owner, organization.ListUserTeamsInput{}) },
			func() {
				if _, err := a.org.Membership(t.Context(), o.ID, a.owner.ID); err != nil {
					t.Error(err)
				}
			},
		} {
			queries.Store(0)
			run()
			counts[i] = queries.Load()
		}
		return counts
	}
	before := measure()
	for i := range 20 {
		u := a.insert(t, &betterauth.User{Name: "x", Email: "u" + strconv.Itoa(i) + "@example.com"})
		call(t, a.org.API.AddMember, nil, organization.AddMemberInput{UserID: u.ID, OrganizationID: o.ID, Role: []string{"member"}})
		a.create(t, a.owner, "acme-"+strconv.Itoa(i))
	}
	call(t, a.org.API.SetActiveOrganization, a.owner, setActive(o.ID))
	if after := measure(); after != before {
		t.Errorf("queries grew from %v to %v", before, after)
	}
	if before[4] != 1 {
		t.Errorf("a membership takes %d queries", before[4])
	}
	t.Logf("full organization, members, organizations, teams, membership: %v queries", before)
}
