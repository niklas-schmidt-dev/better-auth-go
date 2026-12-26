package organization_test

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

func answer(i *organization.Invitation) organization.InvitationInput {
	return organization.InvitationInput{InvitationID: i.ID}
}

func inviteInput(email string, roles ...string) organization.CreateInvitationInput {
	return organization.CreateInvitationInput{Email: email, Role: roles}
}

func ids(list []organization.Invitation) []string {
	return each(list, func(i organization.Invitation) string { return i.ID })
}

func TestInvite(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	o := a.create(t, a.owner, "acme")
	for _, role := range []string{"owner", "admin", "member"} {
		t.Run("as "+role, func(t *testing.T) {
			email := role + "@example.com"
			i := a.invite(t, a.owner, email, nil, role)
			if i.Email != email || i.Role != role || i.Status != organization.Pending || i.InviterID != a.owner.ID || i.OrganizationID != o.ID {
				t.Errorf("invited %+v", i)
			}
			p := a.person(t, email)
			refused(t, a.org.API.AcceptInvitation, p, organization.InvitationInput{InvitationID: "123"}, http.StatusBadRequest, organization.ErrInvitationNotFound)
			refused(t, a.org.API.AcceptInvitation, a.owner, answer(i), http.StatusForbidden, organization.ErrNotTheRecipient)
			got := call(t, a.org.API.AcceptInvitation, p, answer(i))
			if got.Invitation.Status != organization.Accepted || got.Member.Role != role || got.Member.UserID != p.ID {
				t.Errorf("accepted %+v, %+v", got.Invitation, got.Member)
			}
			if id, _ := a.active(t, p); id != o.ID {
				t.Error("the organization is not active")
			}
			refused(t, a.org.API.AcceptInvitation, p, answer(i), http.StatusBadRequest, organization.ErrInvitationNotFound)
		})
	}
	admin := a.person(t, "second-admin@example.com")
	a.join(t, o.ID, admin, "admin")

	t.Run("roles", func(t *testing.T) {
		for _, tt := range []struct {
			by    *person
			roles []string
			want  string
			err   *betterauth.Error
		}{
			{a.owner, []string{"admin", "member"}, "admin,member", nil},
			{a.owner, []string{"member, admin"}, "member,admin", nil},
			{a.owner, []string{"owner"}, "owner", nil},
			{admin, []string{"owner"}, "", organization.ErrNotAllowedToInviteRole},
			{admin, []string{"admin, owner"}, "", organization.ErrNotAllowedToInviteRole},
			{admin, []string{"admin", " owner "}, "", organization.ErrNotAllowedToInviteRole},
			{a.owner, []string{" , "}, "", organization.ErrRoleNotFound},
		} {
			email := strings.ToLower(regexp.MustCompile(`\W+`).ReplaceAllString(strings.Join(tt.roles, "-"), "-")) + "x@roles.example.com"
			if tt.err != nil {
				status := http.StatusForbidden
				if tt.err == organization.ErrRoleNotFound {
					status = http.StatusBadRequest
				}
				refused(t, a.org.API.CreateInvitation, tt.by, inviteInput(email, tt.roles...), status, tt.err)
			} else if i := a.invite(t, tt.by, email, nil, tt.roles...); i.Role != tt.want {
				t.Errorf("%q is stored as %q", tt.roles, i.Role)
			}
		}
		err := refused(t, a.org.API.CreateInvitation, a.owner, inviteInput("x@example.com", "admin", "king", "queen"), http.StatusBadRequest, nil)
		if err.Message != "ROLE_NOT_FOUND: king, queen" {
			t.Errorf("message %q", err.Message)
		}
	})
	t.Run("an owner with several roles", func(t *testing.T) {
		second := a.create(t, a.owner, "second")
		m := call(t, a.org.API.UpdateMemberRole, a.owner, organization.UpdateMemberRoleInput{MemberID: second.Members[0].ID, Role: []string{"owner", "admin"}})
		if m.Role != "owner,admin" {
			t.Errorf("role %q", m.Role)
		}
		a.invite(t, a.owner, "x@example.com", nil, "owner")
		call(t, a.org.API.SetActive, a.owner, setActive(o.ID))
	})
	t.Run("the same address", func(t *testing.T) {
		email := "casing@example.com"
		i := a.invite(t, a.owner, "Casing@Example.com", nil, "member")
		if i.Email != email {
			t.Errorf("the address is stored as %q", i.Email)
		}
		for _, e := range []string{email, strings.ToUpper(email)} {
			refused(t, a.org.API.CreateInvitation, a.owner, inviteInput(e, "member"), http.StatusBadRequest, organization.ErrAlreadyInvited)
		}
		p := a.verified(t, email)
		list := call(t, a.org.API.ListUserInvitations, p, organization.ListUserInvitationsInput{})
		if len(list) != 1 || list[0].ID != i.ID || list[0].OrganizationName != "acme" {
			t.Errorf("invitations of the user: %+v", list)
		}
		call(t, a.org.API.AcceptInvitation, p, answer(i))
		for _, e := range []string{email, strings.ToUpper(email)} {
			refused(t, a.org.API.CreateInvitation, a.owner, inviteInput(e, "member"), http.StatusBadRequest, organization.ErrAlreadyMember)
		}
	})
	t.Run("refused", func(t *testing.T) {
		member := a.person(t, "plain@example.com")
		a.join(t, o.ID, member, "member")
		refused(t, a.org.API.CreateInvitation, member, inviteInput("x@example.com", "member"), http.StatusForbidden, organization.ErrNotAllowedToInvite)
		refused(t, a.org.API.CreateInvitation, a.owner, inviteInput("no address", "member"), http.StatusBadRequest, betterauth.ErrInvalidEmail)
		outsider := a.person(t, "outsider@example.com")
		refused(t, a.org.API.CreateInvitation, outsider, inviteInput("x@example.com", "member"), http.StatusBadRequest, organization.ErrOrganizationNotFound)
		in := inviteInput("x@example.com", "member")
		in.OrganizationID = o.ID
		refused(t, a.org.API.CreateInvitation, outsider, in, http.StatusBadRequest, organization.ErrMemberNotFound)
	})
}

func TestInvitationMail(t *testing.T) {
	t.Parallel()
	mails := make(chan organization.InvitationMail, 2)
	a := start(t, organization.Config{SendInvitation: func(_ context.Context, m organization.InvitationMail) error { mails <- m; return nil }})
	o := a.create(t, a.owner, "acme")
	i := a.invite(t, a.owner, "Bob@example.com", nil, "admin")
	m := <-mails
	if m.ID != i.ID || m.Email != "bob@example.com" || m.Role != "admin" || m.Organization.ID != o.ID || m.Inviter.ID != a.owner.ID || m.Member.Role != "owner" || m.Invitation.ID != i.ID {
		t.Errorf("mail %+v", m)
	}
	in := inviteInput("bob@example.com", "member")
	in.Resend = true
	if again := call(t, a.org.API.CreateInvitation, a.owner, in); again.ID != i.ID || again.Role != "admin" || again.ExpiresAt.Before(i.ExpiresAt) {
		t.Errorf("resent %+v", again)
	}
	if m := <-mails; m.ID != i.ID {
		t.Errorf("the second mail is for %q", m.ID)
	}
	if n := a.count[organization.Invitation](t); n != 1 {
		t.Errorf("%d invitations", n)
	}
}

func TestReplaceInvitations(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{ReplaceInvitations: true, MaxInvitations: 1})
	a.create(t, a.owner, "acme")
	first := a.invite(t, a.owner, "bob@example.com", nil, "member")
	in := inviteInput("bob@example.com", "member")
	in.Resend = true
	if again := call(t, a.org.API.CreateInvitation, a.owner, in); again.ID != first.ID {
		t.Error("resending has replaced the invitation")
	}
	second := a.invite(t, a.owner, "bob@example.com", nil, "admin")
	if second.ID == first.ID {
		t.Error("the invitation was not replaced")
	}
	status := map[string]organization.InvitationStatus{}
	for _, i := range call(t, a.org.API.ListInvitations, a.owner, organization.ListInvitationsInput{}) {
		status[i.ID] = i.Status
	}
	if len(status) != 2 || status[first.ID] != organization.Canceled || status[second.ID] != organization.Pending {
		t.Errorf("invitations: %v", status)
	}
}

func TestInvitationLimit(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{MaxInvitations: 1})
	a.create(t, a.owner, "acme")
	a.invite(t, a.owner, "bob@example.com", nil, "member")
	refused(t, a.org.API.CreateInvitation, a.owner, inviteInput("carol@example.com", "member"), http.StatusForbidden, organization.ErrInvitationLimitReached)

	b := start(t, organization.Config{MaxInvitationsFunc: func(_ context.Context, in organization.MaxInvitationsInput) (int, error) {
		if in.Organization.Slug != "acme" || in.Member.UserID != in.User.ID {
			t.Errorf("asked about %+v", in)
		}
		return 0, nil
	}})
	b.create(t, b.owner, "acme")
	refused(t, b.org.API.CreateInvitation, b.owner, inviteInput("bob@example.com", "member"), http.StatusForbidden, organization.ErrInvitationLimitReached)
}

func TestExpiredInvitation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := start(t, organization.Config{InvitationExpiresIn: time.Hour, MaxInvitations: 1})
		a.create(t, a.owner, "acme")
		bob := a.person(t, "bob@example.com")
		i := a.invite(t, a.owner, bob.Email, nil, "member")
		time.Sleep(time.Hour + time.Second)
		refused(t, a.org.API.AcceptInvitation, bob, answer(i), http.StatusBadRequest, organization.ErrInvitationNotFound)
		refused(t, a.org.API.GetInvitation, bob, organization.GetInvitationInput{ID: i.ID}, http.StatusBadRequest, organization.ErrInvitationNotFound)
		if got := call(t, a.org.API.RejectInvitation, bob, answer(i)); got.Invitation.Status != organization.Rejected || got.Member != nil {
			t.Errorf("rejected %+v", got)
		}
		// It neither blocks another one nor counts.
		a.invite(t, a.owner, bob.Email, nil, "member")
	})
}

func TestListUserInvitations(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	bob := a.verified(t, "bob@example.com")
	var invitations []*organization.Invitation
	for _, slug := range []string{"accepted", "rejected", "canceled", "pending"} {
		a.create(t, a.owner, slug)
		invitations = append(invitations, a.invite(t, a.owner, bob.Email, nil, "member"))
	}
	call(t, a.org.API.AcceptInvitation, bob, answer(invitations[0]))
	call(t, a.org.API.RejectInvitation, bob, answer(invitations[1]))
	if got := call(t, a.org.API.CancelInvitation, a.owner, answer(invitations[2])); got.Status != organization.Canceled {
		t.Errorf("canceled %+v", got)
	}
	check := func(what string, list []organization.UserInvitation) {
		t.Helper()
		if len(list) != 1 || list[0].ID != invitations[3].ID || list[0].Status != organization.Pending || list[0].OrganizationName != "pending" {
			t.Errorf("%s: %+v", what, list)
		}
	}
	check("own", call(t, a.org.API.ListUserInvitations, bob, organization.ListUserInvitationsInput{}))
	for _, email := range []string{bob.Email, strings.ToUpper(bob.Email)} {
		check("from the server", call(t, a.org.API.ListUserInvitations, nil, organization.ListUserInvitationsInput{Email: email}))
	}
	refused(t, a.org.API.ListUserInvitations, nil, organization.ListUserInvitationsInput{}, http.StatusBadRequest, nil)
	bob.Get(t, "/organization/list-user-invitations?email=test@test.com").Want(t, http.StatusBadRequest)
	a.Client().Get(t, "/organization/list-user-invitations?email=bob@example.com").Want(t, http.StatusBadRequest)
}

func TestInvitationRecipient(t *testing.T) {
	t.Parallel()
	custom := func(c *betterauth.Config) {
		n := 0
		c.Advanced.IDs = db.CustomIDs(func(table string) string { n++; return table + "-" + string(rune('a'+n)) })
	}
	ids := func(i db.IDs) func(*betterauth.Config) {
		return func(c *betterauth.Config) { c.Advanced.IDs = i }
	}
	for _, tt := range []struct {
		name      string
		policy    betterauth.Switch
		configure func(*betterauth.Config)
		needed    bool
	}{
		{"random ids", betterauth.Auto, nil, false},
		{"UUIDs", betterauth.Auto, ids(db.UUIDs), false},
		{"serial ids", betterauth.Auto, ids(db.SerialIDs), true},
		{"custom ids", betterauth.Auto, custom, true},
		{"always", betterauth.On, nil, true},
		{"never", betterauth.Off, ids(db.SerialIDs), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := start(t, organization.Config{RequireEmailVerification: tt.policy}, tt.configure)
			o := a.create(t, a.owner, "acme")
			i := a.invite(t, a.owner, "victim@example.com", nil, "member")
			p := a.person(t, "victim@example.com")
			get := organization.GetInvitationInput{ID: i.ID}
			// The list would reveal the ids, so it always needs a verified address.
			refused(t, a.org.API.ListUserInvitations, p, organization.ListUserInvitationsInput{}, http.StatusForbidden, organization.ErrVerifyEmailToView)
			if tt.needed {
				refused(t, a.org.API.GetInvitation, p, get, http.StatusForbidden, organization.ErrVerifyEmailToView)
				refused(t, a.org.API.AcceptInvitation, p, answer(i), http.StatusForbidden, organization.ErrVerifyEmailToAnswer)
				refused(t, a.org.API.RejectInvitation, p, answer(i), http.StatusForbidden, organization.ErrVerifyEmailToAnswer)
				if _, err := a.Users.Update(t.Context(), p.ID, db.Patch{"emailVerified": true}); err != nil {
					t.Fatal(err)
				}
				if list := call(t, a.org.API.ListUserInvitations, p, organization.ListUserInvitationsInput{}); len(list) != 1 || list[0].ID != i.ID {
					t.Errorf("invitations %+v", list)
				}
			}
			if got := call(t, a.org.API.GetInvitation, p, get); got.Email != p.Email || got.OrganizationName != "acme" || got.OrganizationSlug != "acme" || got.InviterEmail != a.owner.Email {
				t.Errorf("got %+v", got)
			}
			refused(t, a.org.API.GetInvitation, a.owner, get, http.StatusForbidden, organization.ErrNotTheRecipient)
			call(t, a.org.API.AcceptInvitation, p, answer(i))
			full := call(t, a.org.API.GetFull, a.owner, organization.GetFullInput{})
			equal(t, "members", each(full.Members, func(m organization.MemberWithUser) string { return m.User.Email }), []string{a.owner.Email, p.Email})
			if full.ID != o.ID {
				t.Errorf("organization %q", full.ID)
			}
			second := a.invite(t, a.owner, "second@example.com", nil, "member")
			if tt.needed {
				return
			}
			if got := call(t, a.org.API.RejectInvitation, a.person(t, "second@example.com"), answer(second)); got.Invitation.Status != organization.Rejected {
				t.Errorf("rejected %+v", got)
			}
		})
	}
}

func TestGetInvitation(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	o := a.create(t, a.owner, "acme")
	refused(t, a.org.API.GetInvitation, a.owner, organization.GetInvitationInput{ID: "missing"}, http.StatusBadRequest, organization.ErrInvitationNotFound)
	if r := a.Client().Get(t, "/organization/get-invitation?id=x").Want(t, http.StatusUnauthorized); r.Message() != "Not authenticated" {
		t.Errorf("message %q", r.Message())
	}
	admin := a.person(t, "admin@example.com")
	m := a.join(t, o.ID, admin, "admin")
	i := a.invite(t, admin, "bob@example.com", nil, "member")
	call(t, a.org.API.RemoveMember, a.owner, organization.RemoveMemberInput{MemberIDOrEmail: m.ID})
	refused(t, a.org.API.GetInvitation, a.person(t, "bob@example.com"), organization.GetInvitationInput{ID: i.ID}, http.StatusBadRequest, organization.ErrInviterLeft)
}

func TestInvitationID(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		on   database
		ids  db.IDs
		want string
	}{
		{"random", databases[0], db.RandomIDs, `^[A-Za-z0-9]{32}$`},
		{"UUID", databases[0], db.UUIDs, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`},
		// An ObjectId counts up, so it is no secret.
		{"MongoDB", databases[len(databases)-1], db.RandomIDs, `^[A-Za-z0-9]{32}$`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := startOn(t, tt.on.options, organization.Config{}, tt.on.configure(t), func(c *betterauth.Config) { c.Advanced.IDs = tt.ids })
			a.create(t, a.owner, "acme")
			i := a.invite(t, a.owner, "bob@example.com", nil, "member")
			if !regexp.MustCompile(tt.want).MatchString(i.ID) {
				t.Errorf("id %q", i.ID)
			}
			call(t, a.org.API.AcceptInvitation, a.person(t, "bob@example.com"), answer(i))
		})
	}
}

func TestInvitationVisibility(t *testing.T) {
	t.Parallel()
	control := access.New(organization.Statements())
	a := start(t, organization.Config{Roles: access.Roles{
		"owner": organization.OwnerRole(), "admin": organization.AdminRole(), "member": organization.MemberRole(),
		"moderator": control.MustRole(organization.InvitationCancel),
	}})
	o := a.create(t, a.owner, "acme")
	forOwner := a.invite(t, a.owner, "next-owner@example.com", nil, "admin", "owner")
	forMember := a.invite(t, a.owner, "next-member@example.com", nil, "member")
	for role, want := range map[string][]string{
		"owner": sorted(forOwner.ID, forMember.ID), "admin": {forMember.ID}, "member": nil, "moderator": nil,
	} {
		p := a.person(t, role+"@example.com")
		a.join(t, o.ID, p, role)
		full := call(t, a.org.API.GetFull, p, organization.GetFullInput{})
		equal(t, role+" in the full organization", ids(full.Invitations), want)
		if want == nil {
			refused(t, a.org.API.ListInvitations, p, organization.ListInvitationsInput{}, http.StatusForbidden, organization.ErrNotAllowedToListInvitations)
			continue
		}
		equal(t, role, ids(call(t, a.org.API.ListInvitations, p, organization.ListInvitationsInput{})), want)
	}
	resend := func(email string) organization.CreateInvitationInput {
		return organization.CreateInvitationInput{Email: email, Role: []string{"member"}, Resend: true}
	}
	admin := a.person(t, "second-admin@example.com")
	a.join(t, o.ID, admin, "admin")
	refused(t, a.org.API.CreateInvitation, admin, resend("next-owner@example.com"), http.StatusForbidden, organization.ErrNotAllowedToInviteRole)
	if got := call(t, a.org.API.CreateInvitation, admin, resend("next-member@example.com")); got.ID != forMember.ID {
		t.Error("another invitation was created")
	}
	if got := call(t, a.org.API.CreateInvitation, a.owner, resend("next-owner@example.com")); got.ID != forOwner.ID {
		t.Error("another invitation was created")
	}
	outsider := a.person(t, "outsider@example.com")
	refused(t, a.org.API.ListInvitations, outsider, organization.ListInvitationsInput{OrganizationID: o.ID}, http.StatusForbidden, nil)
	refused(t, a.org.API.ListInvitations, outsider, organization.ListInvitationsInput{}, http.StatusBadRequest, nil)
	refused(t, a.org.API.CancelInvitation, outsider, answer(forMember), http.StatusBadRequest, organization.ErrMemberNotFound)
	refused(t, a.org.API.CancelInvitation, a.person(t, "x@example.com"), organization.InvitationInput{InvitationID: "unknown"}, http.StatusBadRequest, organization.ErrInvitationNotFound)
}

// Older versions stored lists of roles as they were typed.
func TestPaddedRoles(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	o := a.create(t, a.owner, "acme")
	i := a.invite(t, a.owner, "bob@example.com", nil, "member")
	a.set[organization.Invitation](t, db.Patch{"role": "member, admin"}, db.Eq("id", i.ID))
	bob := a.person(t, "bob@example.com")
	if got := call(t, a.org.API.AcceptInvitation, bob, answer(i)); got.Member.Role != "member,admin" {
		t.Errorf("the new member has the role %q", got.Member.Role)
	}
	invite := access.Request(organization.InvitationCreate)
	if !a.can(t, bob, invite) {
		t.Error("the second role grants nothing")
	}
	carol := a.person(t, "carol@example.com")
	m := a.join(t, o.ID, carol, "member")
	a.set[organization.Member](t, db.Patch{"role": "member, admin"}, db.Eq("id", m.ID))
	if !a.can(t, carol, invite) {
		t.Error("a stored role with a space grants nothing")
	}
	refused(t, a.org.API.CreateInvitation, carol, inviteInput("x@example.com", "owner"), http.StatusForbidden, organization.ErrNotAllowedToInviteRole)
}

func TestMemberLimit(t *testing.T) {
	t.Parallel()
	limit := func(_ context.Context, in organization.MaxMembersInput) (int, error) {
		if in.Organization.Slug == "small" && in.User != nil {
			return 2, nil
		}
		return 100, nil
	}
	for name, c := range map[string]organization.Config{"number": {MaxMembers: 2}, "function": {MaxMembersFunc: limit}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := start(t, c)
			o := a.create(t, a.owner, "small")
			i := a.invite(t, a.owner, "late@example.com", nil, "member")
			a.join(t, o.ID, a.person(t, "bob@example.com"), "admin")
			late := a.person(t, "late@example.com")
			refused(t, a.org.API.AddMember, nil, organization.AddMemberInput{UserID: late.ID, OrganizationID: o.ID, Role: []string{"member"}}, http.StatusForbidden, organization.ErrMemberLimitReached)
			refused(t, a.org.API.AcceptInvitation, late, answer(i), http.StatusForbidden, organization.ErrMemberLimitReached)
			if n := a.count[organization.Member](t); n != 2 {
				t.Errorf("%d members", n)
			}
			if got := a.first[organization.Invitation](t, db.Eq("id", i.ID)); got.Status != organization.Pending {
				t.Errorf("the invitation is %s", got.Status)
			}
		})
	}
}

func TestNegativeLimits(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{MaxMembers: -1, MaxInvitations: -1, MaxOrganizationsFunc: func(context.Context, *betterauth.User) (int, error) { return -1, nil }})
	o := a.create(t, a.owner, "acme")
	const n = 101 // one more than the defaults
	for i := range n {
		a.insert(t, &organization.Member{OrganizationID: o.ID, UserID: a.insert(t, &betterauth.User{Name: "x", Email: fmt.Sprintf("m%d@example.com", i)}).ID, Role: "member", CreatedAt: time.Now()})
		a.insert(t, &organization.Invitation{OrganizationID: o.ID, InviterID: a.owner.ID, Email: fmt.Sprintf("i%d@example.com", i), Role: "member", Status: organization.Pending, ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()})
	}
	bob := a.person(t, "bob@example.com")
	call(t, a.org.API.AcceptInvitation, bob, answer(a.invite(t, a.owner, bob.Email, nil, "member")))
}

// The user was added directly after the invitation. There must be one
// membership, and removing the user must end it.
func TestAcceptAsMember(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	o := a.create(t, a.owner, "acme")
	bob := a.person(t, "bob@example.com")
	i := a.invite(t, a.owner, bob.Email, nil, "admin")
	m := a.join(t, o.ID, bob, "member")
	got := call(t, a.org.API.AcceptInvitation, bob, answer(i))
	if got.Invitation.Status != organization.Accepted || got.Member.ID != m.ID || got.Member.Role != "member" {
		t.Errorf("accepted %+v as %+v", got.Invitation, got.Member)
	}
	a.insert(t, &organization.Member{OrganizationID: o.ID, UserID: bob.ID, Role: "admin", CreatedAt: time.Now()}) // by another server
	call(t, a.org.API.RemoveMember, a.owner, organization.RemoveMemberInput{MemberIDOrEmail: m.ID})
	if n := a.count[organization.Member](t, db.Eq("userId", bob.ID)); n != 0 {
		t.Errorf("%d memberships are left", n)
	}
}

func TestInvitationsNeedHeaders(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	refused(t, a.org.API.CreateInvitation, nil, inviteInput("x@example.com", "member"), http.StatusBadRequest, betterauth.ErrValidationError)
}

// The cookie cache still knows a session that has been revoked.
func TestInviteAfterRevocation(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{}, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true })
	acme := a.create(t, a.owner, "acme")
	in := map[string]any{"organizationId": acme.ID, "email": "new@example.com", "role": "member"}
	a.owner.Post(t, "/organization/invite-member", in).Want(t, 200)
	in["email"] = "later@example.com"
	if err := a.Sessions.DeleteByUser(t.Context(), a.owner.ID); err != nil {
		t.Fatal(err)
	}
	a.owner.Clone().Get(t, "/organization/list").Want(t, 200)
	a.owner.Post(t, "/organization/invite-member", in).Want(t, 401)
	if n, err := a.DB().Count[organization.Invitation](t.Context()); n != 1 || err != nil {
		t.Errorf("%d invitations, %v", n, err)
	}
}
