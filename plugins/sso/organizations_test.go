package sso_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
)

// member returns the membership of a user, or nil.
func (s *server) member(t *testing.T, organizationID, email string) *organization.Member {
	t.Helper()
	u, err := s.Users.ByEmail(t.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.DB().First[organization.Member](t.Context(), db.Eq("organizationId", organizationID), db.Eq("userId", u.ID))
	if errors.Is(err, db.ErrNotFound) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// invite stores an invitation.
func (s *server) invite(t *testing.T, organizationID, email string, expires time.Duration) {
	t.Helper()
	u, err := s.Users.ByEmail(t.Context(), betterauthtest.TestUser.Email)
	if err != nil {
		t.Fatal(err)
	}
	err = s.DB().Insert(t.Context(), &organization.Invitation{
		OrganizationID: organizationID, Email: email, Role: "admin", Status: "pending", ExpiresAt: time.Now().Add(expires), InviterID: u.ID, CreatedAt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestJoinOrganization covers users of a provider that belongs to an
// organization.
func TestJoinOrganization(t *testing.T) {
	t.Parallel()
	var seen betterauthtest.Recorder[sso.Provisioning]
	for name, c := range map[string]struct {
		config  sso.OrganizationProvisioning
		saml    bool
		prepare func(*testing.T, *server, string)
		role    string // "" if the user does not join
	}{
		"default": {role: "member"},
		"SAML":    {saml: true, role: "member"},
		"role":    {config: sso.OrganizationProvisioning{Role: "billing"}, role: "billing"},
		"role per user": {config: sso.OrganizationProvisioning{RoleFunc: func(ctx context.Context, p *sso.Provisioning) (string, error) {
			return "admin", seen.Record(ctx, *p)
		}}, role: "admin"},
		"disabled": {config: sso.OrganizationProvisioning{Disabled: true}},
		"already a member": {prepare: func(t *testing.T, s *server, id string) {
			s.user(t, "ada@example.com")
			s.verify(t, "ada@example.com")
			s.join(t, id, "ada@example.com", "owner")
		}, role: "owner"},
		"invited":      {prepare: func(t *testing.T, s *server, id string) { s.invite(t, id, "ada@example.com", time.Hour) }},
		"invited once": {prepare: func(t *testing.T, s *server, id string) { s.invite(t, id, "ada@example.com", -time.Hour) }, role: "member"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// Believing the provider links the user of one of the cases.
			s := start(t, sso.Config{Organizations: c.config, TrustEmailVerified: true}, withOrganizations)
			owner := s.SignedIn(t)
			id := s.organization(t, owner, "acme")
			if c.prepare != nil {
				c.prepare(t, s, id)
			}
			if c.saml {
				owner.Post(t, "/sso/register", s.samlInput(nil, object{"organizationId": id})).Want(t, 200)
				s.login(t, "ada@example.com", "")
			} else {
				owner.Post(t, "/sso/register", oidc(nil, object{"organizationId": id})).Want(t, 200)
				if browser, target := s.complete(t, object{"organizationSlug": "acme"}); signedIn(t, browser) != "ada@example.com" {
					t.Fatalf("ended at %s", target)
				}
				s.complete(t, object{"organizationSlug": "acme"})
			}
			m := s.member(t, id, "ada@example.com")
			if m == nil && c.role != "" || m != nil && m.Role != c.role {
				t.Errorf("member %+v, want the role %q", m, c.role)
			}
			if n := s.count[organization.Member](t); m != nil && n != 2 {
				t.Errorf("%d members", n)
			}
		})
	}
	t.Cleanup(func() {
		if p := seen.Last(t); p.User.Email != "ada@example.com" || p.UserInfo["email"] != "ada@example.com" || p.Provider.OrganizationID == nil || p.Tokens == nil {
			t.Errorf("provisioning %+v", p)
		}
	})
}

// TestSAMLRoleFunc covers that the callback gets the attributes themselves.
func TestSAMLRoleFunc(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{Organizations: sso.OrganizationProvisioning{RoleFunc: func(_ context.Context, p *sso.Provisioning) (string, error) {
		if p.UserInfo["group"] == "admins" {
			return "admin", nil
		}
		return "member", nil
	}}}, withOrganizations)
	owner := s.SignedIn(t)
	id := s.organization(t, owner, "acme")
	owner.Post(t, "/sso/register", s.samlInput(nil, object{"organizationId": id})).Want(t, 200)
	f := s.begin(t, nil)
	a := f.answer()
	a.Attributes = [][2]string{{"email", "ada@example.com"}, {"group", "admins"}}
	f.post(t, a)
	if m := s.member(t, id, "ada@example.com"); m == nil || m.Role != "admin" {
		t.Errorf("member %+v", m)
	}
}

// google signs in with the social provider.
func (s *server) google(t *testing.T, email string, verified bool) *betterauthtest.Client {
	t.Helper()
	s.Google.SetUser(object{"sub": "google-" + email, "email": email, "email_verified": verified, "name": "Alice"})
	browser := s.Client()
	if browser.SignInSocial(t, "google", "/dashboard"); signedIn(t, browser) != email {
		t.Fatalf("signed in as %q", signedIn(t, browser))
	}
	return browser
}

// TestJoinByDomain covers social sign-ins of users whose domain belongs to an
// organization.
func TestJoinByDomain(t *testing.T) {
	t.Parallel()
	type claim struct {
		id, domain string
		org        int // index of the organization, -1 for none
		unverified bool
	}
	for name, c := range map[string]struct {
		config     sso.Config
		noVerify   bool // domain verification is off
		claims     []claim
		email      string
		unverified bool // the address
		prepare    func(*testing.T, *server, []string)
		joins      int // index of the organization, -1 for none
	}{
		"verified domain":            {claims: []claim{{id: "a", domain: "example.com"}}},
		"unverified domain":          {claims: []claim{{id: "a", domain: "example.com", unverified: true}}, joins: -1},
		"column is null":             {claims: []claim{{id: "a", domain: "example.com"}}, prepare: func(t *testing.T, s *server, _ []string) { s.change(t, "a", db.Patch{"domainVerified": nil}) }, joins: -1},
		"unverified address":         {claims: []claim{{id: "a", domain: "example.com"}}, unverified: true, joins: -1},
		"one of several domains":     {claims: []claim{{id: "a", domain: "https://other.com/x, EXAMPLE.com"}}},
		"subdomain":                  {claims: []claim{{id: "a", domain: "example.com"}}, email: "alice@eu.example.com"},
		"another domain":             {claims: []claim{{id: "a", domain: "example.com"}}, email: "alice@badexample.com", joins: -1},
		"domain with the same end":   {claims: []claim{{id: "a", domain: "notexample.com"}}, joins: -1},
		"no organization":            {claims: []claim{{id: "a", domain: "example.com", org: -1}}, joins: -1},
		"verification is off":        {noVerify: true, claims: []claim{{id: "a", domain: "example.com"}}, joins: -1},
		"provisioning is off":        {config: sso.Config{Organizations: sso.OrganizationProvisioning{Disabled: true}}, claims: []claim{{id: "a", domain: "example.com"}}, joins: -1},
		"verified before unverified": {claims: []claim{{id: "a", domain: "example.com", org: 1}, {id: "b", domain: "example.com", unverified: true}}, joins: 1},
		"unverified before verified": {claims: []claim{{id: "a", domain: "example.com", unverified: true}, {id: "b", domain: "example.com", org: 1}}, joins: 1},
		"two organizations":          {claims: []claim{{id: "a", domain: "example.com"}, {id: "b", domain: "example.com", org: 1}}, joins: -1},
		"two organizations, reverse": {claims: []claim{{id: "b", domain: "example.com", org: 1}, {id: "a", domain: "example.com"}}, joins: -1},
		"two providers of one":       {claims: []claim{{id: "a", domain: "example.com"}, {id: "b", domain: "example.com"}}},
		"invited":                    {claims: []claim{{id: "a", domain: "example.com"}}, prepare: func(t *testing.T, s *server, ids []string) { s.invite(t, ids[0], "alice@example.com", time.Hour) }, joins: -1},
		"invited once":               {claims: []claim{{id: "a", domain: "example.com"}}, prepare: func(t *testing.T, s *server, ids []string) { s.invite(t, ids[0], "alice@example.com", -time.Hour) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.config.DomainVerification.Enabled = !c.noVerify
			s := start(t, c.config, withOrganizations)
			owner := s.SignedIn(t)
			ids := []string{s.organization(t, owner, "one"), s.organization(t, owner, "two")}
			for _, claim := range c.claims {
				in := object{"providerId": claim.id, "domain": claim.domain}
				if claim.org >= 0 {
					in["organizationId"] = ids[claim.org]
				}
				owner.Post(t, "/sso/register", oidc(nil, in)).Want(t, 200)
				if !c.noVerify {
					s.change(t, claim.id, db.Patch{"domainVerified": !claim.unverified})
				}
			}
			if c.prepare != nil {
				c.prepare(t, s, ids)
			}
			email := c.email
			if email == "" {
				email = "alice@example.com"
			}
			s.google(t, email, !c.unverified)
			for i, id := range ids {
				if m := s.member(t, id, email); (m != nil) != (i == c.joins) || m != nil && m.Role != "member" {
					t.Errorf("organization %d: member %+v", i, m)
				}
			}
			// Again, now as a member.
			s.google(t, email, !c.unverified)
			if n := s.count[organization.Member](t); n > 3 {
				t.Errorf("%d members", n)
			}
		})
	}
}

// TestJoinByDomainManyProviders covers a match behind the first page of rows.
func TestJoinByDomainManyProviders(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{DomainVerification: sso.DomainVerification{Enabled: true}}, withOrganizations)
	owner := s.SignedIn(t)
	id := s.organization(t, owner, "acme")
	u, err := s.Users.ByEmail(t.Context(), betterauthtest.TestUser.Email)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 151 {
		domain := "not-example.com" // contains the domain, so only this server can tell
		if i == 150 {
			domain = "example.com"
		}
		p := &sso.Provider{
			ProviderID: "p-" + time.Duration(i).String(), Issuer: issuer, Domain: domain, UserID: u.ID, OrganizationID: &id, Extra: db.Values{"domainVerified": true},
		}
		if err := s.DB().Insert(t.Context(), p); err != nil {
			t.Fatal(err)
		}
	}
	s.google(t, "alice@example.com", true)
	if s.member(t, id, "alice@example.com") == nil {
		t.Error("the user did not join")
	}
}

// TestJoinWhenSigningIn covers accounts that are linked to an existing user:
// linking is no sign-in, so the user joins at the next one.
func TestJoinWhenSigningIn(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{DomainVerification: sso.DomainVerification{Enabled: true}}, withOrganizations)
	owner := s.SignedIn(t)
	id := s.organization(t, owner, "acme")
	owner.Post(t, "/sso/register", oidc(nil, object{"organizationId": id})).Want(t, 200)
	s.change(t, "corp", db.Patch{"domainVerified": true})
	browser := s.user(t, "alice@example.com")
	s.verify(t, "alice@example.com")
	s.Google.SetUser(object{"sub": "google-1", "email": "alice@example.com", "email_verified": true, "name": "Alice"})
	target := browser.Post(t, "/link-social", object{"provider": "google", "callbackURL": "/settings"}).Want(t, 200).Decode[struct {
		URL string `json:"url"`
	}](t).URL
	if got := browser.Follow(t, target).Location(); got != "/settings" {
		t.Fatalf("ended at %s", got)
	}
	if n := s.count[betterauth.Account](t, db.Eq("providerId", "google")); n != 1 || s.member(t, id, "alice@example.com") != nil {
		t.Errorf("%d accounts, or the user joined while linking", n)
	}
	other := s.Client()
	if other.SignInSocial(t, "google", "/dashboard"); s.member(t, id, "alice@example.com") == nil {
		t.Error("the user did not join")
	}
}

// TestJoinWithStaleSession covers a user that changes while the callback runs.
// What is stored counts, not what the session says.
func TestJoinWithStaleSession(t *testing.T) {
	t.Parallel()
	for _, verified := range []bool{false, true} {
		var s *server
		s = start(t, sso.Config{DomainVerification: sso.DomainVerification{Enabled: true}}, withOrganizations, func(c *betterauth.Config) {
			c.DatabaseHooks.Session.AfterCreate = func(ctx context.Context, session *betterauth.Session) error {
				if s == nil {
					return nil
				}
				_, err := s.DB().Update[betterauth.User](ctx, db.Patch{"emailVerified": verified}, db.Eq("id", session.UserID))
				return err
			}
		})
		owner := s.SignedIn(t)
		id := s.organization(t, owner, "acme")
		owner.Post(t, "/sso/register", oidc(nil, object{"organizationId": id})).Want(t, 200)
		s.change(t, "corp", db.Patch{"domainVerified": true})
		s.google(t, "alice@example.com", !verified)
		if m := s.member(t, id, "alice@example.com"); (m != nil) != verified {
			t.Errorf("stored as verified %v: member %+v", verified, m)
		}
	}
}

// TestJoinFailure covers a database that fails. The user must not stay out of
// the organization without notice.
func TestJoinFailure(t *testing.T) {
	t.Parallel()
	database, configure := newProbe(t)
	s := start(t, sso.Config{DomainVerification: sso.DomainVerification{Enabled: true}}, withOrganizations, configure)
	s.Google.SetUser(object{"sub": "1", "email": "alice@example.com", "email_verified": true, "name": "Alice"})
	*database.selecting = func(table string) error {
		if table == "ssoProvider" {
			return errors.New("provider lookup failed")
		}
		return nil
	}
	if r := s.Client().SignInSocial(t, "google", "/dashboard"); r.Status != 500 || strings.Contains(string(r.Body), "lookup") {
		t.Errorf("status %d, sent to %s, body %s", r.Status, r.Location(), r.Body)
	}
}
