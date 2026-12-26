package scim_test

import (
	"context"
	"errors"
	"net/url"
	"sync"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
)

const issuer = "https://idp.example.com"

func tables(t *testing.T, f *fixture) map[string]int {
	t.Helper()
	return map[string]int{
		"user": len(rows[betterauth.User](t, f)), "account": len(rows[betterauth.Account](t, f)), "session": len(rows[betterauth.Session](t, f)),
		"scimConnectionBinding": len(rows[scim.ConnectionRow](t, f)), "scimSubject": len(rows[scim.SubjectRow](t, f)), "scimUser": len(rows[scim.UserRow](t, f)),
		"scimIdentityTombstone": len(rows[scim.TombstoneRow](t, f)), "scimGroup": len(rows[scim.GroupRow](t, f)),
		"scimGroupMember": len(rows[scim.MemberRow](t, f)), "scimProjectionGrant": len(rows[scim.GrantRow](t, f)),
	}
}

// A provider of the sso plugin may have the id of a connection. Neither plugin
// takes the other's for its own.
func TestSSORegistration(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{}, func(c *betterauth.Config) {
		c.TrustedOrigins = append(c.TrustedOrigins, issuer)
		c.Plugins = append(c.Plugins, sso.New(sso.Config{}))
	})
	f.Network.Add(betterauthtest.NewIdentityProvider(issuer))
	owner := f.Client()
	owner.SignUp(t, betterauthtest.Credentials{Name: "Owner", Email: "owner@example.com", Password: "password1234"})
	before := tables(t, f)
	res := owner.Post(t, "/sso/register", object{
		"providerId": "workforce", "issuer": issuer, "domain": "example.com", "oidcConfig": object{"clientId": "id", "clientSecret": "secret"},
	}).Want(t, 200).Decode[object](t)
	if p := row[sso.Provider](t, f); res["providerId"] != "workforce" || p.ProviderID != "workforce" {
		t.Errorf("registered %v, stored %+v", res["providerId"], p)
	}
	if after := tables(t, f); !equal(before, after) {
		t.Errorf("rows were %v and are %v", before, after)
	}
	f.create(t, "/Users", person("a@example.com"))
}

// TestSSO signs in the users of a directory through the identity provider that
// belongs to it, and nobody else.
func TestSSO(t *testing.T) {
	t.Parallel()
	const external = "directory-user-1"
	trace := &tracer{Opener: memory.New()}
	var f *fixture
	resolve := func(ctx context.Context, id *sso.Identity) (sso.Resolution, error) {
		link, err := f.scim.LinkedUser(ctx, "workforce", id.Account.AccountID)
		if errors.Is(err, db.ErrNotFound) {
			return sso.Resolution{Refusal: &sso.Refusal{Code: "SCIM_USER_NOT_ACTIVE", Message: "This directory user is not active"}}, nil
		}
		if err != nil {
			return sso.Resolution{}, err
		}
		return sso.Resolution{UserID: link.UserID}, nil
	}
	f = start(t, scim.Config{}, func(c *betterauth.Config) {
		c.Database = trace
		c.TrustedOrigins = append(c.TrustedOrigins, issuer)
		c.Plugins = append(c.Plugins, sso.New(sso.Config{
			Providers:   []sso.ConfiguredProvider{{ID: "workforce", Domain: "example.com", OIDC: &sso.OIDCConfig{Issuer: issuer, ClientID: "id", ClientSecret: "secret"}}},
			ResolveUser: resolve, DisableImplicitSignUp: true,
		}))
	})
	idp := betterauthtest.NewIdentityProvider(issuer)
	idp.SetUser(object{"sub": external, "email": "employee@identity-provider.example", "email_verified": true, "name": "Identity Provider Employee"})
	f.Network.Add(idp)

	// begin returns the browser and where the provider sends it.
	begin := func(t *testing.T) (*betterauthtest.Client, string) {
		t.Helper()
		browser := f.Client()
		to := browser.Post(t, "/sign-in/sso", object{"providerId": "workforce", "callbackURL": "/employee"}).Want(t, 200).Decode[sso.SignInResult](t).URL
		callback, err := idp.Authorize(to)
		if err != nil {
			t.Fatal(err)
		}
		return browser, callback
	}
	// end returns the user who is signed in afterwards, and the error.
	end := func(t *testing.T, browser *betterauthtest.Client, callback string) (*betterauth.User, string) {
		t.Helper()
		u, err := url.Parse(browser.Get(t, callback).Want(t, 302).Location())
		if err != nil {
			t.Fatal(err)
		}
		if s := browser.Get(t, "/get-session").Want(t, 200).Decode[*betterauth.SessionUser](t); s != nil {
			user := row[betterauth.User](t, f, db.Eq("email", s.User.Email))
			return &user, u.Query().Get("error")
		}
		return nil, u.Query().Get("error")
	}
	signIn := func(t *testing.T) (*betterauth.User, string) {
		t.Helper()
		browser, callback := begin(t)
		return end(t, browser, callback)
	}
	refused := func(t *testing.T) {
		t.Helper()
		before := tables(t, f)
		if u, code := signIn(t); u != nil || code != "SCIM_USER_NOT_ACTIVE" {
			t.Errorf("signed in %+v, error %q", u, code)
		}
		if after := tables(t, f); !equal(before, after) {
			t.Errorf("rows were %v and are %v", before, after)
		}
	}
	directoryUser := func(name string) object {
		return person(name, object{"externalId": external, "name": object{"formatted": "Provisioned Employee"}})
	}

	refused(t)
	id := f.create(t, "/Users", directoryUser("provisioned@example.com"))
	path := "/Users/" + id
	userID := row[betterauth.User](t, f).ID
	if n := len(rows[betterauth.Account](t, f)); n != 0 {
		t.Errorf("%d accounts", n)
	}

	// The directory deactivates the user while the sign-in is about to lock it. Its
	// transaction starts over and sees the change.
	browser, callback := begin(t)
	trace.set(once("update", "scimSubject", func(context.Context) error {
		trace.set(nil)
		f.patch(t, path, replace("active", false))
		return nil
	}))
	if u, code := end(t, browser, callback); u != nil || code != "SCIM_USER_NOT_ACTIVE" {
		t.Errorf("signed in %+v, error %q", u, code)
	}
	if counts := tables(t, f); counts["account"] != 0 || counts["session"] != 0 {
		t.Errorf("rows %v", counts)
	}
	refused(t)
	f.patch(t, path, replace("active", true))

	// Two browsers at once lead to one account.
	var wg sync.WaitGroup
	for range 2 {
		browser, callback := begin(t)
		wg.Go(func() {
			if u, code := end(t, browser, callback); u == nil || u.ID != userID || u.Email != "provisioned@example.com" || u.Name != "Provisioned Employee" {
				t.Errorf("signed in %+v, error %q", u, code)
			}
		})
	}
	wg.Wait()
	if counts := tables(t, f); counts["user"] != 1 || counts["session"] != 2 || counts["account"] != 1 {
		t.Errorf("rows %v", counts)
	}
	if a := row[betterauth.Account](t, f); a.AccountID != external || a.ProviderID != "workforce" || a.UserID != userID {
		t.Errorf("account %+v", a)
	}

	f.patch(t, path, replace("active", false))
	if n := len(rows[betterauth.Session](t, f)); n != 0 {
		t.Errorf("%d sessions of an inactive user", n)
	}
	refused(t)
	f.patch(t, path, replace("active", true))
	if u, code := signIn(t); u == nil || u.ID != userID {
		t.Errorf("signed in %+v, error %q", u, code)
	}

	f.send(t, "DELETE", path, nil).Want(t, 204)
	if n := len(rows[betterauth.Session](t, f)); n != 0 {
		t.Errorf("%d sessions of a deleted user", n)
	}
	refused(t)
	f.as(otherToken).create(t, "/Users", directoryUser("contractor@example.com"))
	refused(t) // the same external id in another directory

	if restored := f.create(t, "/Users", directoryUser("restored@example.com")); restored == id {
		t.Error("the id was used again")
	}
	if u, code := signIn(t); u == nil || u.ID != userID || u.Email != "restored@example.com" {
		t.Errorf("signed in %+v, error %q", u, code)
	}
	if counts := tables(t, f); counts["user"] != 2 || counts["account"] != 1 {
		t.Errorf("rows %v", counts)
	}
}
