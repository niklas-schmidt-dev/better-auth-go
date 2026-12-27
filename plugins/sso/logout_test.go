package sso_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/samltest"
)

const (
	sloPath = "/sso/saml2/sp/slo/saml"
	sloURL  = home + "/api/auth" + sloPath
)

var singleLogout = sso.Config{SAML: sso.SAMLOptions{SingleLogout: true}}

// login completes a flow with a session index.
func (s *server) login(t *testing.T, nameID, index string) *betterauthtest.Client {
	t.Helper()
	f := s.begin(t, nil)
	a := f.answer()
	a.NameID, a.SessionIndex = nameID, index
	browser, r := f.post(t, a)
	if signedIn(t, browser) == "" {
		t.Fatalf("ended at %s", r.Location())
	}
	return browser
}

// logoutRecords counts what single logout has stored.
func (s *server) logoutRecords(t *testing.T) int {
	t.Helper()
	return s.count[betterauth.Verification](t, db.HasPrefix("identifier", "saml-session"))
}

func TestSingleLogoutRefusals(t *testing.T) {
	t.Parallel()
	off := withSAML(t, sso.Config{}, nil)
	off.Client().Get(t, sloPath+"?SAMLRequest=x").WantError(t, 400, sso.ErrSingleLogoutDisabled)
	off.SignIn(t).Post(t, "/sso/saml2/logout/saml", object{}).WantError(t, 400, sso.ErrSingleLogoutDisabled)
	off.login(t, "ada@example.com", "")
	if n := off.logoutRecords(t); n != 0 {
		t.Errorf("%d records without single logout", n)
	}

	s := withSAML(t, singleLogout, nil)
	for _, path := range []string{"?SAMLRequest=x", "?SAMLResponse=x"} {
		s.Client().Get(t, "/sso/saml2/sp/slo/unknown"+path).WantError(t, 404, sso.ErrSAMLProviderNotFound)
	}
	s.SignIn(t).Post(t, "/sso/saml2/logout/unknown", object{}).WantError(t, 404, sso.ErrSAMLProviderNotFound)
	s.Client().Post(t, "/sso/saml2/logout/saml", object{}).Want(t, 401)
	s.Client().Get(t, sloPath+"?SAMLRequest=garbage").WantError(t, 400, sso.ErrInvalidLogoutRequest)
	s.Client().Get(t, sloPath+"?SAMLResponse=garbage").WantError(t, 400, sso.ErrInvalidLogoutResponse)
	if got := s.Client().Get(t, sloPath+"?RelayState=/x").Want(t, 302).Location(); got != "/x?error=invalid_request&error_description=missing_logout_data" {
		t.Errorf("ended at %s", got)
	}

	silent := start(t, singleLogout)
	silent.saml.LogoutURL = ""
	silent.register(t, silent.samlInput(nil, nil))
	silent.SignIn(t).Post(t, "/sso/saml2/logout/saml", object{}).WantError(t, 400, sso.ErrSingleLogoutNotOffered)
}

func TestUnsignedLogoutWarning(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		options sso.SAMLOptions
		want    int
	}{
		"off":              {sso.SAMLOptions{}, 0},
		"signatures":       {sso.SAMLOptions{SingleLogout: true, RequireSignedLogoutRequests: true}, 0},
		"no signatures":    {sso.SAMLOptions{SingleLogout: true}, 1},
		"signed responses": {sso.SAMLOptions{SingleLogout: true, RequireSignedLogoutResponses: true}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var log bytes.Buffer
			start(t, sso.Config{SAML: c.options}, func(b *betterauth.Config) { b.Logger = slog.New(slog.NewTextHandler(&log, nil)) })
			if n := strings.Count(log.String(), "RequireSignedLogoutRequests"); n != c.want {
				t.Errorf("%d warnings: %s", n, &log)
			}
		})
	}
}

func TestStartLogout(t *testing.T) {
	t.Parallel()
	s := withSAML(t, singleLogout, nil)
	browser := s.login(t, "ada@example.com", "_index-1")
	other := s.login(t, "ada@example.com", "_index-2")
	r := browser.Post(t, "/sso/saml2/logout/saml", object{"callbackURL": "/signed-out"}).Want(t, 302)
	got := samltest.Receive(t, r.Location(), "SAMLRequest")
	if !strings.HasPrefix(r.Location(), s.saml.LogoutURL+"?") || !strings.Contains(got.XML, ">ada@example.com<") || !strings.Contains(got.XML, "SessionIndex>_index-1<") || got.RelayState != "/signed-out" {
		t.Errorf("sent to %s with %s", r.Location(), got.XML)
	}
	if signedIn(t, browser) != "" || signedIn(t, other) == "" {
		t.Error("the wrong session ended")
	}
	if n := s.logoutRecords(t); n != 2 {
		t.Errorf("%d records, want those of the other session", n)
	}
	if n := s.count[betterauth.Verification](t, db.Eq("identifier", "saml-logout-request:"+got.ID)); n != 1 {
		t.Error("the request is not stored")
	}

	answer := samltest.Query("SAMLResponse", s.saml.LogoutResponse(sloURL, got.ID, "Success"), got.RelayState, nil)
	if got := browser.Get(t, sloPath+"?"+answer).Want(t, 302).Location(); got != "/signed-out" {
		t.Errorf("ended at %s", got)
	}
	if n := s.count[betterauth.Verification](t, db.HasPrefix("identifier", "saml-logout-request:")); n != 0 {
		t.Error("the request is still stored")
	}
	s.Client().Post(t, "/sso/saml2/logout/saml", object{"callbackURL": "https://evil.example.org"}).Want(t, 403)
}

func TestLogoutResponse(t *testing.T) {
	t.Parallel()
	s := withSAML(t, singleLogout, nil)
	response := func(status string) string { return s.saml.LogoutResponse(sloURL, "_unknown", status) }
	for relay, want := range map[string]string{
		"": home, "/x": "/x", home + "/x": home + "/x", "https://app.example.com/x": "https://app.example.com/x", "https://evil.example.org": home, "//evil.example.org": home,
	} {
		browser := s.SignIn(t)
		if got := browser.Get(t, sloPath+"?"+samltest.Query("SAMLResponse", response("Success"), relay, nil)).Want(t, 302).Location(); got != want {
			t.Errorf("%q ends at %s, want %s", relay, got, want)
		}
		if signedIn(t, browser) != "" {
			t.Error("still signed in")
		}
	}
	form := url.Values{"SAMLResponse": {samltest.Encode(response("Success"))}, "RelayState": {"/x"}}
	if got := s.Client().Post(t, sloPath, form, crossSite).Want(t, 302).Location(); got != "/x" {
		t.Errorf("ended at %s", got)
	}
	s.Client().Get(t, sloPath+"?"+samltest.Query("SAMLResponse", response("Responder"), "", nil)).WantError(t, 400, sso.ErrInvalidLogoutResponse)
	s.Client().Get(t, sloPath+"?"+samltest.Query("SAMLResponse", strings.Replace(response("Success"), s.saml.EntityID, "https://evil.example.com", 1), "", nil)).WantError(t, 400, sso.ErrInvalidLogoutResponse)
}

func TestLogoutRequest(t *testing.T) {
	t.Parallel()
	s := withSAML(t, singleLogout, nil)
	a1, a2, b := s.login(t, "ada@example.com", "_a1"), s.login(t, "ada@example.com", "_a2"), s.login(t, "bob@example.com", "_b")
	local := s.user(t, "local@example.com")
	send := func(t *testing.T, browser *betterauthtest.Client, nameID, index string) {
		t.Helper()
		xml := s.saml.LogoutRequest(sloURL, nameID, index)
		r := browser.Get(t, sloPath+"?"+samltest.Query("SAMLRequest", xml, "state-of-the-idp", nil), crossSite).Want(t, 302)
		got := samltest.Receive(t, r.Location(), "SAMLResponse")
		_, id, _ := strings.Cut(xml, ` ID="`)
		id, _, _ = strings.Cut(id, `"`)
		if !strings.HasPrefix(r.Location(), s.saml.LogoutURL+"?") || got.RelayState != "state-of-the-idp" || !strings.Contains(got.XML, `InResponseTo="`+id+`"`) || !strings.Contains(got.XML, "status:Success") {
			t.Errorf("sent to %s with %s", r.Location(), got.XML)
		}
	}
	want := func(t *testing.T, a1In, a2In, bIn bool) {
		t.Helper()
		for name, c := range map[string]struct {
			browser *betterauthtest.Client
			in      bool
		}{"a1": {a1, a1In}, "a2": {a2, a2In}, "b": {b, bIn}} {
			if got := signedIn(t, c.browser) != ""; got != c.in {
				t.Errorf("%s: signed in %v, want %v", name, got, c.in)
			}
		}
	}
	send(t, s.Client(), "ada@example.com", "_other")
	want(t, true, true, true)
	send(t, s.Client(), "ada@example.com", "_a1")
	want(t, false, true, true)
	send(t, s.Client(), "nobody@example.com", "")
	want(t, false, true, true)
	a1 = s.login(t, "ada@example.com", "_a1")
	send(t, s.Client(), "ada@example.com", "")
	want(t, false, false, true)
	if n := s.logoutRecords(t); n != 2 {
		t.Errorf("%d records", n)
	}
	// The browser that brings the request is signed out as well.
	if send(t, local, "nobody@example.com", ""); signedIn(t, local) != "" {
		t.Error("the browser is still signed in")
	}

	t.Run("form", func(t *testing.T) {
		browser := s.login(t, "ada@example.com", "")
		form := url.Values{"SAMLRequest": {samltest.Encode(s.saml.LogoutRequest(sloURL, "ada@example.com", ""))}, "RelayState": {`"><script>`}}
		r := s.Client().Post(t, sloPath, form, crossSite).Want(t, 200)
		if body := string(r.Body); r.Header.Get("Content-Type") != "text/html" || !strings.Contains(body, `<form method="POST" action="`+s.saml.LogoutURL+`">`) || strings.Contains(body, "<script>") || !strings.Contains(body, `name="SAMLResponse"`) {
			t.Errorf("page %s", body)
		}
		if signedIn(t, browser) != "" {
			t.Error("still signed in")
		}
	})
	t.Run("another issuer", func(t *testing.T) {
		xml := strings.Replace(s.saml.LogoutRequest(sloURL, "bob@example.com", ""), s.saml.EntityID, "https://evil.example.com", 1)
		s.Client().Get(t, sloPath+"?"+samltest.Query("SAMLRequest", xml, "", nil)).WantError(t, 400, sso.ErrInvalidLogoutRequest)
		want(t, false, false, true)
	})
}

// TestLogoutFormAction covers a logout service that is no web address.
func TestLogoutFormAction(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"javascript:alert(1)", "data:text/html,x"} {
		s := start(t, singleLogout)
		s.saml.LogoutURL = action
		s.register(t, s.samlInput(nil, nil))
		form := url.Values{"SAMLRequest": {samltest.Encode(s.saml.LogoutRequest(sloURL, "x", ""))}}
		r := s.Client().Post(t, sloPath, form, crossSite)
		if r.Status == http.StatusOK || strings.Contains(string(r.Body), action) || strings.Contains(r.Location(), action) {
			t.Errorf("%s: status %d, body %s", action, r.Status, r.Body)
		}
	}
}

func TestSignedLogoutMessages(t *testing.T) {
	t.Parallel()
	c := singleLogout
	c.SAML.RequireSignedLogoutRequests, c.SAML.RequireSignedLogoutResponses = true, true
	s := withSAML(t, c, nil)
	key, other := samltest.IDPKey(), samltest.OtherKey()
	browser := s.login(t, "ada@example.com", "")
	request, response := s.saml.LogoutRequest(sloURL, "ada@example.com", ""), s.saml.LogoutResponse(sloURL, "_x", "Success")
	for name, query := range map[string]string{
		"unsigned":                samltest.Query("SAMLRequest", request, "", nil),
		"signed by somebody else": samltest.Query("SAMLRequest", request, "", other),
		"with another state":      strings.Replace(samltest.Query("SAMLRequest", request, "aaaa", key), "aaaa", "bbbb", 1),
	} {
		if r := s.Client().Get(t, sloPath+"?"+query).WantError(t, 400, sso.ErrInvalidLogoutRequest); r.Location() != "" {
			t.Errorf("%s: %s", name, r.Location())
		}
	}
	s.Client().Get(t, sloPath+"?"+samltest.Query("SAMLResponse", response, "", nil)).WantError(t, 400, sso.ErrInvalidLogoutResponse)
	s.Client().Get(t, sloPath+"?"+samltest.Query("SAMLResponse", response, "", other)).WantError(t, 400, sso.ErrInvalidLogoutResponse)
	s.Client().Post(t, sloPath, url.Values{"SAMLRequest": {samltest.Encode(request)}}).WantError(t, 400, sso.ErrInvalidLogoutRequest)
	if signedIn(t, browser) == "" {
		t.Fatal("an unsigned request ended the session")
	}
	s.Client().Get(t, sloPath+"?"+samltest.Query("SAMLResponse", response, "x y&z", key)).Want(t, 302)
	s.Client().Get(t, sloPath+"?"+samltest.Query("SAMLRequest", request, "x y&z", key)).Want(t, 302)
	if signedIn(t, browser) != "" {
		t.Error("still signed in")
	}
}

// TestLogoutPrincipal covers whom a logout names if the record of the session is
// gone.
func TestLogoutPrincipal(t *testing.T) {
	t.Parallel()
	var selected string
	c := singleLogout
	c.ResolveUser = func(context.Context, sso.Identity) (sso.Resolution, error) {
		return sso.Resolution{UserID: selected}, nil
	}
	s := withSAML(t, c, nil)
	u := s.employee(t, "directory-user@example.com")
	selected = u.ID
	old := time.Now().Add(-24 * time.Hour)
	if err := s.Accounts.Create(t.Context(), &betterauth.Account{UserID: u.ID, ProviderID: "saml", AccountID: "stale-name-id", CreatedAt: old, UpdatedAt: old}); err != nil {
		t.Fatal(err)
	}
	browser := s.login(t, "test@email.com", "")
	if _, err := s.DB().Delete[betterauth.Verification](t.Context(), db.HasPrefix("identifier", "")); err != nil {
		t.Fatal(err)
	}
	r := browser.Post(t, "/sso/saml2/logout/saml", object{}).Want(t, 302)
	if got := samltest.Receive(t, r.Location(), "SAMLRequest"); !strings.Contains(got.XML, ">test@email.com<") || got.RelayState != home+"/api/auth" {
		t.Errorf("request %s", got.XML)
	}
	// Somebody without an account there is named by the address.
	r = s.SignIn(t).Post(t, "/sso/saml2/logout/saml", object{}).Want(t, 302)
	if got := samltest.Receive(t, r.Location(), "SAMLRequest"); !strings.Contains(got.XML, ">"+betterauthtest.TestUser().Email+"<") {
		t.Errorf("request %s", got.XML)
	}
}

// TestLogoutAfterRefresh covers sessions that live longer than at first, because
// they are in use. A logout request has to find them nevertheless.
func TestLogoutAfterRefresh(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*betterauth.Config){
		"database": func(*betterauth.Config) {},
		"secondary storage and database": func(c *betterauth.Config) {
			c.SecondaryStorage, c.Verification.StoreInDatabase = db.NewMemoryKV(), true
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := withSAML(t, singleLogout, nil, configure)
				first, second := s.login(t, "ada@example.com", "_1"), s.login(t, "ada@example.com", "_2")
				const day = 24 * time.Hour
				time.Sleep(7*day - time.Hour)
				if signedIn(t, second) == "" {
					t.Fatal("the session is gone")
				}
				time.Sleep(2 * time.Hour)
				if signedIn(t, first) != "" || signedIn(t, second) == "" {
					t.Fatal("the wrong session has expired")
				}
				// Reading a value also removes expired ones.
				if _, err := s.Verifications.Get(t.Context(), "unrelated"); !errors.Is(err, db.ErrNotFound) {
					t.Fatal(err)
				}
				if n := s.logoutRecords(t); n < 2 {
					t.Errorf("%d records", n)
				}
				s.Client().Get(t, sloPath+"?"+samltest.Query("SAMLRequest", s.saml.LogoutRequest(sloURL, "ada@example.com", "_2"), "", nil)).Want(t, 302)
				if signedIn(t, second) != "" {
					t.Error("still signed in")
				}
			})
		})
	}
}

// TestLogoutManyRecords covers more sessions than a query returns by default.
func TestLogoutManyRecords(t *testing.T) {
	t.Parallel()
	s := withSAML(t, singleLogout, nil)
	browser := s.login(t, "ada@example.com", "_1")
	for i := range 150 {
		err := s.Verifications.Create(t.Context(), &betterauth.Verification{
			Identifier: "saml-session:saml:ada@example.com", Value: `{"nameID":"ada@example.com","sessionId":"other-` + string(rune('a'+i%26)) + `"}`, ExpiresAt: time.Now().Add(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	s.Client().Get(t, sloPath+"?"+samltest.Query("SAMLRequest", s.saml.LogoutRequest(sloURL, "ada@example.com", ""), "", nil)).Want(t, 302)
	if signedIn(t, browser) != "" {
		t.Error("still signed in")
	}
}

// TestLogoutNameCase covers names that only differ in case, in a database that
// does not tell them apart.
func TestLogoutNameCase(t *testing.T) {
	t.Parallel()
	database, configure := newProbe(t)
	s := withSAML(t, singleLogout, nil, configure)
	database.caseless = true
	browsers := map[string]*betterauthtest.Client{}
	for name, email := range map[string]string{"Bob": "a@example.com", "bob": "b@example.com"} {
		f := s.begin(t, nil)
		a := f.answer()
		a.NameID, a.Attributes = name, [][2]string{{"email", email}}
		if browsers[name], _ = f.post(t, a); signedIn(t, browsers[name]) != email {
			t.Fatalf("%s is signed in as %q", name, signedIn(t, browsers[name]))
		}
	}
	s.Client().Get(t, sloPath+"?"+samltest.Query("SAMLRequest", s.saml.LogoutRequest(sloURL, "bob", ""), "", nil)).Want(t, 302)
	if signedIn(t, browsers["bob"]) != "" || signedIn(t, browsers["Bob"]) == "" {
		t.Error("the wrong session has ended")
	}
}

// TestSignOutForgetsRecords covers the ordinary sign-out.
func TestSignOutForgetsRecords(t *testing.T) {
	t.Parallel()
	s := withSAML(t, singleLogout, nil)
	browser, other := s.login(t, "ada@example.com", "_1"), s.login(t, "ada@example.com", "_2")
	browser.Post(t, "/sign-out", object{}).Want(t, 200)
	if n := s.logoutRecords(t); n != 2 || signedIn(t, other) == "" {
		t.Errorf("%d records", n)
	}
}
