package ciba_test

import (
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/ciba"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

func TestDecide(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *ciba.Config) { c.Interval, c.Details = -1, details(nil) }, options{provider: strength(nil)})
	c, eve := e.client(t), e.userID(t, e.another(t))
	decided := func(t *testing.T, change form, d ciba.Decision) tokens {
		t.Helper()
		id, n := e.begin(t, c, change)
		d.RequestID = n.RequestID
		if err := e.decide(t, d); err != nil {
			t.Fatal(err)
		}
		return e.issued(t, c, id, nil)
	}
	t.Run("sign-in", func(t *testing.T) {
		at := time.Now().Add(-time.Minute)
		id := claims(t, decided(t, nil, ciba.Decision{AuthTime: at, ACR: strong, AMR: []string{"hwk", "face"}}).IDToken)
		if id["acr"] != strong || fmt.Sprint(id["amr"]) != "[hwk face]" || id["auth_time"] != float64(at.Unix()) {
			t.Errorf("claims %v", id)
		}
		id = claims(t, decided(t, nil, ciba.Decision{}).IDToken)
		if _, given := id["auth_time"]; id["acr"] != "0" || id["amr"] != nil || given || id["sub"] == "" {
			t.Errorf("claims %v", id)
		}
	})
	t.Run("scopes", func(t *testing.T) {
		if got := decided(t, nil, ciba.Decision{Scopes: []string{"openid"}}); got.Scope != "openid" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("details", func(t *testing.T) {
		asked := form{"resource": api, "authorization_details": paymentText}
		granted := payment
		granted.Extra = object{"creditorName": "B"}
		got := decided(t, asked, ciba.Decision{Details: ciba.Details{granted}})
		if want := decoded("[" + text(granted) + "]"); !reflect.DeepEqual(got.Extra["authorization_details"], want) {
			t.Errorf("got %v, want %v", got.Extra, want)
		}
		if got := decided(t, asked, ciba.Decision{}); !reflect.DeepEqual(got.Extra["authorization_details"], paymentClaim) {
			t.Errorf("got %v", got.Extra)
		}
		if got := decided(t, asked, ciba.Decision{Details: ciba.Details{}}); got.Extra["authorization_details"] != nil {
			t.Errorf("got %v", got.Extra)
		}
	})
	t.Run("denied", func(t *testing.T) {
		id, n := e.begin(t, c, nil)
		if err := e.decide(t, ciba.Decision{RequestID: n.RequestID, Status: ciba.Denied}); err != nil {
			t.Fatal(err)
		}
		wantError(t, e.poll(t, c, id, nil), 400, "access_denied", ciba.ErrAccessDenied)
	})

	unknown := payment
	unknown.Extra = object{"iban": "DE00"}
	for name, tc := range map[string]struct {
		d      ciba.Decision
		code   string
		reason *betterauth.Error
	}{
		"another user":           {ciba.Decision{UserID: eve}, "invalid_request", ciba.ErrUnknownRequest},
		"denied by another user": {ciba.Decision{UserID: eve, Status: ciba.Denied}, "invalid_request", ciba.ErrUnknownRequest},
		"more scopes":            {ciba.Decision{Scopes: []string{"openid", "profile", "email"}}, "invalid_scope", ciba.ErrScopeNotRequested},
		"without openid":         {ciba.Decision{Scopes: []string{"profile"}}, "invalid_scope", ciba.ErrInvalidScope},
		"no scopes":              {ciba.Decision{Scopes: []string{}}, "invalid_scope", ciba.ErrInvalidScope},
		"unknown acr":            {ciba.Decision{ACR: "urn:example:acr:unknown"}, "invalid_request", ciba.ErrUnsupportedACR},
		"type nobody asked for":  {ciba.Decision{Details: ciba.Details{{Type: "account"}}}, "invalid_authorization_details", ciba.ErrInvalidDetails},
		"wrong detail":           {ciba.Decision{Details: ciba.Details{unknown}}, "invalid_authorization_details", ciba.ErrInvalidDetails},
	} {
		t.Run(name, func(t *testing.T) {
			id, n := e.begin(t, c, form{"resource": api, "authorization_details": paymentText})
			tc.d.RequestID = n.RequestID
			wantCallError(t, e.decide(t, tc.d), tc.code, tc.reason)
			wantError(t, e.poll(t, c, id, nil), 400, "authorization_pending", nil)
			if err := e.decide(t, ciba.Decision{RequestID: n.RequestID}); err != nil {
				t.Error(err)
			}
			e.issued(t, c, id, nil)
		})
	}
	t.Run("details of a request without", func(t *testing.T) {
		id, n := e.begin(t, c, form{"resource": api})
		wantCallError(t, e.decide(t, ciba.Decision{RequestID: n.RequestID, Details: ciba.Details{payment}}), "invalid_authorization_details", ciba.ErrInvalidDetails)
		wantError(t, e.poll(t, c, id, nil), 400, "authorization_pending", nil)
	})
	t.Run("invalid", func(t *testing.T) {
		_, n := e.begin(t, c, nil)
		for _, d := range []ciba.Decision{{RequestID: n.RequestID, Status: ciba.StatusPending}, {}} {
			if err := e.decide(t, d); err == nil {
				t.Errorf("%+v was recorded", d)
			}
		}
	})
	// Whatever else is wrong, a request that is over is unknown.
	t.Run("over", func(t *testing.T) {
		_, first := e.begin(t, c, nil)
		_, second := e.begin(t, c, nil)
		if err := e.decide(t, ciba.Decision{RequestID: first.RequestID, Status: ciba.Denied}); err != nil {
			t.Fatal(err)
		}
		e.expire(t, second.RequestID)
		for _, id := range []string{first.RequestID, second.RequestID, "unknown"} {
			for _, d := range []ciba.Decision{{}, {Scopes: []string{"profile"}}, {Status: ciba.Denied}} {
				d.RequestID = id
				wantCallError(t, e.decide(t, d), "invalid_request", ciba.ErrUnknownRequest)
			}
		}
	})
	t.Run("not over HTTP", func(t *testing.T) {
		for _, path := range []string{"/completeCibaRequest", "/oauth2/complete-ciba-request", "/getCibaRequest"} {
			e.user.Post(t, path, object{}).Want(t, 404)
		}
	})
}

// TestDecideNeedsACR has a provider that wants to know how everybody has signed in.
func TestDecideNeedsACR(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{provider: func(c *oauthprovider.Config) { strength(nil)(c); c.AuthContext.Supported = []string{strong} }})
	_, n := e.begin(t, e.client(t), nil)
	wantCallError(t, e.decide(t, ciba.Decision{RequestID: n.RequestID}), "invalid_request", ciba.ErrUnsupportedACR)
	if err := e.decide(t, ciba.Decision{RequestID: n.RequestID, ACR: strong}); err != nil {
		t.Error(err)
	}
}

// TestOwnPage has an application that asks the user itself.
func TestOwnPage(t *testing.T) {
	t.Parallel()
	for page, link := range map[string]string{
		"/approve":                             betterauthtest.BaseURL + "/approve?ciba_request_id=",
		"/approve?a=1&ciba_request_id=stale#x": betterauthtest.BaseURL + "/approve?a=1&ciba_request_id=",
		"https://app.example.com/approve":      "https://app.example.com/approve?ciba_request_id=",
		"":                                     "",
	} {
		t.Run(page, func(t *testing.T) {
			t.Parallel()
			agent := &oauthprovider.Actor{Subject: "agent-1", Kind: oauthprovider.ActorService}
			e := start(t, func(c *ciba.Config) {
				c.ResultPage, c.ApprovalPage, c.DisableApprovalLink = "", page, page == ""
				c.Interval, c.Details, c.Actor = -1, details(nil), actor(agent)
			})
			c, user := e.client(t), e.userID(t, e.user)
			id, n := e.begin(t, c, nil)
			want := link
			if link != "" {
				want += n.RequestID
			}
			if strings.TrimSuffix(n.URL, "#x") != want {
				t.Errorf("link %q, want %q", n.URL, want)
			}
			// The page of the provider must not go around that of the application.
			u, err := url.Parse(e.user.Open(t, "/oauth2/authorize?ciba_request_id="+n.RequestID).Location())
			if err != nil || u.Path != "/api/auth/error" || u.Query().Get("error") != "invalid_request" {
				t.Errorf("sent to %v, error %v", u, err)
			}
			read := func(id, user string) *ciba.Pending {
				t.Helper()
				v, err := e.p.API.GetRequest.Call(t.Context(), ciba.RequestInput{RequestID: id, UserID: user})
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			same := func(got *ciba.Pending, want ciba.Pending) {
				t.Helper()
				if got == nil || !got.ExpiresAt.Equal(want.ExpiresAt) {
					t.Fatalf("got %+v, want %+v", got, want)
				}
				if got.ExpiresAt = want.ExpiresAt; !reflect.DeepEqual(*got, want) {
					t.Errorf("got %+v, want %+v", got, want)
				}
			}
			same(read(n.RequestID, user), n.Pending)
			if n.Resources != nil || n.ACRValues != nil {
				t.Errorf("notification %+v", n)
			}
			if read(n.RequestID, "someone-else") != nil || read("unknown", user) != nil {
				t.Error("found by others")
			}
			if err := e.decide(t, ciba.Decision{RequestID: n.RequestID}); err != nil {
				t.Fatal(err)
			}
			if got := claims(t, e.issued(t, c, id, nil).IDToken); got["sub"] != user {
				t.Errorf("claims %v", got)
			}

			_, full := e.begin(t, c, form{"binding_message": "Code 52", "acr_values": strong, "resource": api, "authorization_details": paymentText})
			same(read(full.RequestID, user), ciba.Pending{
				RequestID: full.RequestID, ClientID: c.ClientID, ClientName: "Agency", Scopes: []string{"openid", "profile"}, Resources: []string{api},
				BindingMessage: "Code 52", ACRValues: []string{strong}, Details: []oauthprovider.Detail{payment}, Actor: agent, ExpiresAt: full.ExpiresAt,
			})
			if err := e.decide(t, ciba.Decision{RequestID: full.RequestID, Status: ciba.Denied}); err != nil {
				t.Fatal(err)
			}
			_, late := e.begin(t, c, nil)
			e.expire(t, late.RequestID)
			gone := e.client(t)
			_, orphan := e.begin(t, gone, nil)
			if _, err := e.DB().Delete[oauthprovider.Client](t.Context(), db.Eq("clientId", gone.ClientID)); err != nil {
				t.Fatal(err)
			}
			for name, id := range map[string]string{"decided": full.RequestID, "expired": late.RequestID, "without a client": orphan.RequestID} {
				if v := read(id, user); v != nil {
					t.Errorf("%s: got %+v", name, v)
				}
			}
		})
	}
}

// TestConsents has approvals on the consent page, which hold as long as the consent does.
func TestConsents(t *testing.T) {
	t.Parallel()
	const revoked, narrowed = "consent revoked", "consent no longer covers this authorization"
	e := start(t, func(c *ciba.Config) { c.Interval = -1 })
	consent := func(t *testing.T, c client) *oauthprovider.Consent {
		t.Helper()
		v, err := e.DB().First[oauthprovider.Consent](t.Context(), db.Eq("clientId", c.ClientID))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	revoke := func(t *testing.T, c client) {
		t.Helper()
		e.user.Post(t, "/oauth2/delete-consent", object{"id": consent(t, c).ID}).Want(t, 200)
	}
	approved := func(t *testing.T, c client, scope string) (id, request string) {
		t.Helper()
		id, n := e.begin(t, c, form{"scope": scope})
		e.approve(t, n.URL)
		return id, n.RequestID
	}
	refused := func(t *testing.T, c client, id, request, why string) {
		t.Helper()
		wantError(t, e.poll(t, c, id, nil), 400, "invalid_grant", betterauth.NewError("", why))
		if row := e.row(t, request); row == nil || row.Status != ciba.Approved {
			t.Errorf("the request is %+v", row)
		}
	}
	t.Run("deleted and given again", func(t *testing.T) {
		c := e.client(t)
		id, request := approved(t, c, "openid profile")
		revoke(t, c)
		refused(t, c, id, request, revoked)
		approved(t, c, "openid profile")
		e.issued(t, c, id, nil)
	})
	t.Run("narrowed in the settings", func(t *testing.T) {
		c := e.client(t)
		id, request := approved(t, c, "openid profile")
		e.user.Post(t, "/oauth2/update-consent", object{"id": consent(t, c).ID, "update": object{"scopes": []string{"openid"}}}).Want(t, 200)
		refused(t, c, id, request, narrowed)
	})
	t.Run("a smaller request", func(t *testing.T) {
		c := e.client(t)
		wide, _ := approved(t, c, "openid profile")
		narrow, _ := approved(t, c, "openid")
		if a, b := e.issued(t, c, wide, nil), e.issued(t, c, narrow, nil); a.Scope != "openid profile" || b.Scope != "openid" {
			t.Errorf("got %q and %q", a.Scope, b.Scope)
		}
	})
	t.Run("narrowed by a later request", func(t *testing.T) {
		c := e.client(t)
		first, request := approved(t, c, "openid profile")
		second, n := e.begin(t, c, nil)
		wantResult(t, answer(t, e.user, e.page(t, e.user, n.URL), true, object{"scope": "openid"}), "status", "approved")
		refused(t, c, first, request, narrowed)
		if got := e.issued(t, c, second, nil); got.Scope != "openid" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("approved without one", func(t *testing.T) {
		c := e.client(t)
		linked, request := approved(t, c, "openid")
		id, n := e.begin(t, c, nil)
		if err := e.decide(t, ciba.Decision{RequestID: n.RequestID}); err != nil {
			t.Fatal(err)
		}
		revoke(t, c)
		e.issued(t, c, id, nil)
		refused(t, c, linked, request, revoked)
	})
	t.Run("client that needs none", func(t *testing.T) {
		c := e.client(t, trusted)
		id, _ := approved(t, c, "openid")
		revoke(t, c)
		e.issued(t, c, id, nil)
	})
}

// TestRevokedSession has browsers that still have a session in a cookie. It cannot decide
// anything once the session was revoked.
func TestRevokedSession(t *testing.T) {
	t.Parallel()
	for name, kv := range map[string]bool{"database": false, "secondary storage": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, func(c *ciba.Config) { c.Interval = -1 }, options{server: func(c *betterauth.Config) {
				c.Session.CookieCache.Enabled = true
				if kv {
					c.SecondaryStorage, c.Session.StoreInDatabase = db.NewMemoryKV(), true
				}
			}})
			c := e.client(t)
			id, n := e.begin(t, c, nil)
			page := e.page(t, e.user, n.URL)
			for _, accept := range []bool{true, false} {
				b := e.SignIn(t)
				token := b.Get(t, "/get-session").Decode[betterauth.SessionUser](t).Session.Token
				if err := e.Sessions.Delete(t.Context(), token); err != nil {
					t.Fatal(err)
				}
				if b.Get(t, "/get-session").Decode[*betterauth.SessionUser](t) == nil {
					t.Fatal("the browser has no cached session")
				}
				wantResult(t, answer(t, b, page, accept, nil), "error", "access_denied")
			}
			if n, err := e.DB().Count[oauthprovider.Consent](t.Context()); n != 0 || err != nil {
				t.Errorf("%d consents, %v", n, err)
			}
			wantError(t, e.poll(t, c, id, nil), 400, "authorization_pending", nil)
			// Other sessions of the user are not affected.
			wantResult(t, answer(t, e.user, page, true, nil), "status", "approved")
			e.issued(t, c, id, nil)
		})
	}
}

func TestResultPage(t *testing.T) {
	t.Parallel()
	for page, want := range map[string]string{
		"/done?from=ciba":                 betterauthtest.BaseURL + "/done?from=ciba&status=approved",
		"https://app.example.com/done#me": "https://app.example.com/done?status=approved#me",
	} {
		e := start(t, func(c *ciba.Config) { c.ResultPage = page })
		_, n := e.begin(t, e.client(t), nil)
		if u := answer(t, e.user, e.page(t, e.user, n.URL), true, nil); u.String() != want {
			t.Errorf("sent to %s, want %s", u, want)
		}
	}
}
