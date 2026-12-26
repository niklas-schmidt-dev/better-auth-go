package ciba_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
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
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/ciba"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

func isCause(err error, reason *betterauth.Error) bool { return errors.Is(err, reason) }

func TestConfig(t *testing.T) {
	t.Parallel()
	notify := func(context.Context, ciba.Notification) error { return nil }
	const oneWay = "exactly one of ResultPage, ApprovalPage and DisableApprovalLink"
	for name, tc := range map[string]struct {
		c     ciba.Config
		alone bool
		want  string
	}{
		"pages of the provider": {ciba.Config{Notify: notify, ResultPage: "/done"}, false, ""},
		"own page":              {ciba.Config{Notify: notify, ApprovalPage: "/approve"}, false, ""},
		"no page":               {ciba.Config{Notify: notify, DisableApprovalLink: true}, false, ""},
		"nothing":               {ciba.Config{}, false, "Notify is required"},
		"no way to approve":     {ciba.Config{Notify: notify}, false, oneWay},
		"two pages":             {ciba.Config{Notify: notify, ResultPage: "/done", ApprovalPage: "/approve"}, false, oneWay},
		"page without a link":   {ciba.Config{Notify: notify, ApprovalPage: "/approve", DisableApprovalLink: true}, false, oneWay},
		"push":                  {ciba.Config{Notify: notify, ResultPage: "/done", Modes: []ciba.Mode{"push"}}, false, `"push" must be poll or ping`},
		"no mode":               {ciba.Config{Notify: notify, ResultPage: "/done", Modes: []ciba.Mode{}}, false, "Modes must not be empty"},
		"no time":               {ciba.Config{Notify: notify, ResultPage: "/done", ExpiresIn: -1}, false, "ExpiresIn must be at least a second"},
		"type without a check":  {ciba.Config{Notify: notify, ResultPage: "/done", Details: map[string]func(context.Context, ciba.DetailInput) (bool, error){"x": nil}}, false, "needs a name and a function"},
		"no provider":           {ciba.Config{Notify: notify, ResultPage: "/done"}, true, "ciba: the oauthprovider or the mcp plugin is required"},
	} {
		c := betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Database: memory.New(), Plugins: []betterauth.Plugin{ciba.New(tc.c)}}
		if !tc.alone {
			c.Plugins = append(c.Plugins, jwt.New(jwt.Config{}), oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}))
		}
		a, err := betterauth.New(t.Context(), c)
		if err == nil {
			_ = a.Close(t.Context())
		}
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want %q", name, err, tc.want)
		}
	}
}

func TestDiscovery(t *testing.T) {
	t.Parallel()
	for _, all := range []bool{true, false} {
		// A slash at the end of the base URL must not double.
		e := start(t, func(c *ciba.Config) {
			if !all {
				c.Modes = nil
				return
			}
			c.Details = details(nil)
		}, options{server: func(c *betterauth.Config) { c.BaseURL = betterauthtest.BaseURL + "/api/auth/" }})
		m, err := e.provider.API.OpenIDMetadata.Call(t.Context(), betterauth.None{})
		if err != nil {
			t.Fatal(err)
		}
		modes, types := "[poll]", "<nil>"
		if all {
			modes, types = "[poll ping]", "[account payment]"
		}
		if m.Extra["backchannel_authentication_endpoint"] != betterauthtest.BaseURL+"/api/auth/oauth2/bc-authorize" || m.Extra["backchannel_user_code_parameter_supported"] != false ||
			fmt.Sprint(m.Extra["backchannel_token_delivery_modes_supported"]) != modes || fmt.Sprint(m.Extra["authorization_details_types_supported"]) != types || !slices.Contains(m.GrantTypes, ciba.GrantType) {
			t.Errorf("metadata %+v", m)
		}
		_, n := e.begin(t, e.client(t), nil)
		if want := betterauthtest.BaseURL + "/api/auth/oauth2/authorize?ciba_request_id=" + n.RequestID; n.URL != want {
			t.Errorf("link %s, want %s", n.URL, want)
		}
	}
}

// TestApprove goes the whole way on each database, since they store lists, dates and JSON
// in different ways.
func TestApprove(t *testing.T) {
	t.Parallel()
	for _, on := range []betterauthtest.Database{betterauthtest.Memory, betterauthtest.SQLite, betterauthtest.Postgres, betterauthtest.MySQL, betterauthtest.MSSQL, betterauthtest.MongoDB} {
		t.Run(string(on), func(t *testing.T) {
			t.Parallel()
			agent := &oauthprovider.Actor{Subject: "agent-1", Kind: oauthprovider.ActorService}
			var actor *oauthprovider.Actor
			e := start(t, func(c *ciba.Config) {
				c.Interval = -1
				c.Details = details(nil)
				c.Actor = func(context.Context, ciba.ActorInput) (*oauthprovider.Actor, error) { return actor, nil }
			}, options{on: on, provider: strength(nil)})
			c, user := e.client(t), e.userID(t, e.user)

			r := e.request(t, c, nil).Want(t, 200)
			got, n := r.Decode[ciba.AuthorizeResult](t), e.sent.Last(t)
			if r.Header.Get("Cache-Control") != "no-store" || got.ExpiresIn != 300 || got.Interval != 0 || len(got.AuthReqID) != 32 {
				t.Errorf("answered with %+v, %v", got, r.Header)
			}
			if n.User.ID != user || n.ClientID != c.ClientID || n.ClientName != "Agency" || !slices.Equal(n.Scopes, []string{"openid", "profile"}) || n.Resources != nil || n.ACRValues != nil ||
				n.BindingMessage != "" || n.Details != nil || n.Actor != nil || time.Until(n.ExpiresAt).Round(time.Minute) != 5*time.Minute {
				t.Errorf("notification %+v", n)
			}
			wantError(t, e.poll(t, c, got.AuthReqID, nil), 400, "authorization_pending", ciba.ErrAuthorizationPending)
			if row := e.row(t, n.RequestID); row.AuthReqID == got.AuthReqID || row.AuthReqID == "" {
				t.Error("the id is stored as it is")
			}
			e.approve(t, n.URL)
			tokens := e.issued(t, c, got.AuthReqID, nil)
			id := claims(t, tokens.IDToken)
			session := e.user.Get(t, "/get-session").Decode[betterauth.SessionUser](t).Session
			if tokens.TokenType != "Bearer" || tokens.RefreshToken != "" || tokens.Scope != "openid profile" || id["sub"] != user || id["aud"] != c.ClientID || id["acr"] != "0" || id["amr"] != nil ||
				id["auth_time"] != float64(session.CreatedAt.Unix()) {
				t.Errorf("got %+v with %v", tokens, id)
			}
			wantError(t, e.poll(t, c, got.AuthReqID, nil), 400, "invalid_grant", ciba.ErrInvalidAuthReqID)

			// The same with everything there is.
			actor = agent
			authReqID, n := e.begin(t, c, form{
				"binding_message": "コード 4821", "acr_values": strong + " 0", "resource": api + "|" + files, "authorization_details": paymentText,
			})
			if n.BindingMessage != "コード 4821" || !slices.Equal(n.ACRValues, []string{strong, "0"}) || !slices.Equal(n.Resources, []string{api, files}) || !reflect.DeepEqual(n.Actor, agent) || !reflect.DeepEqual(n.Details, []oauthprovider.Detail{payment}) {
				t.Errorf("notification %+v", n)
			}
			q := e.page(t, e.user, n.URL).Query()
			if q.Get("binding_message") != "コード 4821" || q.Get("acr_values") != strong+" 0" || q.Get("actor") != `{"sub":"agent-1","sub_profile":"service"}` || !slices.Equal(q["resource"], []string{api, files}) ||
				!strings.Contains(q.Get("authorization_details"), `"creditorName":"Merchant A"`) || q.Get("client_id") != c.ClientID || q.Get("scope") != "openid profile" {
				t.Errorf("the consent page gets %v", q)
			}
			e.approve(t, n.URL)
			tokens = e.issued(t, c, authReqID, form{"resource": api})
			access, id := claims(t, tokens.AccessToken), claims(t, tokens.IDToken)
			if id["acr"] != strong || fmt.Sprint(id["amr"]) != "[pwd otp]" || id["act"] != nil || access["sub"] != user || fmt.Sprint(access["act"]) != "map[sub:agent-1 sub_profile:service]" ||
				!reflect.DeepEqual(access["authorization_details"], paymentClaim) || !reflect.DeepEqual(tokens.Extra["authorization_details"], paymentClaim) {
				t.Errorf("got %v and %v", access, id)
			}
			if n, err := e.DB().Count[ciba.Request](t.Context()); n != 0 || err != nil {
				t.Errorf("%d requests are left, %v", n, err)
			}
		})
	}
}

// strength gives strong sign-ins to clients that ask for them.
func strength(asked *[]string) func(c *oauthprovider.Config) {
	return func(c *oauthprovider.Config) {
		c.AuthContext = oauthprovider.AuthContextConfig{Supported: []string{"0", strong}, Resolve: func(_ context.Context, in oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
			if asked != nil {
				*asked = in.Requested
			}
			if slices.Contains(in.Requested, strong) {
				return oauthprovider.AuthContext{ACR: strong, AMR: []string{"pwd", "otp"}}, nil
			}
			return oauthprovider.AuthContext{}, nil
		}}
	}
}

func TestScopes(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *ciba.Config) { c.Interval = -1 })
	c := e.client(t)
	id, n := e.begin(t, c, form{"scope": "openid"})
	e.approve(t, n.URL)
	if got := e.issued(t, c, id, nil); got.Scope != "openid" || got.IDToken == "" {
		t.Errorf("got %+v", got)
	}
	// The user takes something away. openid has to stay, and the user can try again.
	id, n = e.begin(t, c, nil)
	page := e.page(t, e.user, n.URL)
	wantResult(t, answer(t, e.user, page, true, object{"scope": "profile"}), "error", "invalid_scope")
	wantError(t, e.poll(t, c, id, nil), 400, "authorization_pending", nil)
	wantResult(t, answer(t, e.user, page, true, object{"scope": "openid"}), "status", "approved")
	if got := e.issued(t, c, id, nil); got.Scope != "openid" {
		t.Errorf("got %+v", got)
	}
	// The client loses a scope before it comes back.
	id, n = e.begin(t, c, nil)
	e.approve(t, n.URL)
	if _, err := e.DB().Update[oauthprovider.Client](t.Context(), db.Patch{"scopes": []string{"openid"}}, db.Eq("clientId", c.ClientID)); err != nil {
		t.Fatal(err)
	}
	wantError(t, e.poll(t, c, id, nil), 400, "invalid_scope", nil)
}

func TestDecisions(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *ciba.Config) { c.Interval = -1 })
	c, eve := e.client(t, trusted), e.another(t)

	t.Run("denied", func(t *testing.T) {
		id, n := e.begin(t, c, nil)
		page := e.page(t, e.user, n.URL)
		wantResult(t, answer(t, e.user, page, false, nil), "status", "denied")
		wantResult(t, target(t, e.user.Open(t, n.URL)), "error_description", ciba.ErrUnknownRequest.Message)
		wantResult(t, answer(t, e.user, page, true, nil), "error", "invalid_request")
		wantError(t, e.poll(t, c, id, nil), 400, "access_denied", ciba.ErrAccessDenied)
		wantError(t, e.poll(t, c, id, nil), 400, "invalid_grant", ciba.ErrInvalidAuthReqID)
	})
	t.Run("consent is always shown", func(t *testing.T) {
		for range 2 {
			_, n := e.begin(t, c, nil) // of a client that skips it elsewhere
			e.approve(t, n.URL)
		}
	})
	t.Run("signed out", func(t *testing.T) {
		_, n := e.begin(t, c, form{"binding_message": "Code 9"})
		if u := target(t, e.Client().Open(t, n.URL)); u.Path != "/login" || u.Query().Has("binding_message") || u.Query().Has("scope") {
			t.Errorf("sent to %s", u)
		}
	})
	t.Run("another user", func(t *testing.T) {
		id, n := e.begin(t, c, nil)
		wantResult(t, target(t, eve.Open(t, n.URL)), "error_description", ciba.ErrUnknownRequest.Message)
		page := e.page(t, e.user, n.URL)
		for _, accept := range []bool{true, false} {
			wantResult(t, answer(t, eve, page, accept, nil), "error_description", ciba.ErrUnknownRequest.Message)
		}
		wantError(t, e.poll(t, c, id, nil), 400, "authorization_pending", nil)
		wantResult(t, answer(t, e.user, page, true, nil), "status", "approved")
		e.issued(t, c, id, nil)
	})
	t.Run("expired", func(t *testing.T) {
		id, n := e.begin(t, c, nil)
		page := e.page(t, e.user, n.URL)
		e.expire(t, n.RequestID)
		wantResult(t, target(t, e.user.Open(t, n.URL)), "error", "invalid_request")
		wantResult(t, answer(t, e.user, page, true, nil), "error", "invalid_request")
		wantError(t, e.poll(t, c, id, nil), 400, "expired_token", ciba.ErrExpiredAuthReqID)
		if e.row(t, n.RequestID) != nil {
			t.Error("still there")
		}
	})
	t.Run("abandoned", func(t *testing.T) {
		_, n := e.begin(t, c, nil)
		e.expire(t, n.RequestID)
		e.begin(t, c, nil)
		if e.row(t, n.RequestID) != nil {
			t.Error("still there")
		}
	})
}

func TestPolling(t *testing.T) {
	t.Parallel()
	t.Run("interval", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e := start(t, func(c *ciba.Config) { c.Interval, c.ExpiresIn = 0, 0 }) // the defaults
			c := e.client(t)
			got := e.request(t, c, nil).Want(t, 200).Decode[ciba.AuthorizeResult](t)
			if got.Interval != 5 || got.ExpiresIn != 300 {
				t.Errorf("answered with %+v", got)
			}
			for range 2 {
				wantError(t, e.poll(t, c, got.AuthReqID, nil), 400, "authorization_pending", nil)
				time.Sleep(4900 * time.Millisecond)
				wantError(t, e.poll(t, c, got.AuthReqID, nil), 400, "slow_down", ciba.ErrPollingTooFrequently)
				time.Sleep(100 * time.Millisecond) // it does not grow
			}
			wantError(t, e.poll(t, c, got.AuthReqID, nil), 400, "authorization_pending", nil)
			// Once there is something to say, the client need not wait.
			e.approve(t, e.sent.Last(t).URL)
			e.issued(t, c, got.AuthReqID, nil)
		})
	})
	e := start(t, func(c *ciba.Config) { c.Interval = -1 })
	c, other := e.client(t), e.client(t)
	t.Run("at the same time", func(t *testing.T) {
		t.Parallel()
		id, n := e.begin(t, c, nil)
		e.approve(t, n.URL)
		var wg sync.WaitGroup
		status := make([]int, 4)
		for i := range status {
			wg.Go(func() { status[i] = e.poll(t, c, id, nil).Status })
		}
		wg.Wait()
		if slices.Sort(status); !slices.Equal(status, []int{200, 400, 400, 400}) {
			t.Errorf("answered with %v", status)
		}
	})
	t.Run("another client", func(t *testing.T) {
		t.Parallel()
		id := e.request(t, c, form{"scope": "openid"}).Want(t, 200).Decode[ciba.AuthorizeResult](t).AuthReqID
		wantError(t, e.poll(t, other, id, nil), 400, "invalid_grant", ciba.ErrInvalidAuthReqID)
		wantError(t, e.poll(t, c, id, nil), 400, "authorization_pending", nil)
		wantError(t, e.poll(t, c, "unknown", nil), 400, "invalid_grant", ciba.ErrInvalidAuthReqID)
		wantError(t, e.poll(t, c, "", nil), 400, "invalid_request", nil)
		wantError(t, e.poll(t, e.client(t, public), id, nil), 400, "invalid_client", nil)
	})
}

// TestKeptApproval has polls that are wrong. The client can come back afterwards.
func TestKeptApproval(t *testing.T) {
	t.Parallel()
	var refusal error
	var seen oauthprovider.Issuance
	e := start(t, func(c *ciba.Config) { c.Interval, c.Details = -1, details(nil) }, options{provider: func(c *oauthprovider.Config) {
		c.BeforeIssue = func(_ context.Context, in oauthprovider.Issuance) error { seen = in; return refusal }
	}})
	c := e.client(t)
	id, n := e.begin(t, c, form{"resource": api + "|" + files})
	e.approve(t, n.URL)
	still := func(t *testing.T) {
		t.Helper()
		if row := e.row(t, n.RequestID); row == nil || row.Status != ciba.Approved {
			t.Fatalf("the request is %+v", row)
		}
	}

	wantError(t, e.poll(t, c, id, form{"resource": reports}), 400, "invalid_target", ciba.ErrUnapprovedResource)
	wantError(t, e.poll(t, c, id, form{"authorization_details": "[]"}), 400, "invalid_authorization_details", ciba.ErrDetailsOnPoll)
	key, err := jose.GenerateKey(jose.ES256)
	if err != nil {
		t.Fatal(err)
	}
	proof := func(path string) betterauthtest.RequestOption {
		p, err := oauth.NewDPoPProof(key, oauth.DPoPProofRequest{Method: "POST", URL: e.BaseURL + path})
		if err != nil {
			t.Fatal(err)
		}
		return betterauthtest.WithHeader("DPoP", p)
	}
	wantError(t, e.poll(t, c, id, nil, proof("/oauth2/introspect")), 400, "invalid_dpop_proof", nil)
	still(t)

	// The resource does not allow openid for a while.
	allow := func(scopes []string) {
		if _, err := e.DB().Update[oauthprovider.Resource](t.Context(), db.Patch{"allowedScopes": scopes}, db.Eq("identifier", api)); err != nil {
			t.Fatal(err)
		}
	}
	allow([]string{"profile"})
	wantError(t, e.poll(t, c, id, nil), 400, "invalid_scope", ciba.ErrResourceDropsOpenID)
	allow([]string{})
	still(t)

	refusal = oauthprovider.Error(http.StatusBadRequest, "invalid_grant", "device not attested")
	wantError(t, e.poll(t, c, id, nil), 400, "invalid_grant", betterauth.NewError("", "device not attested"))
	request, _ := seen.Request.(*ciba.Request)
	if seen.GrantType != ciba.GrantType || seen.User.ID != n.User.ID || !slices.Equal(seen.Scopes, []string{"openid", "profile"}) || request == nil || request.ID != n.RequestID || request.Status != ciba.Approved {
		t.Errorf("asked about %+v, request %+v", seen, request)
	}
	still(t)
	refusal = nil

	got := e.issued(t, c, id, form{"resource": files}, proof("/oauth2/token"))
	access := claims(t, got.AccessToken)
	thumbprint := must(must(key.PublicJWK())(t).Thumbprint())(t)
	if got.TokenType != "DPoP" || !reflect.DeepEqual(access["cnf"], object{"jkt": thumbprint}) || strings.Contains(fmt.Sprint(access["aud"]), api) || !strings.Contains(fmt.Sprint(access["aud"]), files) {
		t.Errorf("got %+v with %v", got, access)
	}
	if e.row(t, n.RequestID) != nil {
		t.Error("still there")
	}
}

func must[T any](v T, err error) func(testing.TB) T {
	return func(tb testing.TB) T {
		tb.Helper()
		if err != nil {
			tb.Fatal(err)
		}
		return v
	}
}

func TestRefreshTokens(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *ciba.Config) { c.Interval = -1 })
	c := e.client(t, refreshing)
	grant := func(change form) tokens {
		t.Helper()
		f := form{"scope": "openid offline_access", "resource": api + "|" + files}
		id, n := e.begin(t, c, f)
		e.approve(t, n.URL)
		return e.issued(t, c, id, change)
	}
	refresh := func(token string, change string) reply {
		t.Helper()
		return e.post(t, "/oauth2/token", c, form{"grant_type": oauth.GrantRefreshToken, "refresh_token": token, "resource": change})
	}
	// It works for everything that was approved.
	first, other := grant(form{"resource": api}), grant(nil)
	if first.RefreshToken == "" || first.Scope != "openid offline_access" || claims(t, first.AccessToken)["act"] != nil {
		t.Errorf("got %+v", first)
	}
	next := refresh(first.RefreshToken, files).Want(t, 200).Decode[tokens](t)
	if aud := fmt.Sprint(claims(t, next.AccessToken)["aud"]); !strings.Contains(aud, files) {
		t.Errorf("aud is %s", aud)
	}
	// A second use ends this grant, and no other.
	wantError(t, refresh(first.RefreshToken, files), 400, "invalid_grant", nil)
	wantError(t, refresh(next.RefreshToken, files), 400, "invalid_grant", nil)
	refresh(other.RefreshToken, files).Want(t, 200)
	id, n := e.begin(t, c, form{"scope": "openid offline_access"})
	e.approve(t, n.URL)
	opaque := e.issued(t, c, id, nil)
	refresh(opaque.RefreshToken, "-").Want(t, 200)
	refresh(opaque.RefreshToken, "-").Want(t, 400)
	if e.introspect(t, c, opaque.AccessToken)["active"] != false {
		t.Error("the token is still active")
	}
}

func TestClaimedAccount(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *ciba.Config) { c.Interval = -1 })
	c := e.client(t)
	id, n := e.begin(t, c, nil)
	e.approve(t, n.URL)
	// Whoever proves the address first is another person than the one who has registered it.
	u, err := e.Users.Update(t.Context(), n.User.ID, db.Patch{"emailVerified": false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Users.ClaimEmail(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	wantError(t, e.poll(t, c, id, nil), 400, "invalid_grant", ciba.ErrInvalidAuthReqID)
}
