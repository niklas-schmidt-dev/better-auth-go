package oauthprovider_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/deviceauthorization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

type attempt = oauthprovider.AuthorizationAttempt

// guarded is a server that decides about authorization requests with policy.
type guarded struct {
	*env
	policy atomic.Pointer[func(a attempt) (bool, error)]
	seen   betterauthtest.Recorder[attempt]
	order  betterauthtest.Recorder[string]
}

func (g *guarded) set(policy func(a attempt) (bool, error)) { g.policy.Store(&policy) }

func guard(tb testing.TB, change func(c *config), opts ...options) *guarded {
	tb.Helper()
	g := &guarded{}
	g.set(func(attempt) (bool, error) { return false, nil })
	g.env = start(tb, func(c *config) {
		pushing(c)
		c.Extensions = []*oauthprovider.Extension{{Name: "policy", BeforeAuthorization: func(ctx context.Context, a attempt) (bool, error) {
			a.Query.Set("scope", "changed by an extension")
			return false, g.order.Record(ctx, "extension")
		}}}
		c.BeforeAuthorization = func(ctx context.Context, a attempt) (bool, error) {
			if err := errors.Join(g.order.Record(ctx, "configuration"), g.seen.Record(ctx, a)); err != nil {
				return false, err
			}
			return (*g.policy.Load())(a)
		}
		if change != nil {
			change(c)
		}
	}, opts...)
	return g
}

func parameter(q netx.Query, name string) string { v, _ := q.Get(name); return v }

func TestBeforeAuthorization(t *testing.T) {
	t.Parallel()
	t.Run("pushed request", func(t *testing.T) {
		t.Parallel()
		g := guard(t, nil)
		c := g.client(t, func(in *clientInput) { in.AuthMethod = ptr("client_secret_post") })
		uri := g.push(t, c, params{"acr_values": "urn:other", "custom_param": "kept", "client_secret": c.Secret})
		if g.seen.Len() != 0 {
			t.Error("asked before the browser has come")
		}
		wantPage(t, g.visit(t, g.user, c, uri), callback)
		if got := g.order.All(); !slices.Equal(got, []string{"extension", "configuration"}) {
			t.Errorf("order is %v", got)
		}
		a := g.seen.Last(t)
		if !a.Pushed || parameter(a.Query, "acr_values") != "urn:other" || parameter(a.Query, "custom_param") != "kept" || parameter(a.Query, "scope") != "openid" ||
			a.Client.ClientID != c.ClientID || a.Session == nil || a.Session.User.Email != betterauthtest.TestUser().Email {
			t.Errorf("asked about %+v", a)
		}
		for _, name := range []string{"client_secret", "request_uri"} {
			if _, ok := a.Query.Get(name); ok {
				t.Errorf("%s in %s", name, a.Query)
			}
		}
	})
	t.Run("direct request", func(t *testing.T) {
		t.Parallel()
		g := guard(t, nil)
		c := g.client(t)
		wantPage(t, g.open(t, g.Client(), c, params{"client_secret": "x"}), "/login")
		if a := g.seen.Last(t); a.Pushed || a.Session != nil || parameter(a.Query, "client_secret") != "" {
			t.Errorf("asked about %+v", a)
		}
		g.post(t, "/oauth2/par", c, pushForm(c, params{"claims": `{"id_token":{"acr":{"essential":true,"value":"x"}}}`})).Want(t, 400)
		if g.seen.Len() != 1 {
			t.Error("asked about a request that is wrong")
		}
	})
	t.Run("request of the application", func(t *testing.T) {
		t.Parallel()
		const hosted = "urn:example:hosted"
		g := guard(t, func(c *config) {
			c.ResolveRequestURI = func(_ context.Context, u oauthprovider.RequestURI) (netx.Query, error) {
				_, query, _ := strings.Cut(authorizePath(&oauthprovider.ClientInfo{ClientID: u.ClientID}, params{"request_uri": hosted}), "?")
				return netx.ParseQuery(query), nil
			}
		})
		c, b := g.client(t), g.Client()
		page := wantPage(t, g.visit(t, b, c, hosted), "/login")
		if page.Query().Has("request_uri") {
			t.Errorf("sent to %s", page)
		}
		wantPage(t, result(t, b.Post(t, "/sign-in/email", signInBody(page))), callback)
		if got := g.seen.All(); len(got) != 2 || got[0].Pushed || got[1].Pushed {
			t.Errorf("asked about %+v", got)
		}
	})
	t.Run("new sign-in", func(t *testing.T) {
		t.Parallel()
		g := guard(t, nil)
		c, old := g.client(t), g.sessionID(t)
		g.set(func(a attempt) (bool, error) { return a.Session != nil && a.Session.Session.ID == old, nil })
		b := g.user.Clone()
		page := wantPage(t, g.visit(t, b, c, g.push(t, c, params{"prompt": "consent"})), "/login")
		wantQuery(t, page, params{"prompt": "login consent"})
		u := wantPage(t, result(t, b.Post(t, "/sign-in/email", signInBody(page))), "/consent")
		wantPage(t, answer(t, b, u, nil), callback)
		got := g.seen.All()
		if len(got) != 3 || !got[0].Pushed || !got[1].Pushed || !got[2].Pushed || got[1].Session.Session.ID == old {
			t.Errorf("asked about %+v", got)
		}
		g.set(func(attempt) (bool, error) { return true, nil })
		wantQuery(t, wantPage(t, g.open(t, g.user, c, params{"prompt": "none"}), callback), params{"error": "login_required", "state": "state-1"})
	})
	t.Run("refusal", func(t *testing.T) {
		t.Parallel()
		g := guard(t, nil)
		c := g.client(t)
		uri := g.push(t, c, nil)
		before := count[betterauth.Verification](t, g.env)
		g.set(func(attempt) (bool, error) {
			return false, oauthprovider.Error(http.StatusBadRequest, "interaction_required", "step-up required")
		})
		want := params{"error": "interaction_required", "error_description": "step-up required", "state": "state-1", "iss": g.BaseURL}
		wantQuery(t, wantPage(t, g.visit(t, g.user, c, uri), callback), want)
		if n := count[betterauth.Verification](t, g.env); n != before {
			t.Errorf("%d values, %d before", n, before)
		}
		g.set(func(attempt) (bool, error) { return false, nil })
		wantPage(t, g.visit(t, g.user, c, uri), callback)

		g.set(func(attempt) (bool, error) {
			return false, oauthprovider.Error(http.StatusBadRequest, "access_denied", "")
		})
		u := wantPage(t, g.open(t, g.user, c, params{"response_mode": "fragment"}), callback)
		if wantQuery(t, u, params{"error": "access_denied", "error_description": "the authorization request was refused"}); u.Fragment != "" {
			t.Errorf("sent to %s", u)
		}
	})
	t.Run("other errors", func(t *testing.T) {
		t.Parallel()
		g := guard(t, nil)
		c := g.client(t)
		g.set(func(attempt) (bool, error) { return false, betterauth.Redirect("https://app.example.com/step-up") })
		wantPage(t, g.open(t, g.user, c, nil), "https://app.example.com/step-up")
		g.set(func(attempt) (bool, error) { return false, errStore })
		if r := g.user.Open(t, authorizePath(c, nil)).Want(t, 500); strings.Contains(string(r.Body), errStore.Error()) {
			t.Errorf("answered with %s", r.Body)
		}
	})
}

func TestAuthContext(t *testing.T) {
	t.Parallel()
	const high = "urn:example:acr:mfa"
	type judge = func(in oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error)
	strong := func(oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
		return oauthprovider.AuthContext{ACR: high, AMR: []string{"pwd", "otp"}}, nil
	}
	setup := func(t *testing.T, first judge) (*env, func(judge), *betterauthtest.Recorder[oauthprovider.AuthContextInput]) {
		var current atomic.Pointer[judge]
		current.Store(&first)
		asked := &betterauthtest.Recorder[oauthprovider.AuthContextInput]{}
		e := start(t, func(c *config) {
			c.AuthContext.Supported = []string{"0", high}
			c.AuthContext.Resolve = func(ctx context.Context, in oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
				if err := asked.Record(ctx, in); err != nil {
					return oauthprovider.AuthContext{}, err
				}
				return (*current.Load())(in)
			}
		})
		return e, func(j judge) { current.Store(&j) }, asked
	}
	essential := func(acr string) string { return `{"id_token":{"acr":{"essential":true,"value":"` + acr + `"}}}` }

	t.Run("input", func(t *testing.T) {
		t.Parallel()
		e, _, asked := setup(t, strong)
		if openID, _ := e.documents(t); !same(texts(openID["acr_values_supported"]), []string{"0", high}) {
			t.Errorf("document is %v", openID)
		}
		c := e.client(t)
		e.code(t, c, params{"scope": "openid offline_access", "claims": `{"id_token":{"acr":{"values":["` + high + `"]}}}`, "acr_values": "0  " + high})
		in := asked.Last(t)
		if in.User.ID != e.userID(t) || in.Session.ID != e.sessionID(t) || in.Client.ClientID != c.ClientID || in.AMR != nil ||
			!slices.Equal(in.Scopes, []string{"openid", "offline_access"}) || !slices.Equal(in.Requested, []string{high, "0"}) {
			t.Errorf("asked about %+v", in)
		}
		// Without an ID token nobody would see the answer.
		e.code(t, c, params{"scope": "offline_access", "nonce": "x"})
		if asked.Len() != 1 {
			t.Error("asked without openid")
		}
	})
	t.Run("ID tokens", func(t *testing.T) {
		t.Parallel()
		e, set, asked := setup(t, strong)
		c := e.client(t)
		first := e.grant(t, c, params{"scope": "openid offline_access", "claims": essential(high)})
		// They describe the sign-in of the grant, whatever has happened since.
		set(func(oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
			return oauthprovider.AuthContext{}, nil
		})
		second := decodeTokens(t, e.token(t, c, refresh(first.RefreshToken)))
		third := decodeTokens(t, e.token(t, c, refresh(second.RefreshToken)))
		for _, tokens := range []*tokens{first, second, third} {
			claims := claimsOf(t, tokens.IDToken)
			if claims["acr"] != high || !slices.Equal(texts(claims["amr"]), []string{"pwd", "otp"}) || claims["auth_time"] != claimsOf(t, first.IDToken)["auth_time"] {
				t.Errorf("claims are %v", claims)
			}
		}
		if asked.Len() != 1 {
			t.Errorf("asked %d times", asked.Len())
		}
		// A client can prefer something, but only demand it with essential.
		for _, change := range []params{{"acr_values": high}, {"claims": `{"id_token":{"acr":{"value":"` + high + `"}}}`}} {
			if claims := claimsOf(t, e.grant(t, c, change).IDToken); claims["acr"] != "0" || claims["amr"] != nil {
				t.Errorf("claims are %v", claims)
			}
		}
		wantQuery(t, wantPage(t, e.open(t, e.user, c, params{"claims": essential(high)}), callback), params{
			"error": "access_denied", "error_description": "essential acr requirement cannot be met", "state": "state-1", "code": "",
		})
		n := asked.Len()
		wantQuery(t, wantPage(t, e.open(t, e.Client(), c, params{"claims": essential("urn:unknown")}), callback), params{"error": "access_denied"})
		if asked.Len() != n {
			t.Error("asked although no answer would do")
		}
	})
	t.Run("errors", func(t *testing.T) {
		t.Parallel()
		e, set, _ := setup(t, func(oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
			return oauthprovider.AuthContext{ACR: "urn:unknown"}, nil
		})
		c := e.client(t)
		wantQuery(t, wantPage(t, e.open(t, e.user, c, nil), callback), params{"error": "server_error", "state": "state-1", "code": ""})
		set(func(oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
			return oauthprovider.AuthContext{}, oauthprovider.Error(403, "access_denied", "account locked")
		})
		wantQuery(t, wantPage(t, e.open(t, e.user, c, nil), callback), params{"error": "access_denied", "error_description": "account locked"})
		set(func(oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
			return oauthprovider.AuthContext{}, bare(403)
		})
		wantQuery(t, wantPage(t, e.open(t, e.user, c, nil), callback), params{"error": "server_error", "error_description": "authentication context unavailable"})
		set(func(oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
			return oauthprovider.AuthContext{}, errStore
		})
		e.user.Open(t, authorizePath(c, nil)).Want(t, 500)
	})
	t.Run("configuration", func(t *testing.T) {
		t.Parallel()
		resolve := func(context.Context, oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
			return oauthprovider.AuthContext{}, nil
		}
		wantStartError(t, nil, func(c *config) { c.AuthContext.Resolve = resolve }, "AuthContext needs both Resolve and Supported")
		wantStartError(t, nil, func(c *config) { c.AuthContext.Supported = []string{"0"} }, "AuthContext needs both Resolve and Supported")
		wantStartError(t, nil, func(c *config) { c.AuthContext.Resolve, c.AuthContext.Supported = resolve, []string{"0", ""} }, "must not list an empty acr")
		// The default is "0", which has to be in the list as well.
		e := start(t, func(c *config) { c.AuthContext.Resolve, c.AuthContext.Supported = resolve, []string{high} })
		wantQuery(t, e.open(t, e.user, e.client(t), nil), params{"error": "server_error"})
	})
	t.Run("device", func(t *testing.T) {
		t.Parallel()
		x := devices(t, func(c *config) {
			c.AuthContext.Supported = []string{"0"}
			c.AuthContext.Resolve = func(_ context.Context, in oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
				return strong(in)
			}
		}, nil)
		got := x.codes(t, x.client(t, public, forDevices), form{"scope": "openid"})
		wantOutcome(t, answer(t, x.user, x.ask(t, x.user, got), nil), got, params{"error": "server_error", "status": ""})
		if row := only[deviceauthorization.DeviceCode](t, x.env, db.Eq("userCode", got.UserCode)); row.Status != deviceauthorization.Pending {
			t.Errorf("the code is %s", row.Status)
		}
	})
}

func bare(status int) error { return &betterauth.Error{Status: status} }

// TestAuthorizationDetails refuses a parameter that some grant supports, but not this
// endpoint.
func TestAuthorizationDetails(t *testing.T) {
	t.Parallel()
	details := params{"authorization_details": `[{"type":"payment"}]`}
	types := []string{"payment"}
	e := start(t, func(c *config) {
		pushing(c)
		c.Extensions = []*oauthprovider.Extension{{Metadata: func(context.Context, oauthprovider.MetadataInput) (map[string]any, error) {
			return map[string]any{"authorization_details_types_supported": types}, nil
		}}}
	})
	c := e.client(t)
	const description = "authorization_details is not supported at the authorization endpoint"
	wantQuery(t, wantPage(t, e.open(t, e.user, c, details), callback), params{"error": "invalid_authorization_details", "error_description": description, "state": "state-1"})
	wantError(t, e.post(t, "/oauth2/par", c, pushForm(c, details)), 400, "invalid_authorization_details", description)
	e = start(t, nil)
	wantPage(t, e.open(t, e.user, e.client(t), details), callback)
}

// TestInteractionInput gives the callbacks a copy of the request each.
func TestInteractionInput(t *testing.T) {
	t.Parallel()
	const second = "https://b.example.com"
	var seen betterauthtest.Recorder[string]
	record := func(name string) func(ctx context.Context, i oauthprovider.Interaction) error {
		return func(ctx context.Context, i oauthprovider.Interaction) error {
			q := i.Query.Values()
			defer func() {
				for j := range i.Query {
					i.Query[j].Value = "changed"
				}
				i.Scopes[0] = "changed"
			}()
			return seen.Record(ctx, name+" "+strings.Join(i.Scopes, " ")+" "+url.Values{"resource": q["resource"], "custom": q["custom"], "state": q["state"]}.Encode())
		}
	}
	no := func(name string) func(ctx context.Context, i oauthprovider.Interaction) (bool, error) {
		return func(ctx context.Context, i oauthprovider.Interaction) (bool, error) {
			return false, record(name)(ctx, i)
		}
	}
	e := start(t, func(c *config) {
		anyResource(c)
		c.Resources = []oauthprovider.ResourceConfig{{Identifier: api}, {Identifier: second}}
		c.SelectAccount = oauthprovider.SelectAccount{Page: "/select", Needed: no("account")}
		c.SignUp.Next = func(ctx context.Context, i oauthprovider.Interaction) (string, error) {
			return "", record("sign-up")(ctx, i)
		}
		c.PostLogin = oauthprovider.PostLogin{Page: "/post", Needed: no("post-login"), Reference: func(ctx context.Context, i oauthprovider.Interaction) (string, error) {
			return "", record("reference")(ctx, i)
		}}
	})
	c := e.client(t)
	change := params{"scope": "openid profile", "resource": api + "|" + second, "custom": "a|b"}
	wantPage(t, e.open(t, e.user, c, change), callback)
	want := " openid profile " + url.Values{"resource": {api, second}, "custom": {"a", "b"}, "state": {"state-1"}}.Encode()
	if got := seen.All(); !slices.Equal(got, []string{"account" + want, "sign-up" + want, "post-login" + want, "reference" + want}) {
		t.Errorf("seen %q", got)
	}
	// A form has the same meaning.
	seen.Reset()
	q := url.Values{}
	_, query, _ := strings.Cut(authorizePath(c, change), "?")
	for _, p := range netx.ParseQuery(query) {
		q.Add(p.Name, p.Value)
	}
	wantPage(t, target(t, e.user.Post(t, "/oauth2/authorize", q)), callback)
	if got := seen.Last(t); got != "reference"+want {
		t.Errorf("seen %q", got)
	}
	for _, name := range []string{"state", "scope", "nonce", "response_type", "client_id", "redirect_uri"} {
		twice := url.Values{}
		for k, v := range q {
			twice[k] = v
		}
		twice[name] = []string{"again", q.Get(name)}
		u := target(t, e.user.Post(t, "/oauth2/authorize", twice))
		if name == "client_id" || name == "redirect_uri" { // nobody knows where to go
			wantPage(t, u, e.BaseURL+"/error")
		} else {
			wantPage(t, u, callback)
		}
		wantQuery(t, u, params{"error": "invalid_request", "error_description": name + " must not appear more than once"})
	}
}
