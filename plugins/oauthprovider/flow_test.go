package oauthprovider_test

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/genericoauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/openapi"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// signInBody signs the test user in on the page u.
func signInBody(u *url.URL) map[string]any {
	return map[string]any{"email": betterauthtest.TestUser().Email, "password": betterauthtest.TestUser().Password, "oauth_query": u.RawQuery}
}

// result decodes the answer for a script.
func result(tb testing.TB, r reply) *url.URL {
	tb.Helper()
	res := r.Want(tb, http.StatusOK).Decode[oauthprovider.RedirectResult](tb)
	if !res.Redirect || r.Header.Get("Location") != "" {
		tb.Errorf("got %+v with %v", res, r.Header)
	}
	u, err := url.Parse(res.URL)
	if err != nil {
		tb.Fatal(err)
	}
	return u
}

func TestResumeAfterSignIn(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	begin := func(t *testing.T, change ...func(in *clientInput)) (browser, *oauthprovider.ClientInfo, *url.URL) {
		b, c := e.Client(), e.client(t, change...)
		return b, c, wantPage(t, e.open(t, b, c, nil), "/login")
	}
	header := func(name, value string) betterauthtest.RequestOption {
		return func(r *http.Request) {
			r.Header.Del("Sec-Fetch-Mode")
			r.Header.Set(name, value)
		}
	}
	for name, opt := range map[string]betterauthtest.RequestOption{
		"fetch": header("Sec-Fetch-Mode", "cors"), "no Sec-Fetch-Mode": header("Accept", "*/*"),
	} {
		t.Run("script/"+name, func(t *testing.T) {
			t.Parallel()
			b, c, page := begin(t)
			u := wantPage(t, result(t, b.Post(t, "/sign-in/email", signInBody(page), opt)), callback)
			wantQuery(t, u, params{"state": "state-1", "iss": e.BaseURL})
			decodeTokens(t, e.token(t, c, exchange(u.Query().Get("code"))))
			if b.Get(t, "/get-session").Want(t, 200); !strings.Contains(string(b.Get(t, "/get-session").Body), "test@test.com") {
				t.Error("the user is not signed in")
			}
		})
	}
	for name, opt := range map[string]betterauthtest.RequestOption{
		"navigation": header("Sec-Fetch-Mode", "navigate"), "HTML": header("Accept", "text/html,application/xhtml+xml"),
	} {
		t.Run("form/"+name, func(t *testing.T) {
			t.Parallel()
			b, _, page := begin(t)
			r := b.Post(t, "/sign-in/email", signInBody(page), opt).Want(t, http.StatusFound)
			if !strings.HasPrefix(r.Location(), callback+"?code=") {
				t.Errorf("sent to %s", r.Location())
			}
		})
	}
	for name, change := range map[string]func(t *testing.T, id string){
		"deleted": func(t *testing.T, id string) {
			if _, err := e.p.API.DeleteClient.Call(t.Context(), oauthprovider.ClientIDInput{ClientID: id}, as(e.user)); err != nil {
				t.Fatal(err)
			}
		},
		"disabled": func(t *testing.T, id string) {
			patch[oauthprovider.Client](t, e, db.Patch{"disabled": true}, db.Eq("clientId", id))
		},
	} {
		t.Run("client is "+name, func(t *testing.T) {
			t.Parallel()
			b, c, page := begin(t)
			change(t, c.ClientID)
			u := wantPage(t, result(t, b.Post(t, "/sign-in/email", signInBody(page))), e.BaseURL+"/error")
			wantQuery(t, u, params{"error": map[string]string{"deleted": "invalid_client", "disabled": "client_disabled"}[name]})
		})
	}
	t.Run("sign-up", func(t *testing.T) {
		t.Parallel()
		b, _, page := begin(t)
		u := result(t, b.Post(t, "/sign-up/email", map[string]any{"name": "New", "email": "new@example.com", "password": "password-1234", "oauth_query": page.RawQuery}))
		wantPage(t, u, callback)
	})
	t.Run("through an identity provider", func(t *testing.T) {
		t.Parallel()
		b, c, page := begin(t)
		b2 := b.Clone()
		at := b2.Post(t, "/sign-in/social", map[string]any{"provider": "google", "callbackURL": "/app", "oauth_query": page.RawQuery}).Want(t, 200).Decode[map[string]any](t)["url"].(string)
		u, err := url.Parse(b2.Follow(t, at).Location())
		if err != nil {
			t.Fatal(err)
		}
		wantPage(t, u, callback)
		decodeTokens(t, e.token(t, c, exchange(u.Query().Get("code"))))
	})
	t.Run("wrong password", func(t *testing.T) {
		t.Parallel()
		b, _, page := begin(t)
		in := signInBody(page)
		in["password"] = "wrong"
		b.Post(t, "/sign-in/email", in).Want(t, 401)
	})
	for name, query := range map[string]func(u *url.URL) string{
		"changed":  func(u *url.URL) string { return strings.Replace(u.RawQuery, "state-1", "state-2", 1) },
		"unsigned": func(*url.URL) string { return "client_id=x" },
	} {
		t.Run("query is "+name, func(t *testing.T) {
			t.Parallel()
			b, _, page := begin(t)
			in := signInBody(page)
			in["oauth_query"] = query(page)
			wantError(t, b.Post(t, "/sign-in/email", in), 400, "invalid_signature", "")
			if len(b.CookieNames()) != 0 {
				t.Error("the user is signed in nevertheless")
			}
		})
	}
	t.Run("without a query", func(t *testing.T) {
		t.Parallel()
		in := signInBody(&url.URL{})
		delete(in, "oauth_query")
		if got := e.Client().Post(t, "/sign-in/email", in).Want(t, 200).Decode[map[string]any](t); got["user"] == nil {
			t.Errorf("got %v", got)
		}
	})
}

// counting is a plugin that counts the authorization requests hooks see.
type counting struct{ n int }

func (*counting) ID() string { return "counting" }
func (c *counting) Register(reg *betterauth.Registry) error {
	reg.Before(func(r *betterauth.Request) bool { return r.Path == "/oauth2/authorize" }, func(context.Context, *betterauth.Request) error {
		c.n++
		return nil
	})
	return nil
}

func TestPrompts(t *testing.T) {
	t.Parallel()
	hooks := &counting{}
	var chooses, registered bool
	registered = true
	e := start(t, func(c *config) {
		c.SignUp = oauthprovider.SignUp{Page: "/signup", Next: func(_ context.Context, i oauthprovider.Interaction) (string, error) {
			if registered || i.User == nil {
				return "", nil
			}
			return "/setup", nil
		}}
		c.SelectAccount = oauthprovider.SelectAccount{Page: "/select-account", Needed: func(context.Context, oauthprovider.Interaction) (bool, error) { return chooses, nil }}
	}, options{plugins: []betterauth.Plugin{hooks}})
	c, asks := e.client(t), e.client(t, needsConsent)
	proceed := func(t *testing.T, what string, u *url.URL) *url.URL {
		return result(t, e.user.Post(t, "/oauth2/continue", map[string]any{what: true, "oauth_query": u.RawQuery}))
	}
	consent := func(t *testing.T, b browser, u *url.URL, change map[string]any) *url.URL {
		in := map[string]any{"accept": true, "oauth_query": u.RawQuery}
		for k, v := range change {
			in[k] = v
		}
		return result(t, b.Post(t, "/oauth2/consent", in))
	}
	ofClient := func(c *oauthprovider.ClientInfo) params {
		return params{"client_id": c.ClientID, "redirect_uri": callback}
	}

	t.Run("login", func(t *testing.T) {
		wantQuery(t, wantPage(t, e.open(t, e.user, c, params{"prompt": "login"}), "/login"), ofClient(c))
	})
	t.Run("create", func(t *testing.T) {
		wantQuery(t, wantPage(t, e.open(t, e.user, c, params{"prompt": "create"}), "/signup"), ofClient(c))
	})
	t.Run("setup", func(t *testing.T) {
		registered = false
		defer func() { registered = true }()
		u := wantPage(t, e.open(t, e.user, asks, nil), "/setup")
		wantQuery(t, u, ofClient(asks))
		wantPage(t, proceed(t, "created", u), "/setup") // not done yet
		registered = true
		wantQuery(t, wantPage(t, proceed(t, "created", u), "/consent"), ofClient(asks))
	})
	t.Run("consent", func(t *testing.T) {
		c := e.client(t, needsConsent)
		change := params{"prompt": "consent", "scope": "openid profile email"}
		u := wantPage(t, e.open(t, e.user, c, change), "/consent")
		wantQuery(t, u, params{"client_id": c.ClientID, "scope": "openid profile email", "state": "state-1"})
		wantPage(t, consent(t, e.user, u, nil), callback)
		// The consent is remembered, but not for more.
		wantPage(t, e.open(t, e.user, c, params{"scope": "openid profile email"}), callback)
		wantPage(t, e.open(t, e.user, c, params{"scope": "openid email"}), callback)
		wantPage(t, e.open(t, e.user, c, params{"scope": "openid profile email offline_access"}), "/consent")
		wantPage(t, e.open(t, e.user, c, change), "/consent")
	})
	t.Run("consent to less", func(t *testing.T) {
		c := e.client(t, needsConsent)
		u := wantPage(t, e.open(t, e.user, c, params{"scope": "openid profile email"}), "/consent")
		u = wantPage(t, consent(t, e.user, u, map[string]any{"scope": "openid profile"}), callback)
		if got := decodeTokens(t, e.token(t, c, exchange(u.Query().Get("code")))); got.Scope != "openid profile" {
			t.Errorf("scope is %q", got.Scope)
		}
	})
	t.Run("select_account", func(t *testing.T) {
		u := wantPage(t, e.open(t, e.user, c, params{"prompt": "select_account"}), "/select-account")
		wantQuery(t, u, ofClient(c))
		before := hooks.n
		wantPage(t, proceed(t, "selected", u), callback)
		if hooks.n != before+1 {
			t.Errorf("the hooks saw %d requests", hooks.n-before)
		}
	})
	t.Run("select_account consent", func(t *testing.T) {
		u := wantPage(t, e.open(t, e.user, c, params{"prompt": "select_account consent"}), "/select-account")
		u = wantPage(t, proceed(t, "selected", u), "/consent")
		wantQuery(t, u, params{"prompt": "consent"})
		wantPage(t, consent(t, e.user, u, nil), callback)
	})
	t.Run("account has to be chosen", func(t *testing.T) {
		chooses = true
		defer func() { chooses = false }()
		u := wantPage(t, e.open(t, e.user, c, nil), "/select-account")
		wantPage(t, proceed(t, "selected", u), callback)
		u = wantPage(t, e.open(t, e.user, c, params{"prompt": "none"}), callback)
		wantQuery(t, u, params{"error": "account_selection_required", "state": "state-1", "iss": e.BaseURL})
	})
	t.Run("login consent", func(t *testing.T) {
		b := e.SignIn(t)
		u := wantPage(t, e.open(t, b, c, params{"prompt": "login consent"}), "/login")
		u = wantPage(t, result(t, b.Post(t, "/sign-in/email", signInBody(u))), "/consent")
		wantQuery(t, u, params{"prompt": "consent"})
		wantPage(t, consent(t, b, u, nil), callback)
	})
	t.Run("consent instead of login", func(t *testing.T) {
		b := e.SignIn(t)
		time.Sleep(2 * time.Millisecond) // a session of the same millisecond counts as new
		u := wantPage(t, e.open(t, b, c, params{"prompt": "login consent"}), "/login")
		// The session is that of before.
		wantQuery(t, wantPage(t, consent(t, b, u, nil), "/login"), params{"code": ""})
	})
	t.Run("continue needs something", func(t *testing.T) {
		u := wantPage(t, e.open(t, e.user, c, params{"prompt": "select_account"}), "/select-account")
		wantError(t, e.user.Post(t, "/oauth2/continue", map[string]any{"oauth_query": u.RawQuery}), 400, "invalid_request", "Missing parameters")
		wantError(t, e.user.Post(t, "/oauth2/continue", map[string]any{"selected": true}), 400, "invalid_request", "missing oauth query")
		wantError(t, e.user.Post(t, "/oauth2/consent", map[string]any{"accept": true}), 400, "invalid_request", "missing oauth query")
		e.Client().Post(t, "/oauth2/continue", map[string]any{"selected": true, "oauth_query": u.RawQuery}).Want(t, 401)
	})
}

// needing is an error of a PostLogin function.
var errNeedsOrganization = oauthprovider.Error(400, "set_organization", "must set organization for these scopes")

// withOrganizations lets users of some scopes act for an organization. With
// once they are only asked while none is active.
func withOrganizations(t *testing.T, once bool) (*env, *organization.Plugin, func(slug string) string) {
	t.Helper()
	org := organization.New(organization.Config{})
	needed := func(i oauthprovider.Interaction) bool { return slices.Contains(i.Scopes, "org:read") }
	e := start(t, func(c *config) {
		withScopes("org:read")(c)
		c.PostLogin = oauthprovider.PostLogin{
			Page: "/select-organization",
			Needed: func(_ context.Context, i oauthprovider.Interaction) (bool, error) {
				if once {
					return needed(i) && organization.ActiveOrganizationID(i.Session) == "", nil
				}
				return needed(i) && !i.Continued, nil
			},
			Reference: func(_ context.Context, i oauthprovider.Interaction) (string, error) {
				if !needed(i) {
					return "", nil
				}
				id := organization.ActiveOrganizationID(i.Session)
				if id == "" {
					return "", errNeedsOrganization
				}
				return id, nil
			},
		}
		c.AccessTokenClaims = func(_ context.Context, in oauthprovider.ClaimsInput) (map[string]any, error) {
			return map[string]any{"org": in.ReferenceID}, nil
		}
	}, options{plugins: []betterauth.Plugin{org}})
	create := func(slug string) string {
		o, err := org.API.Create.Call(t.Context(), organization.CreateInput{Name: slug, Slug: slug, UserID: e.userID(t)})
		if err != nil {
			t.Fatal(err)
		}
		return o.ID
	}
	return e, org, create
}

func TestPostLogin(t *testing.T) {
	t.Parallel()
	e, _, create := withOrganizations(t, false)
	first, second := create("first"), create("second")
	change := params{"scope": "openid org:read"}
	activate := func(t *testing.T, b browser, id any, u *url.URL) reply {
		in := map[string]any{"organizationId": id}
		if u != nil {
			in["oauth_query"] = u.RawQuery
		}
		return b.Post(t, "/organization/set-active", in).Want(t, 200)
	}
	proceed := func(t *testing.T, b browser, u *url.URL) *url.URL {
		return result(t, b.Post(t, "/oauth2/continue", map[string]any{"postLogin": true, "oauth_query": u.RawQuery}))
	}
	consent := func(t *testing.T, b browser, u *url.URL) *url.URL {
		return result(t, b.Post(t, "/oauth2/consent", map[string]any{"accept": true, "oauth_query": u.RawQuery}))
	}

	t.Run("select and consent", func(t *testing.T) {
		t.Parallel()
		b, c := e.SignIn(t), e.client(t, needsConsent)
		u := wantPage(t, e.open(t, b, c, change), "/select-organization")
		wantQuery(t, u, params{"client_id": c.ClientID, "scope": "openid org:read", "state": "state-1"})
		activate(t, b, first, nil)
		u = wantPage(t, proceed(t, b, u), "/consent")
		if u.Query().Get("ba_pl") == "" {
			t.Error("the query does not say that the step is done")
		}
		u = wantPage(t, consent(t, b, u), callback)
		tokens := decodeTokens(t, e.token(t, c, exchange(u.Query().Get("code"))))
		if in := e.introspect(t, c, tokens.AccessToken); in["org"] != first {
			t.Errorf("introspection is %v", in)
		}
		if got := only[oauthprovider.Consent](t, e, db.Eq("clientId", c.ClientID)); got.ReferenceID == nil || *got.ReferenceID != first {
			t.Errorf("consent is %+v", got)
		}
		// The next request starts over, and the consent was for the first one.
		u = wantPage(t, e.open(t, b, c, change), "/select-organization")
		wantPage(t, proceed(t, b, u), callback)
		activate(t, b, second, nil)
		wantPage(t, proceed(t, b, u), "/consent")
		if n := count[oauthprovider.Consent](t, e, db.Eq("clientId", c.ClientID)); n != 1 {
			t.Errorf("%d consents", n)
		}
	})
	t.Run("without a selection", func(t *testing.T) {
		t.Parallel()
		b, c := e.SignIn(t), e.client(t, needsConsent)
		u := wantPage(t, e.open(t, b, c, change), "/select-organization")
		wantError(t, b.Post(t, "/oauth2/continue", map[string]any{"postLogin": true, "oauth_query": u.RawQuery}), 400, "set_organization", "")
	})
	// Setting the organization refreshes the session, which continues the flow
	// like a sign-in.
	t.Run("selection resumes", func(t *testing.T) {
		t.Parallel()
		e, _, create := withOrganizations(t, true)
		id := create("first")
		b, c := e.SignIn(t), e.client(t, needsConsent)
		u := wantPage(t, e.open(t, b, c, change), "/select-organization")
		u = wantPage(t, result(t, activate(t, b, id, u)), "/consent")
		wantQuery(t, u, params{"client_id": c.ClientID, "scope": "openid org:read", "state": "state-1"})
		wantPage(t, consent(t, b, u), callback)
		// Another session has not selected one.
		wantPage(t, e.open(t, e.SignIn(t), c, change), "/select-organization")
	})
	t.Run("consent cannot skip the step", func(t *testing.T) {
		t.Parallel()
		b, c := e.SignIn(t), e.client(t, needsConsent)
		activate(t, b, first, nil)
		u := wantPage(t, e.open(t, b, c, change), "/select-organization")
		wantQuery(t, wantPage(t, consent(t, b, u), "/select-organization"), params{"code": ""})
	})
	t.Run("mark of another session", func(t *testing.T) {
		t.Parallel()
		a, b, c := e.SignIn(t), e.SignIn(t), e.client(t, needsConsent)
		activate(t, a, first, nil)
		activate(t, b, first, nil)
		u := wantPage(t, proceed(t, a, wantPage(t, e.open(t, a, c, change), "/select-organization")), "/consent")
		wantQuery(t, wantPage(t, consent(t, b, u), "/select-organization"), params{"code": ""})
	})
	t.Run("without interaction", func(t *testing.T) {
		t.Parallel()
		b, c := e.SignIn(t), e.client(t)
		u := wantPage(t, e.open(t, b, c, params{"scope": "openid org:read", "prompt": "none"}), callback)
		wantQuery(t, u, params{"error": "interaction_required", "state": "state-1", "iss": e.BaseURL})
	})
	t.Run("not needed", func(t *testing.T) {
		t.Parallel()
		wantPage(t, e.open(t, e.SignIn(t), e.client(t), nil), callback)
	})
}

// TestPostLoginChecksState has an application that asks its session whether the
// step is done, as it should.
func TestPostLoginChecksState(t *testing.T) {
	t.Parallel()
	done := false
	e := start(t, func(c *config) {
		c.PostLogin = oauthprovider.PostLogin{Page: "/step", Needed: func(context.Context, oauthprovider.Interaction) (bool, error) { return !done, nil }}
	})
	c := e.client(t)
	u := wantPage(t, e.open(t, e.user, c, nil), "/step")
	proceed := func() *url.URL {
		return result(t, e.user.Post(t, "/oauth2/continue", map[string]any{"postLogin": true, "oauth_query": u.RawQuery}))
	}
	wantQuery(t, wantPage(t, proceed(), "/step"), params{"code": ""})
	done = true
	wantPage(t, proceed(), callback)
}

// TestConsentReference has consents of one user and client for several
// references.
func TestConsentReference(t *testing.T) {
	t.Parallel()
	for name, stored := range map[string]*string{"NULL": nil, "empty": ptr("")} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, func(c *config) {
				c.PostLogin.Reference = func(context.Context, oauthprovider.Interaction) (string, error) { return "", nil }
			}, options{server: func(c *betterauth.Config) { c.Advanced.DefaultFindLimit = 2 }})
			c, userID := e.client(t, needsConsent), e.userID(t)
			created := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
			add := func(reference *string) {
				err := e.DB().Insert(t.Context(), &oauthprovider.Consent{ClientID: c.ClientID, UserID: &userID, ReferenceID: reference, Scopes: []string{"openid"}, CreatedAt: created, UpdatedAt: created})
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, reference := range []string{"org-1", "org-2", "org-3"} {
				add(&reference)
			}
			u := wantPage(t, e.open(t, e.user, c, nil), "/consent")
			add(stored)
			wantPage(t, e.open(t, e.user, c, nil), callback)
			wantPage(t, result(t, e.user.Post(t, "/oauth2/consent", map[string]any{"accept": true, "oauth_query": u.RawQuery})), callback)
			if n := count[oauthprovider.Consent](t, e); n != 4 {
				t.Errorf("%d consents", n)
			}
			for _, reference := range []string{"org-1", "org-2", "org-3"} {
				if got := only[oauthprovider.Consent](t, e, db.Eq("referenceId", reference)); !got.UpdatedAt.Equal(created) {
					t.Errorf("the consent for %s was changed", reference)
				}
			}
		})
	}
}

// TestConsentTrust changes the server or the client while the user looks at the
// consent page. The refusal goes only where a code would go.
func TestConsentTrust(t *testing.T) {
	t.Parallel()
	const private = "http://rp.internal.example.com/callback"
	allowHTTP, accept := true, true
	e := start(t, func(c *config) {
		c.AllowHTTPRedirect = func(_ context.Context, u *netURL) (bool, error) {
			return allowHTTP && u.Hostname == "rp.internal.example.com", nil
		}
		c.CheckRedirect = func(_ context.Context, r oauthprovider.RedirectCheck) (bool, error) { return accept && r.Matches, nil }
	})
	page := e.BaseURL + "/error"
	for _, tc := range []struct {
		name   string
		uri    string
		change func(id string)
		page   string
	}{
		{"unchanged", callback, func(string) {}, callback},
		{"http that is allowed", private, func(string) {}, private},
		{"http is no longer allowed", private, func(string) { allowHTTP = false }, page},
		{"check refuses", callback, func(string) { accept = false }, page},
		{"client disabled", callback, func(id string) {
			patch[oauthprovider.Client](t, e, db.Patch{"disabled": true}, db.Eq("clientId", id))
		}, page},
		{"URI removed", callback, func(id string) {
			patch[oauthprovider.Client](t, e, db.Patch{"redirectUris": []string{"https://rp.example.com/other"}}, db.Eq("clientId", id))
		}, page},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allowHTTP, accept = true, true
			c := e.client(t, needsConsent, func(in *clientInput) {
				in.RedirectURIs, in.ApplicationType = []string{tc.uri}, ptr(oauthprovider.ApplicationNative)
			})
			u := wantPage(t, e.open(t, e.user, c, params{"redirect_uri": tc.uri}), "/consent")
			tc.change(c.ClientID)
			u = wantPage(t, target(t, e.user.Post(t, "/oauth2/consent", map[string]any{"accept": false, "oauth_query": u.RawQuery})), tc.page)
			wantQuery(t, u, params{"error": "access_denied", "error_description": "User denied access"})
		})
	}
}

func TestConfigErrors(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change  func(c *config)
		problem string // "" for none
	}{
		"defaults":                    {func(*config) {}, ""},
		"no login page":               {func(c *config) { c.LoginPage = "" }, "LoginPage and ConsentPage are required"},
		"no consent page":             {func(c *config) { c.ConsentPage = "" }, "LoginPage and ConsentPage are required"},
		"short pairwise secret":       {func(c *config) { c.PairwiseSecret = "short" }, "at least 32 characters"},
		"pairwise secret":             {func(c *config) { c.PairwiseSecret = pairwiseSecret }, ""},
		"registration scopes":         {func(c *config) { c.Registration.Scopes = []string{"other"} }, `scope "other" is not in Scopes`},
		"advertised scopes":           {func(c *config) { c.Advertised.Scopes = []string{"other"} }, `scope "other" is not in Scopes`},
		"no openid":                   {func(c *config) { c.Scopes, c.RequireOpenID = []string{"read"}, true }, "RequireOpenID"},
		"refresh_token alone":         {func(c *config) { c.GrantTypes = []string{oauth.GrantRefreshToken} }, "refresh_token needs authorization_code"},
		"hash for opaque tokens":      {func(c *config) { c.OpaqueTokens, c.ClientSecretStorage = true, secret.Hashed }, "must not hash"},
		"own hash for opaque tokens":  {func(c *config) { c.OpaqueTokens, c.ClientSecretStorage = true, secret.HashedBy(fails) }, "must not hash"},
		"encryption without them":     {func(c *config) { c.ClientSecretStorage = secret.Encrypted }, "only encrypt with OpaqueTokens"},
		"own encryption without them": {func(c *config) { c.ClientSecretStorage = secret.EncryptedBy(fails, fails) }, "only encrypt with OpaqueTokens"},
		"half a refresh format":       {func(c *config) { c.RefreshFormat = &oauthprovider.RefreshFormat{} }, "needs Encode and Decode"},
		"post-login without a page": {func(c *config) {
			c.PostLogin.Needed = func(context.Context, oauthprovider.Interaction) (bool, error) { return true, nil }
		}, "PostLogin.Needed needs PostLogin.Page"},
		"unknown application type":      {func(c *config) { c.Registration.ApplicationType = "other" }, "must be web, native or infer"},
		"unknown registration resource": {func(c *config) { c.Registration.Resources = []string{api} }, "is not in Resources"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantStartError(t, nil, tc.change, tc.problem)
		})
	}
	t.Run("no jwt plugin", func(t *testing.T) {
		t.Parallel()
		c := config{LoginPage: "/login", ConsentPage: "/consent"}
		_, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{oauthprovider.New(c)}})
		if err == nil || !strings.Contains(err.Error(), "the jwt plugin is required, or set OpaqueTokens") {
			t.Errorf("error %v", err)
		}
		start(t, func(c *config) { c.OpaqueTokens = true }, options{noUser: true})
	})
	t.Run("sessions outside of the database", func(t *testing.T) {
		t.Parallel()
		wantStartError(t, func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() }, nil, "Session.StoreInDatabase is required")
		wantStartError(t, func(c *betterauth.Config) { c.SecondaryStorage, c.Session.StoreInDatabase = db.NewMemoryKV(), true }, nil, "")
	})
	t.Run("base URL of the request", func(t *testing.T) {
		t.Parallel()
		wantStartError(t, func(c *betterauth.Config) { c.BaseURL = "" }, nil, "")
	})
}

func fails(context.Context, string) (string, error) { return "", errStore }

func TestOpenAPI(t *testing.T) {
	t.Parallel()
	docs := openapi.New(openapi.Config{})
	e := start(t, nil, options{noUser: true, plugins: []betterauth.Plugin{docs}})
	r := e.app.Get(t, "/open-api/generate-schema").Want(t, 200)
	var doc struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Content map[string]struct {
					Schema map[string]any `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(r.Body, &doc); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/oauth2/consent", "/oauth2/continue"} {
		schema := doc.Paths[path]["post"].Responses["200"].Content["application/json"].Schema
		b, _ := json.Marshal(schema, json.Deterministic(true))
		for _, part := range []string{`"redirect":{`, `"enum":[true]`, `"format":"uri-reference"`, `"required":["redirect","url"]`, `"type":"object"`} {
			if !strings.Contains(string(b), part) {
				t.Errorf("%s: schema %s has no %s", path, b, part)
			}
		}
	}
}

// TestInterop signs a user of this server in at another server, which uses the
// plugin genericoauth.
func TestInterop(t *testing.T) {
	t.Parallel()
	key := newSigner(t, "e2e-key-1")
	const app = "https://app.example.com"
	for name, tc := range map[string]struct {
		change    func(in *clientInput)
		configure func(c *genericoauth.ProviderConfig, op string)
	}{
		"endpoints": {nil, func(c *genericoauth.ProviderConfig, op string) {
			c.DiscoveryURL, c.AuthorizationURL, c.TokenURL, c.UserInfoURL = "", op+"/oauth2/authorize", op+"/oauth2/token", op+"/oauth2/userinfo"
			c.AccountSubject = func(_ context.Context, _ *oauth.Tokens, p *oauth.Profile) (string, error) {
				return p.Raw["sub"].(string), nil
			}
		}},
		"discovery": {nil, nil},
		"private_key_jwt": {func(in *clientInput) { in.AuthMethod, in.Keys = ptr("private_key_jwt"), published(t, key) }, func(c *genericoauth.ProviderConfig, _ string) {
			c.ClientSecret = ""
			c.Auth = must(oauth.SignedAssertion(key.key, oauth.AssertionOptions{}))
		}},
		"private_key_jwt with jwks_uri": {func(in *clientInput) {
			in.AuthMethod, in.KeysURI = ptr("private_key_jwt"), ptr("https://trusted.example.com/jwks.json")
		}, func(c *genericoauth.ProviderConfig, _ string) {
			c.ClientSecret = ""
			c.Auth = must(oauth.SignedAssertion(key.key, oauth.AssertionOptions{}))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			op := start(t, nil, options{server: func(c *betterauth.Config) {
				c.BaseURL, c.TrustedOrigins = "https://op.example.com", []string{"https://trusted.example.com"}
			}})
			op.Network.Handle("trusted.example.com", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.MarshalWrite(w, set(t, key))
			}))
			op.signUpAnother(t, "user@op.example.com")
			c := op.client(t, func(in *clientInput) {
				in.RedirectURIs, in.AuthMethod = []string{app + "/api/auth/callback/op"}, ptr("client_secret_post")
				if tc.change != nil {
					tc.change(in)
				}
			})
			pc := genericoauth.ProviderConfig{
				ID: "op", ClientID: c.ClientID, ClientSecret: c.Secret, Scopes: []string{"openid", "profile", "email"},
				DiscoveryURL: "https://op.example.com/api/auth/.well-known/openid-configuration",
			}
			if tc.configure != nil {
				tc.configure(&pc, op.BaseURL)
			}
			network := betterauthtest.NewNetwork()
			network.Handle("op.example.com", op.Auth)
			rp := betterauthtest.New(t, func(c *betterauth.Config) {
				c.BaseURL, c.HTTPClient = app, network.Client()
				c.Plugins = append(c.Plugins, genericoauth.New(genericoauth.Config{Providers: []genericoauth.ProviderConfig{pc}}))
			})
			b := rp.Client()
			at := b.Post(t, "/sign-in/social", map[string]any{"provider": "op", "callbackURL": "/success"}).Want(t, 200).Decode[map[string]any](t)["url"].(string)

			// At the provider: sign in, which leads back.
			user := op.Client()
			u := wantPage(t, target(t, user.Open(t, at)), "/login")
			credentials := signInBody(u)
			credentials["email"], credentials["password"] = "user@op.example.com", "password-1234"
			back := wantPage(t, result(t, user.Post(t, "/sign-in/email", credentials)), app+"/api/auth/callback/op")

			done := b.Open(t, back.String())
			if to := done.Location(); !strings.HasSuffix(to, "/success") {
				t.Fatalf("sent to %q: %d %s", to, done.Status, done.Body)
			}
			s := b.Get(t, "/get-session").Decode[betterauth.SessionUser](t)
			if s.User.Email != "user@op.example.com" {
				t.Errorf("signed in as %+v", s.User)
			}
		})
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
