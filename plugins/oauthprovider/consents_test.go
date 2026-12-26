package oauthprovider_test

import (
	"cmp"
	"context"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const secondAPI = "https://second.example.com"

// consenting is a server whose consents belong to the parameter organization of the
// request, or to what the user has chosen on the consent page.
type consenting struct {
	*env
	database *tap
	choices  betterauthtest.Recorder[*oauthprovider.ConsentChoice]
}

func consents(tb testing.TB, opts ...options) *consenting {
	tb.Helper()
	x := &consenting{database: &tap{}}
	var o options
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.server == nil {
		o.server = x.database.use
	}
	x.env = start(tb, func(c *config) {
		c.Resources, c.AnyClientResource = []oauthprovider.ResourceConfig{{Identifier: api}, {Identifier: secondAPI}}, true
		c.PostLogin = oauthprovider.PostLogin{
			Page: "/post", Needed: func(context.Context, oauthprovider.Interaction) (bool, error) { return false, nil },
			Reference: func(ctx context.Context, i oauthprovider.Interaction) (string, error) {
				reference := parameter(i.Query, "organization")
				if i.Consent != nil {
					reference = cmp.Or(i.Consent.ReferenceID, reference)
				}
				if reference == "not_mine" {
					return "", oauthprovider.Error(403, "access_denied", "not a member")
				}
				return reference, x.choices.Record(ctx, i.Consent)
			},
		}
	}, o)
	return x
}

func (x *consenting) client(tb testing.TB) *oauthprovider.ClientInfo {
	tb.Helper()
	return x.env.client(tb, needsConsent)
}

// page opens the consent page.
func (x *consenting) page(tb testing.TB, c *oauthprovider.ClientInfo, scope string, change params) *url.URL {
	tb.Helper()
	all := params{"scope": scope}
	for k, v := range change {
		all[k] = v
	}
	return wantPage(tb, x.open(tb, x.user, c, all), "/consent")
}

func (x *consenting) accept(tb testing.TB, u *url.URL, change object) string {
	tb.Helper()
	code := wantPage(tb, answer(tb, x.user, u, change), callback).Query().Get("code")
	if code == "" {
		tb.Fatal("no code")
	}
	return code
}

func (x *consenting) of(tb testing.TB, c *oauthprovider.ClientInfo, reference string) *oauthprovider.Consent {
	tb.Helper()
	rows := x.rows(tb, c)
	rows = slices.DeleteFunc(rows, func(c oauthprovider.Consent) bool { return text(c.ReferenceID) != reference })
	if len(rows) != 1 {
		tb.Fatalf("%d rows for %q: %+v", len(rows), reference, rows)
	}
	return &rows[0]
}

func (x *consenting) rows(tb testing.TB, c *oauthprovider.ClientInfo) []oauthprovider.Consent {
	tb.Helper()
	rows, err := x.DB().Find[oauthprovider.Consent](tb.Context(), db.Eq("clientId", c.ClientID), db.NoLimit())
	if err != nil {
		tb.Fatal(err)
	}
	return rows
}

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// store adds a row. The second of the minute orders the rows of a client.
func (x *consenting) store(tb testing.TB, c *oauthprovider.ClientInfo, second int, reference *string, scopes ...string) *oauthprovider.Consent {
	tb.Helper()
	at := time.Date(2020, 1, 1, 0, 0, second, 0, time.UTC)
	row := &oauthprovider.Consent{ClientID: c.ClientID, UserID: ptr(x.userID(tb)), ReferenceID: reference, Scopes: scopes, CreatedAt: at, UpdatedAt: at}
	if err := x.DB().Insert(tb.Context(), row); err != nil {
		tb.Fatal(err)
	}
	return row
}

func (x *consenting) update(tb testing.TB, id string, scopes ...string) reply {
	tb.Helper()
	return x.user.Post(tb, "/oauth2/update-consent", object{"id": id, "update": object{"scopes": scopes}})
}

func wantScopes(tb testing.TB, got []string, want ...string) {
	tb.Helper()
	if !same(got, want) {
		tb.Errorf("scopes are %q, want %q", got, want)
	}
}

func TestConsentGrows(t *testing.T) {
	t.Parallel()
	x := consents(t)
	t.Run("narrower request", func(t *testing.T) {
		t.Parallel()
		c := x.client(t)
		wide := x.accept(t, x.page(t, c, "openid offline_access", nil), nil)
		narrow := x.accept(t, x.page(t, c, "openid", params{"prompt": "consent"}), nil)
		wantScopes(t, x.of(t, c, "").Scopes, "openid", "offline_access")
		if tokens := decodeTokens(t, x.token(t, c, exchange(wide))); tokens.RefreshToken == "" {
			t.Errorf("got %+v", tokens)
		}
		if tokens := decodeTokens(t, x.token(t, c, exchange(narrow))); tokens.Scope != "openid" {
			t.Errorf("got %+v", tokens)
		}
		wantPage(t, x.open(t, x.user, c, params{"scope": "openid offline_access"}), callback)
	})
	t.Run("declined scope", func(t *testing.T) {
		t.Parallel()
		c := x.client(t)
		x.accept(t, x.page(t, c, "openid profile email", nil), nil)
		x.accept(t, x.page(t, c, "openid profile", params{"prompt": "consent"}), object{"scope": " openid "})
		wantScopes(t, x.of(t, c, "").Scopes, "openid", "email") // nobody has asked about email
		x.page(t, c, "openid profile", nil)
	})
	t.Run("empty scopes", func(t *testing.T) {
		t.Parallel()
		c := x.client(t)
		u := x.page(t, c, " openid  profile ", nil)
		x.accept(t, u, object{"scope": "openid  profile "})
		wantScopes(t, x.of(t, c, "").Scopes, "openid", "profile")
		c = x.client(t)
		code := x.accept(t, x.page(t, c, "openid", params{"nonce": "x"}), object{"scope": ""})
		if got := x.of(t, c, "").Scopes; len(got) != 0 {
			t.Errorf("scopes are %q", got)
		}
		if tokens := decodeTokens(t, x.token(t, c, exchange(code))); tokens.Scope != "" || tokens.IDToken != "" {
			t.Errorf("got %+v", tokens)
		}
	})
	t.Run("resources and claims", func(t *testing.T) {
		t.Parallel()
		c := x.client(t)
		x.accept(t, x.page(t, c, "openid", params{"resource": api, "claims": `{"userinfo":{"email":null}}`}), nil)
		x.accept(t, x.page(t, c, "openid", params{"resource": secondAPI, "claims": `{"userinfo":{"name":null}}`}), nil)
		if got := x.of(t, c, ""); !slices.Equal(got.Resources, []string{api, secondAPI}) || !slices.Equal(got.UserInfo, []string{"email", "name"}) {
			t.Errorf("stored %+v", got)
		}
		both := params{"prompt": "consent", "claims": `{"userinfo":{"email":null,"name":null}}`}
		x.accept(t, x.page(t, c, "openid", both), object{"claims": `{"userinfo":{"name":null}}`})
		if got := x.of(t, c, ""); !slices.Equal(got.Resources, []string{api, secondAPI}) || !slices.Equal(got.UserInfo, []string{"name"}) {
			t.Errorf("stored %+v", got)
		}
	})
	t.Run("references", func(t *testing.T) {
		t.Parallel()
		c := x.client(t)
		x.accept(t, x.page(t, c, "openid offline_access", params{"organization": "a"}), nil)
		x.accept(t, x.page(t, c, "openid profile", params{"organization": "b"}), object{"scope": "openid"})
		wantScopes(t, x.of(t, c, "a").Scopes, "openid", "offline_access")
		wantScopes(t, x.of(t, c, "b").Scopes, "openid")
		if len(x.rows(t, c)) != 2 {
			t.Errorf("rows are %+v", x.rows(t, c))
		}
	})
	t.Run("narrowed by the user", func(t *testing.T) {
		t.Parallel()
		c := x.client(t)
		tokens := decodeTokens(t, x.token(t, c, exchange(x.accept(t, x.page(t, c, "openid offline_access", params{"resource": api}), nil))))
		got := x.update(t, x.of(t, c, "").ID, "openid").Want(t, 200).Decode[oauthprovider.Consent](t)
		wantScopes(t, got.Scopes, "openid")
		if row := x.of(t, c, ""); !slices.Equal(row.Scopes, []string{"openid"}) || !slices.Equal(row.Resources, []string{api}) {
			t.Errorf("stored %+v", row)
		}
		decodeTokens(t, x.token(t, c, refresh(tokens.RefreshToken)))
		x.page(t, c, "openid offline_access", nil)
	})
}

// TestConsentDeletion ends what the user has agreed to for one reference.
func TestConsentDeletion(t *testing.T) {
	t.Parallel()
	x := consents(t)
	c := x.client(t)
	given := map[string]*tokens{}
	for _, organization := range []string{"a", "b"} {
		u := x.page(t, c, "openid offline_access", params{"organization": organization})
		given[organization] = decodeTokens(t, x.token(t, c, exchange(x.accept(t, u, nil))))
	}
	x.user.Post(t, "/oauth2/delete-consent", object{"id": x.of(t, c, "a").ID}).Want(t, 200)
	if rows := x.rows(t, c); len(rows) != 1 || text(rows[0].ReferenceID) != "b" {
		t.Errorf("consents are %+v", rows)
	}
	access, refreshed := only[oauthprovider.AccessToken](t, x.env), only[oauthprovider.RefreshToken](t, x.env)
	if text(access.ReferenceID) != "b" || text(refreshed.ReferenceID) != "b" {
		t.Errorf("left are %+v and %+v", access, refreshed)
	}
	wantError(t, x.token(t, c, refresh(given["a"].RefreshToken)), 400, "invalid_grant", "")
	decodeTokens(t, x.token(t, c, refresh(given["b"].RefreshToken)))
}

// TestChosenReference chooses on the consent page what the consent is for.
func TestChosenReference(t *testing.T) {
	t.Parallel()
	x := consents(t)
	reference := func(t *testing.T, c *oauthprovider.ClientInfo, code string) any {
		return x.introspect(t, c, decodeTokens(t, x.token(t, c, exchange(code))).AccessToken)["reference_id"]
	}
	c := x.client(t)
	code := x.accept(t, x.page(t, c, "openid", params{"organization": "a"}), nil)
	if got := reference(t, c, code); got != "a" {
		t.Errorf("reference is %v", got)
	}
	wantPage(t, x.open(t, x.user, c, params{"organization": "a"}), callback)

	u := x.page(t, c, "openid", params{"organization": "b"})
	x.choices.Reset()
	if got := reference(t, c, x.accept(t, u, object{"reference_id": "c"})); got != "c" {
		t.Errorf("reference is %v", got)
	}
	// It is asked once. A second answer could be another one.
	if got := x.choices.All(); len(got) != 1 || got[0] == nil || got[0].ReferenceID != "c" {
		t.Errorf("choices are %+v", got)
	}
	x.of(t, c, "c")
	x.page(t, c, "openid", params{"organization": "b"})

	wantError(t, x.user.Post(t, "/oauth2/consent", object{"accept": true, "reference_id": "not_mine", "oauth_query": u.RawQuery}), 403, "access_denied", "not a member")
	if n := len(x.rows(t, c)); n != 2 {
		t.Errorf("%d consents", n)
	}
	x.user.Post(t, "/oauth2/consent", object{"accept": true, "reference_id": "", "oauth_query": u.RawQuery}).Want(t, 400)
	// For a denial it does not matter.
	wantQuery(t, answer(t, x.user, u, object{"accept": false, "reference_id": "not_mine"}), params{"error": "access_denied"})

	none := x.client(t)
	x.accept(t, x.page(t, none, "openid", nil), nil)
	if row := x.of(t, none, ""); row.ReferenceID != nil {
		t.Errorf("stored %+v", row)
	}

	e := start(t, nil)
	c = e.client(t, needsConsent)
	u = wantPage(t, e.open(t, e.user, c, nil), "/consent")
	wantError(t, e.user.Post(t, "/oauth2/consent", object{"accept": true, "reference_id": "a", "oauth_query": u.RawQuery}), 400,
		"invalid_request", "reference_id requires postLogin.consentReferenceId")
	wantQuery(t, answer(t, e.user, u, object{"accept": false, "reference_id": "a"}), params{"error": "access_denied"})
}

// TestConsentRaces lets another request happen in the middle of an approval.
func TestConsentRaces(t *testing.T) {
	t.Parallel()
	type answered = chan string
	approve := func(t *testing.T, x *consenting, u *url.URL, change object) answered {
		done := make(answered, 1)
		go func() { done <- x.accept(t, u, change) }()
		return done
	}
	// Both approvals read before one of them writes.
	together := func(t *testing.T, x *consenting, c *oauthprovider.ClientInfo) {
		a, b := x.page(t, c, "openid profile", nil), x.page(t, c, "openid email", nil)
		release := make(chan struct{})
		var reads atomic.Int32
		x.database.mu.Lock()
		x.database.done = func(statement string) {
			if statement == "select oauthConsent" && reads.Add(1) <= 2 {
				<-release
			}
		}
		x.database.mu.Unlock()
		first, second := approve(t, x, a, nil), approve(t, x, b, nil)
		synctest.Wait()
		close(release)
		<-first
		<-second
	}
	t.Run("two approvals", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			x := consents(t)
			c := x.client(t)
			x.accept(t, x.page(t, c, "openid", nil), nil)
			together(t, x, c)
			wantScopes(t, x.of(t, c, "").Scopes, "openid", "profile", "email")
		})
	})
	t.Run("two first approvals", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			x := consents(t)
			c := x.client(t)
			together(t, x, c)
			if n := len(x.rows(t, c)); n != 2 {
				t.Fatalf("%d rows", n)
			}
			// Both count, and the next approval leaves one.
			wantPage(t, x.open(t, x.user, c, params{"scope": "openid profile email"}), callback)
			x.accept(t, x.page(t, c, "openid offline_access", nil), nil)
			wantScopes(t, x.of(t, c, "").Scopes, "openid", "profile", "email", "offline_access")
		})
	})
	t.Run("declined scope in another row", func(t *testing.T) {
		t.Parallel()
		x := consents(t)
		c := x.client(t)
		x.store(t, c, 1, nil, "openid", "email")
		x.store(t, c, 2, ptr(""), "profile")
		declining, adding := x.page(t, c, "openid profile", params{"prompt": "consent"}), x.page(t, c, "openid offline_access", nil)
		// The other approval reads the row with profile, which is about to go.
		raced := false
		x.database.once("delete oauthConsent", func() { raced = true; x.accept(t, adding, nil) })
		x.accept(t, declining, object{"scope": "openid"})
		if !raced {
			t.Error("no row was removed")
		}
		wantScopes(t, x.of(t, c, "").Scopes, "openid", "email", "offline_access")
	})
	t.Run("row that was read before", func(t *testing.T) {
		t.Parallel()
		x := consents(t)
		c := x.client(t)
		x.store(t, c, 1, nil, "openid", "email")
		x.store(t, c, 2, nil, "profile")
		declining, adding := x.page(t, c, "openid profile", params{"prompt": "consent"}), x.page(t, c, "openid offline_access", nil)
		raced := false
		x.database.after("select oauthConsent", func() { raced = true; x.accept(t, declining, object{"scope": "openid"}) })
		x.accept(t, adding, nil)
		if !raced {
			t.Error("nothing was read")
		}
		wantScopes(t, x.of(t, c, "").Scopes, "openid", "email", "offline_access")
	})
	t.Run("narrowed meanwhile", func(t *testing.T) {
		t.Parallel()
		x := consents(t)
		c := x.client(t)
		older := x.store(t, c, 1, nil, "openid", "profile")
		x.store(t, c, 2, nil, "email")
		adding := x.page(t, c, "openid offline_access", params{"prompt": "consent"})
		// The row with email is gone when the user narrows the consent, who therefore
		// does not see it.
		raced := false
		x.database.once("update oauthConsent", func() { raced = true; x.update(t, older.ID, "openid").Want(t, 200) })
		x.accept(t, adding, nil)
		if !raced {
			t.Error("nothing was written")
		}
		wantScopes(t, x.of(t, c, "").Scopes, "openid", "offline_access")
	})
	t.Run("row that cannot be removed", func(t *testing.T) {
		t.Parallel()
		database := &stubborn{op: "delete"}
		x := consents(t, options{server: func(c *betterauth.Config) { c.Database = database }})
		c := x.client(t)
		x.store(t, c, 1, nil, "openid")
		x.store(t, c, 2, nil, "email")
		u := x.page(t, c, "openid profile", nil)
		wantError(t, x.user.Post(t, "/oauth2/consent", object{"accept": true, "oauth_query": u.RawQuery}), 503, "temporarily_unavailable", "consent changed while saving, try again")
		if n := database.n.Load(); n != 5 {
			t.Errorf("%d attempts", n)
		}
	})
	t.Run("always too late", func(t *testing.T) {
		t.Parallel()
		database := &stubborn{op: "update"}
		x := consents(t, options{server: func(c *betterauth.Config) { c.Database = database }})
		c := x.client(t)
		x.store(t, c, 1, nil, "openid")
		u := x.page(t, c, "openid profile", nil)
		wantError(t, x.user.Post(t, "/oauth2/consent", object{"accept": true, "oauth_query": u.RawQuery}), 503, "temporarily_unavailable", "")
		if wantScopes(t, x.of(t, c, "").Scopes, "openid"); database.unguarded.Load() || database.n.Load() != 5 {
			t.Errorf("%d writes, without a guard: %t", database.n.Load(), database.unguarded.Load())
		}
	})
}

// stubborn is a database in which one kind of statement never finds a consent.
type stubborn struct {
	tap
	op        string
	n         atomic.Int32
	unguarded atomic.Bool
}

func (s *stubborn) Open(ctx context.Context, o db.OpenOptions) (db.Driver, error) {
	d, err := s.tap.Open(ctx, o)
	return &stubbornDriver{d, s}, err
}

type stubbornDriver struct {
	db.Driver
	s *stubborn
}

func (d *stubbornDriver) Update(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	if q.Table.Key != "oauthConsent" || d.s.op != "update" {
		return d.Driver.Update(ctx, q)
	}
	d.s.n.Add(1)
	if !slices.ContainsFunc(q.Where, func(c db.Cond) bool { return c.Column != nil && c.Column.Name == "updatedAt" }) {
		d.s.unguarded.Store(true)
	}
	return &noRows{}, 0, nil
}

func (d *stubbornDriver) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	if q.Table.Key != "oauthConsent" || d.s.op != "delete" {
		return d.Driver.Delete(ctx, q)
	}
	d.s.n.Add(1)
	return &noRows{}, 0, nil
}

type noRows struct{ db.Rows }

func (*noRows) Next() bool   { return false }
func (*noRows) Err() error   { return nil }
func (*noRows) Close() error { return nil }

// TestConsentRows has a consent in several rows, as two first approvals leave it.
func TestConsentRows(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ older, newer, other *string }{
		"no reference": {nil, ptr(""), ptr("b")}, "a reference": {ptr("a"), ptr("a"), nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := consents(t)
			c := x.client(t)
			older, newer, other := x.store(t, c, 1, tc.older, "openid"), x.store(t, c, 3, tc.newer, "profile"), x.store(t, c, 2, tc.other, "email")
			got := x.user.Get(t, "/oauth2/get-consent?id="+newer.ID).Want(t, 200).Decode[oauthprovider.Consent](t)
			if got.ID != older.ID || !slices.Equal(got.Scopes, []string{"openid", "profile"}) {
				t.Errorf("got %+v", got)
			}
			all := x.user.Get(t, "/oauth2/get-consents").Want(t, 200).Decode[[]oauthprovider.Consent](t)
			if len(all) != 2 {
				t.Fatalf("got %+v", all)
			}
			for _, got := range all {
				want := map[string][]string{older.ID: {"openid", "profile"}, other.ID: {"email"}}[got.ID]
				if !slices.Equal(got.Scopes, want) {
					t.Errorf("got %+v", got)
				}
			}
			x.update(t, newer.ID, "openid", "email").Want(t, 200)
			if row := x.of(t, c, text(tc.older)); row.ID != older.ID || !slices.Equal(row.Scopes, []string{"openid", "email"}) || !row.UpdatedAt.After(older.UpdatedAt) {
				t.Errorf("stored %+v", row)
			}
			x.store(t, c, 4, tc.newer, "profile")
			x.user.Post(t, "/oauth2/delete-consent", object{"id": older.ID}).Want(t, 200)
			if rows := x.rows(t, c); len(rows) != 1 || rows[0].ID != other.ID {
				t.Errorf("rows are %+v", rows)
			}
		})
	}
	t.Run("many", func(t *testing.T) {
		t.Parallel()
		x := consents(t)
		c := x.client(t)
		for i := range 101 {
			scope := "openid"
			if i == 100 {
				scope = "profile"
			}
			x.store(t, c, i, ptr("a"), scope)
		}
		change := params{"scope": "openid profile", "organization": "a"}
		wantPage(t, x.open(t, x.user, c, change), callback)
		x.update(t, x.rows(t, c)[0].ID, "openid").Want(t, 200)
		wantScopes(t, x.of(t, c, "a").Scopes, "openid")
		wantPage(t, x.open(t, x.user, c, change), "/consent")
	})
	// MongoDB has rows without the time.
	t.Run("without a time", func(t *testing.T) {
		t.Parallel()
		if n := count[oauthprovider.Consent](t, consents(t).env, db.Eq("updatedAt", nil)); n != 0 {
			t.Errorf("%d consents", n)
		}
	})
}

// TestCodeFollowsConsent changes the consent between the approval and the exchange of
// the code.
func TestCodeFollowsConsent(t *testing.T) {
	t.Parallel()
	x := consents(t)
	request := params{"resource": api, "organization": "a", "claims": `{"userinfo":{"email":null}}`}
	setup := func(t *testing.T) (*oauthprovider.ClientInfo, string) {
		c := x.client(t)
		return c, x.accept(t, x.page(t, c, "openid profile", request), nil)
	}
	withdraw := func(t *testing.T, c *oauthprovider.ClientInfo, reference string) {
		x.user.Post(t, "/oauth2/delete-consent", object{"id": x.of(t, c, reference).ID}).Want(t, 200)
	}
	t.Run("intact", func(t *testing.T) {
		t.Parallel()
		c, code := setup(t)
		decodeTokens(t, x.token(t, c, exchange(code)))
	})
	t.Run("deleted", func(t *testing.T) {
		t.Parallel()
		c, code := setup(t)
		withdraw(t, c, "a")
		wantError(t, x.token(t, c, exchange(code)), 400, "invalid_grant", "consent revoked")
		// The user agrees to the same in another request.
		x.accept(t, x.page(t, c, "openid profile", request), nil)
		decodeTokens(t, x.token(t, c, exchange(code)))
	})
	for name, set := range map[string]db.Patch{
		"scope": {"scopes": []string{"openid"}}, "resource": {"resources": []string{}}, "claim": {"requestedUserInfoClaims": []string{}},
	} {
		t.Run("without the "+name, func(t *testing.T) {
			t.Parallel()
			c, code := setup(t)
			patch[oauthprovider.Consent](t, x.env, set, db.Eq("clientId", c.ClientID))
			wantError(t, x.token(t, c, exchange(code)), 400, "invalid_grant", "consent no longer covers this authorization")
		})
	}
	t.Run("only another reference", func(t *testing.T) {
		t.Parallel()
		c, code := setup(t)
		other := params{"organization": "b"}
		x.accept(t, x.page(t, c, "openid profile", other), nil)
		withdraw(t, c, "a")
		wantError(t, x.token(t, c, exchange(code)), 400, "invalid_grant", "consent revoked")
	})
	t.Run("not needed", func(t *testing.T) {
		t.Parallel()
		c := x.env.client(t)
		decodeTokens(t, x.token(t, c, exchange(x.code(t, c, request))))
	})
}

// TestDefaultScopes has requests without a scope.
func TestDefaultScopes(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, defaults []string) *env {
		return start(t, func(c *config) {
			c.Scopes = append(oauthprovider.DefaultScopes(), "read", "write")
			c.Registration.Scopes = defaults
		})
	}
	for name, tc := range map[string]struct {
		defaults, client []string
		scope            string // of the request
		want             string
	}{
		"registration":            {[]string{"openid", "read"}, nil, "-", "openid read"},
		"registration and client": {[]string{"openid", "read"}, []string{"read", "write"}, "-", "read"},
		"nothing in common":       {[]string{"openid", "read"}, []string{"write"}, "-", ""},
		"none":                    {[]string{}, nil, "-", ""},
		"all":                     {nil, nil, "-", allScopes + " read write"},
		"all of the client":       {nil, []string{"openid", "write"}, "-", "openid write"},
		"as requested":            {[]string{"openid", "read"}, nil, "openid write", "openid write"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := setup(t, tc.defaults)
			c := e.client(t, needsConsent, func(in *clientInput) {
				if tc.client != nil {
					in.Scope = ptr(strings.Join(tc.client, " "))
				}
			})
			u := wantPage(t, e.open(t, e.user, c, params{"scope": tc.scope}), "/consent")
			if got := u.Query().Get("scope"); got != tc.want {
				t.Errorf("scope is %q, want %q", got, tc.want)
			}
			code := wantPage(t, answer(t, e.user, u, nil), callback).Query().Get("code")
			if got := decodeTokens(t, e.token(t, c, exchange(code))); got.Scope != tc.want || (got.IDToken != "") != strings.Contains(tc.want, "openid") {
				t.Errorf("got %+v", got)
			}
		})
	}
}
