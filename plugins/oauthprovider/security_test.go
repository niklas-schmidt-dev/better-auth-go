package oauthprovider_test

import (
	"context"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// TestPromptWhitespace covers values with white space that is no separator. The
// request is accepted, so the client must get the new sign-in it relies on.
func TestPromptWhitespace(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	for prompt, want := range map[string]string{
		"login\t": "/login", "\u00a0login": "/login", "consent\n": "/consent", "consent login\r": "/login",
	} {
		u := wantPage(t, e.open(t, e.user, c, params{"prompt": prompt}), want)
		if want != "/login" {
			continue
		}
		// The sign-in satisfies it, so the user is not asked again and again.
		b := e.Client()
		r := b.Post(t, "/sign-in/email", map[string]any{
			"email": betterauthtest.TestUser().Email, "password": betterauthtest.TestUser().Password, "oauth_query": u.RawQuery,
		}).Want(t, http.StatusOK)
		if page(target(t, r)) == "/login" {
			t.Errorf("%q: asked to sign in again", prompt)
		}
	}
	if u := e.open(t, e.Client(), c, params{"prompt": "none\t"}); u.Query().Get("error") != "login_required" {
		t.Errorf("prompt=none leads to %s", u)
	}
}

// TestLogoutOutlivesRequest covers a browser that does not wait for the answer to
// its sign-out. The session is gone, so its tokens have to go as well, and the
// clients have to learn about it.
func TestLogoutOutlivesRequest(t *testing.T) {
	t.Parallel()
	d := &tap{}
	e := start(t, nil, options{server: d.use})
	c := e.client(t)
	token := e.grant(t, c, nil).AccessToken
	ctx, hangUp := context.WithCancel(t.Context())
	defer hangUp()
	d.on(func(ctx context.Context, statement string) error {
		if statement == "update oauthAccessToken" {
			hangUp()
			return ctx.Err() // what a driver does
		}
		return nil
	})
	e.user.Post(t, "/sign-out", map[string]any{}, func(r *http.Request) { *r = *r.WithContext(ctx) }).Want(t, http.StatusOK)
	d.on(nil)
	if ctx.Err() == nil {
		t.Fatal("no token was revoked at all")
	}
	if row := only[oauthprovider.AccessToken](t, e); row.RevokedAt == nil {
		t.Error("the access token was not revoked")
	}
	if e.introspect(t, c, token)["active"] != false {
		t.Error("the access token is still active")
	}
}

// caseless compares like the default collations of MySQL and SQL Server.
type caseless struct{ db.Migrator }

type caselessOpener struct{ db.Opener }

func (o caselessOpener) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	d, err := o.Opener.Open(ctx, opts)
	if err != nil {
		return nil, err
	}
	return caseless{d.(db.Migrator)}, nil
}

func (d caseless) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	c := *q
	c.Where = slices.Clone(q.Where)
	for i := range c.Where {
		if _, ok := c.Where[i].Value.(string); ok {
			c.Where[i].Fold = true
		}
	}
	return d.Migrator.Select(ctx, &c)
}

func (caseless) Begin(context.Context) (db.Tx, error) { return nil, db.ErrNoTransactions }

// TestIdentifiersAreExact covers names in another case on a database that does
// not tell them apart. Rules of the configuration compare exactly and would not
// apply to the client or resource that was found.
func TestIdentifiersAreExact(t *testing.T) {
	t.Parallel()
	if os.Getenv("BETTERAUTH_TEST_DB") == "memory" {
		t.Skip("caseless needs a database with migrations")
	}
	e := start(t, func(c *config) {
		c.TrustedClients = []string{"Trusted-App"}
		c.GenerateClientID = func(context.Context) (string, error) { return "Trusted-App", nil }
		c.Resources = []oauthprovider.ResourceConfig{{Identifier: api + "/Public"}}
	}, options{server: func(c *betterauth.Config) { c.Database = caselessOpener{c.Database} }})
	c := e.client(t, linked(api+"/Public"))
	change := map[string]any{"redirect_uris": []string{"https://other.example.com/callback"}}
	for _, id := range []string{"Trusted-App", "trusted-app"} {
		if r := e.user.Post(t, "/oauth2/update-client", map[string]any{"client_id": id, "update": change}); r.Status == http.StatusOK {
			t.Errorf("the trusted client was changed as %s: %s", id, r.Body)
		}
	}
	if u := e.open(t, e.user, c, params{"resource": api + "/public"}); u.Query().Get("error") != "invalid_target" {
		t.Errorf("a resource in another case leads to %s", u)
	}
	if u := e.open(t, e.user, c, params{"resource": api + "/Public"}); u.Query().Get("code") == "" {
		t.Errorf("the resource itself leads to %s", u)
	}
}

// TestManyResources sends more resources than any client has. Anybody can do
// that, and the work once grew with the square of their number.
func TestManyResources(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	list := make([]string, 80_000)
	for i := range list {
		list[i] = "https://" + strconv.Itoa(i)
	}
	begin := time.Now()
	u := wantPage(t, e.open(t, e.Client(), e.client(t), params{"resource": strings.Join(list, "|")}), callback)
	if took := time.Since(begin); u.Query().Get("error") != "invalid_target" || took > 20*time.Second { // minutes with a quadratic one
		t.Errorf("sent to %s after %s", u, took)
	}
}

// TestRefusedUsers covers a user who is banned after granting offline access. The
// refresh token stays, since the ban may end, but yields nothing until then.
func TestRefusedUsers(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) { c.ReuseInterval = time.Minute }, options{plugins: []betterauth.Plugin{admin.New(admin.Config{})}})
	c, id := e.client(t), e.userID(t)
	first := e.grant(t, c, params{"scope": "openid offline_access"})
	second := decodeTokens(t, e.token(t, c, refresh(first.RefreshToken)))
	ban := func(banned bool) {
		t.Helper()
		if _, err := e.Users.Update(t.Context(), id, db.Patch{"banned": banned}); err != nil {
			t.Fatal(err)
		}
	}
	ban(true)
	for name, token := range map[string]string{"current": second.RefreshToken, "used": first.RefreshToken} {
		r := wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "the user is not allowed to sign in")
		if strings.Contains(string(r.Body), "access_token") {
			t.Errorf("%s token: %s", name, r.Body)
		}
	}
	ban(false)
	decodeTokens(t, e.token(t, c, refresh(second.RefreshToken)))
}

// TestClaimedAddress covers a user whom somebody else has registered. Clients must
// not keep access that the owner of the address has not granted.
func TestClaimedAddress(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t, needsConsent)
	id := e.userID(t)
	if _, err := e.p.API.Consent.Call(t.Context(), oauthprovider.ConsentInput{
		Accept: true, Query: ptr(e.open(t, e.user, c, params{"scope": "openid offline_access"}).RawQuery),
	}, as(e.user)); err != nil {
		t.Fatal(err)
	}
	tokens := e.grant(t, c, params{"scope": "openid offline_access"})
	u, err := e.Users.Update(t.Context(), id, db.Patch{"emailVerified": false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Users.ClaimEmail(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	if r := e.token(t, c, refresh(tokens.RefreshToken)); r.Status != http.StatusBadRequest {
		t.Errorf("the refresh token is answered with %d %s", r.Status, r.Body)
	}
	if n := count[oauthprovider.Consent](t, e) + count[oauthprovider.RefreshToken](t, e) + count[oauthprovider.AccessToken](t, e); n != 0 {
		t.Errorf("%d rows are left", n)
	}
}

// TestClientLinks covers the URIs of a client that pages show to users.
func TestClientLinks(t *testing.T) {
	t.Parallel()
	e := start(t, opened)
	names := []string{"client_uri", "logo_uri", "tos_uri", "policy_uri"}
	for uri, refused := range map[string][]string{
		"https://client.example.com/x": nil, "http://client.example.com": nil, "client.example.com": nil,
		"data:image/png;base64,iVBORw0KGgo=": {"client_uri", "tos_uri", "policy_uri"},
		"data:text/html,x":                   names, "javascript:alert(1)": names, " JavaScript:alert(1)": names, "java\nscript:alert(1)": names, "vbscript:x": names,
	} {
		for _, name := range names {
			body := object{"redirect_uris": []string{callback}, name: uri}
			r := e.register(t, nil, body)
			if slices.Contains(refused, name) {
				wantError(t, r, 400, "invalid_client_metadata", name+" cannot use a scheme that runs code")
			} else if got := r.Want(t, 201).Decode[object](t); got[name] != uri {
				t.Errorf("%s %q is returned as %v", name, uri, got[name])
			}
		}
	}

	c := e.client(t)
	if r := e.user.Post(t, "/oauth2/update-client", object{"client_id": c.ClientID, "update": object{"client_uri": "javascript:alert(1)"}}); r.Status != 400 {
		t.Errorf("an update is answered with %d %s", r.Status, r.Body)
	}
	// A row that another server has written.
	patch[oauthprovider.Client](t, e, db.Patch{"uri": "javascript:alert(1)", "icon": "https://client.example.com/logo.png"}, db.Eq("clientId", c.ClientID))
	shown := e.user.Get(t, "/oauth2/public-client?client_id="+c.ClientID).Want(t, 200).Decode[object](t)
	if shown["client_uri"] != nil || shown["logo_uri"] != "https://client.example.com/logo.png" {
		t.Errorf("shown is %v", shown)
	}
}
