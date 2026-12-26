package oauthprovider_test

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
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
	e := start(t, func(c *config) {
		c.TrustedClients = []string{"Trusted-App"}
		c.Generate.ClientID = func(context.Context) (string, error) { return "Trusted-App", nil }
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
	if took := time.Since(begin); u.Query().Get("error") != "invalid_target" || took > 5*time.Second {
		t.Errorf("sent to %s after %s", u, took)
	}
}
