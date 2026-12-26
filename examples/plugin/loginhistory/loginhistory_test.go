package loginhistory_test

import (
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/examples/plugin/loginhistory"
)

func newServer(t *testing.T, p *loginhistory.Plugin) *betterauthtest.Instance {
	return betterauthtest.New(t, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, p)
		c.User.DeleteUser.Enabled = true
	})
}

func list(t *testing.T, c *betterauthtest.Client, path string) []loginhistory.Entry {
	t.Helper()
	return c.Get(t, path).Want(t, 200).Decode[loginhistory.ListResult](t).Entries
}

func TestList(t *testing.T) {
	t.Parallel()
	srv := newServer(t, loginhistory.New(loginhistory.Config{Keep: 3}))
	browser := srv.Client()
	browser.SetHeader("User-Agent", "first")
	for range 4 {
		browser.SignIn(t, betterauthtest.TestUser().Email, betterauthtest.TestUser().Password)
		browser.SetHeader("User-Agent", "later")
	}
	entries := list(t, browser, "/login-history/list")
	if len(entries) != 3 {
		t.Fatalf("%d entries, want the 3 that are kept", len(entries))
	}
	for _, e := range entries {
		if e.UserAgent == nil || *e.UserAgent != "later" {
			t.Errorf("entry %+v", e)
		}
	}
	if n := len(list(t, browser, "/login-history/list?limit=1")); n != 1 {
		t.Errorf("%d entries with a limit of 1", n)
	}
	browser.Get(t, "/login-history/list?limit=0").Want(t, 400)
	srv.Client().Get(t, "/login-history/list").Want(t, 401)
}

func TestForget(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := newServer(t, loginhistory.New(loginhistory.Config{}))
		owner, other := srv.SignIn(t), srv.Client()
		other.SignUp(t, betterauthtest.Credentials{Name: "Eve", Email: "eve@example.com", Password: "password-1234"})
		id := map[string]any{"id": list(t, owner, "/login-history/list")[0].ID}

		owner.Post(t, "/login-history/forget", id).WantError(t, 400, loginhistory.ErrTooRecent)
		time.Sleep(25 * time.Hour)
		other.Post(t, "/login-history/forget", id).Want(t, 403)
		owner.Post(t, "/login-history/forget", id).Want(t, 200)
		owner.Post(t, "/login-history/forget", id).Want(t, 404)
	})
}

func TestDeletedUser(t *testing.T) {
	t.Parallel()
	srv := newServer(t, loginhistory.New(loginhistory.Config{}))
	browser := srv.SignIn(t)
	browser.Post(t, "/delete-user", map[string]any{"password": betterauthtest.TestUser().Password}).Want(t, 200)
	if n, err := srv.DB().Count[loginhistory.Entry](t.Context()); n != 0 || err != nil {
		t.Errorf("%d entries are left, %v", n, err)
	}
}

// The endpoints can be called from Go as well.
func TestCall(t *testing.T) {
	t.Parallel()
	p := loginhistory.New(loginhistory.Config{})
	srv := newServer(t, p)
	browser := srv.SignIn(t)
	res, err := p.API.List.Call(t.Context(), loginhistory.ListInput{Limit: 5}, betterauth.WithHeader(browser.Header()))
	if err != nil || len(res.Entries) == 0 {
		t.Errorf("Call = %+v, %v", res, err)
	}
	if found, ok := srv.Auth.Plugin[*loginhistory.Plugin](); !ok || found != p {
		t.Error("the plugin cannot be looked up")
	}
}
