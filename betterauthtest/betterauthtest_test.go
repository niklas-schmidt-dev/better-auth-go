package betterauthtest_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

var noUser = betterauthtest.Options{DisableTestUser: true}

// testServers returns the databases whose server is known.
func testServers() []string {
	var names []string
	for _, name := range []string{"postgres", "mysql", "mssql", "mongodb"} {
		if os.Getenv("BETTERAUTH_TEST_"+strings.ToUpper(name)) != "" {
			names = append(names, name)
		}
	}
	return names
}

func TestNew(t *testing.T) {
	t.Parallel()
	databases := append(testServers(), "sqlite", "memory")
	for _, name := range databases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.Options{Database: betterauthtest.Database(name), DisableTestUser: true}.New(t)
			if got := srv.BaseURL; got != "http://localhost:3000/api/auth" {
				t.Errorf("base URL %q", got)
			}
			if got := srv.Client().Get(t, "/ok").Want(t, 200).Decode[betterauth.OKResult](t); !got.OK {
				t.Error("not ok")
			}
			u := betterauth.User{Name: "a", Email: "a@example.com"}
			if err := srv.DB().Insert(t.Context(), &u); err != nil {
				t.Fatal(err)
			}
			// Another server with the same database, but not the same schema.
			second := betterauthtest.Options{DisableTestUser: true}.New(t, func(c *betterauth.Config) {
				c.Database = srv.Config().Database
				c.User.Table.Extra = []*db.Column{{Name: "team", Kind: db.KindString, Nullable: true}}
			})
			for _, srv := range []*betterauthtest.Instance{srv, second} {
				if n, err := srv.DB().Count[betterauth.User](t.Context(), db.Eq("email", "a@example.com")); n != 1 || err != nil {
					t.Error(n, err)
				}
			}
		})
	}
	t.Run("stateless", func(t *testing.T) {
		t.Parallel()
		srv := noUser.New(t, func(c *betterauth.Config) { c.Database = nil })
		srv.Client().Get(t, "/ok").Want(t, 200)
	})
	t.Run("dynamic base URL", func(t *testing.T) {
		t.Parallel()
		srv := noUser.New(t, func(c *betterauth.Config) {
			c.BaseURL, c.DynamicBaseURL = "", &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"*.example.com", "auth.example.com"}, Protocol: "https"}
		})
		if got := srv.BaseURL; got != "https://auth.example.com/api/auth" {
			t.Errorf("base URL %q", got)
		}
		srv.Client().Get(t, "/ok").Want(t, 200)
	})
}

func TestTestUser(t *testing.T) {
	t.Parallel()
	databases := append(testServers(), "sqlite", "memory")
	users := func(t *testing.T, srv *betterauthtest.Instance) int {
		n, err := srv.DB().Count[betterauth.User](t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, name := range databases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			open := betterauthtest.Options{Database: betterauthtest.Database(name)}
			srv, other := open.New(t), open.New(t)
			c := srv.SignIn(t)
			me := c.Get(t, "/get-session").Want(t, 200).Decode[currentSession](t)
			if me.User.Email != betterauthtest.TestUser().Email || me.User.Name != betterauthtest.TestUser().Name {
				t.Errorf("%+v", me.User)
			}
			c.Clone().Get(t, "/get-session").Want(t, 200)
			c.SignUp(t, betterauthtest.Credentials{Name: "a", Email: "a@example.com", Password: "password123"})
			if users(t, srv) != 2 || users(t, other) != 1 {
				t.Error("the servers share a database")
			}
		})
	}
	t.Run("not possible", func(t *testing.T) {
		t.Parallel()
		if n := users(t, betterauthtest.New(t, func(c *betterauth.Config) { c.EmailPassword.DisableSignUp = true })); n != 0 {
			t.Errorf("%d users", n)
		}
	})
	t.Run("own hasher", func(t *testing.T) {
		t.Parallel()
		var h countingHasher
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.EmailPassword.Hasher = &h })
		srv.SignIn(t)
		if h.hashed.Load() != 1 || h.verified.Load() != 1 {
			t.Errorf("%d hashes, %d checks", h.hashed.Load(), h.verified.Load())
		}
	})
	t.Run("dynamic base URL", func(t *testing.T) {
		t.Parallel()
		betterauthtest.New(t, func(c *betterauth.Config) {
			c.BaseURL, c.DynamicBaseURL = "", &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"*.example.com"}, Protocol: "https"}
		}).SignIn(t)
	})
	t.Run("bubble", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			c := betterauthtest.New(t).SignIn(t)
			time.Sleep(8 * 24 * time.Hour)
			if r := c.Get(t, "/get-session").Want(t, 200); string(r.Body) != "null" {
				t.Errorf("the session outlived the bubble's clock: %s", r.Body)
			}
		})
	})
}

func TestCleanup(t *testing.T) {
	t.Parallel()
	databases := append(testServers(), "sqlite")
	for _, name := range databases {
		var srv *betterauthtest.Instance
		t.Run(name, func(t *testing.T) { srv = betterauthtest.Options{Database: betterauthtest.Database(name)}.New(t) })
		if _, err := srv.DB().Count[betterauth.User](t.Context()); err == nil {
			t.Errorf("%s: the database is still open", name)
		}
	}
}

func TestHasher(t *testing.T) {
	t.Parallel()
	const password = "비밀번호１２３４５６"
	var h betterauthtest.Hasher
	hash, err := h.Hash(t.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]bool{password: true, "비밀번호123456": true, "비밀번호1234567": false, "": false} {
		if ok, err := h.Verify(t.Context(), hash, text); ok != want || err != nil {
			t.Errorf("%q: %v %v", text, ok, err)
		}
	}
}

type currentSession struct {
	User betterauth.User `json:"user"`
}

type countingHasher struct {
	betterauthtest.Hasher
	hashed, verified atomic.Int64
}

func (h *countingHasher) Hash(ctx context.Context, password string) (string, error) {
	h.hashed.Add(1)
	return h.Hasher.Hash(ctx, password)
}

func (h *countingHasher) Verify(ctx context.Context, hash, password string) (bool, error) {
	h.verified.Add(1)
	return h.Hasher.Verify(ctx, hash, password)
}

func TestSignInSocial(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	for _, id := range []string{"google", "github"} {
		c := srv.Client()
		if r := c.SignInSocial(t, id, "/welcome"); r.Location() != "/welcome" && r.Location() != betterauthtest.BaseURL+"/welcome" {
			t.Errorf("%s: %d %s", id, r.Status, r.Location())
		}
		if me := c.Get(t, "/get-session").Decode[currentSession](t); me.User.Email != id+"-user@example.com" {
			t.Errorf("%s: %+v", id, me.User)
		}
	}
	srv.Google.Deny("access_denied")
	if r := srv.Client().SignInSocial(t, "google", "/welcome"); !strings.Contains(r.Location(), "error=access_denied") {
		t.Error(r.Location())
	}
	for _, host := range []string{"oauth2.googleapis.com", "github.com"} {
		if n := len(srv.Network.Requests(host)); n != 1 {
			t.Errorf("%d token requests to %s", n, host)
		}
	}
	if n := len(srv.Network.Requests("api.github.com")); n == 0 {
		t.Error("no request for the profile")
	}
}

// echo answers with what it received and sets a cookie per query parameter.
func echo(w http.ResponseWriter, r *http.Request) {
	for name, values := range r.URL.Query() {
		w.Header().Add("Set-Cookie", name+"="+values[0])
	}
	h := r.Header.Clone()
	h.Set("Host", r.Host)
	h.Set("X-Path", r.URL.Path)
	_ = jsonx.MarshalWrite(w, h)
}

func TestClient(t *testing.T) {
	t.Parallel()
	c := betterauthtest.NewClient(http.HandlerFunc(echo), "http://localhost:3000/api/auth", nil)
	headers := func(r *betterauthtest.Reply) http.Header { return r.Decode[http.Header](t) }

	h := headers(c.Post(t, "/x", map[string]int{"a": 1}))
	for name, want := range map[string]string{
		"X-Path": "/api/auth/x", "Host": "localhost:3000", "Origin": "http://localhost:3000",
		"Content-Type": "application/json", "Sec-Fetch-Mode": "cors", "Cookie": "",
	} {
		if h.Get(name) != want {
			t.Errorf("%s: %q, want %q", name, h.Get(name), want)
		}
	}
	if h := headers(c.Get(t, "http://localhost:3000/.well-known/x")); h.Get("X-Path") != "/.well-known/x" || h.Get("Origin") != "" {
		t.Error(h)
	}
	if h := headers(c.Open(t, "/x")); h.Get("Sec-Fetch-Mode") != "navigate" {
		t.Error(h)
	}
	h = headers(c.Post(t, "/x", url.Values{"a": {"1"}}, betterauthtest.WithHeader("Origin", ""), betterauthtest.WithHeader("Host", "other")))
	if h.Get("Origin") != "" || h.Get("Host") != "other" || h.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Error(h)
	}
	c.SetHeader("X-Forwarded-For", "203.0.113.7")
	if h := headers(c.Post(t, "/x", betterauthtest.Raw{Data: "x"})); h.Get("X-Forwarded-For") == "" || h.Get("Content-Type") != "" {
		t.Error(h)
	}

	set := func(namesAndValues ...string) string {
		q := url.Values{}
		for i := 0; i < len(namesAndValues); i += 2 {
			q.Set(namesAndValues[i], namesAndValues[i+1])
		}
		return "/x?" + q.Encode()
	}
	r := c.Get(t, set("a", "1; Path=/; Secure", "b", "2; Path=/other", "c", "3; Path=/"))
	if _, ok := r.Cookie("b"); !ok || len(r.Cookies()) != 3 {
		t.Error(r.Cookies())
	}
	if got := headers(c.Get(t, "/x")).Get("Cookie"); got != "a=1; c=3" && got != "c=3; a=1" {
		t.Errorf("cookies %q", got)
	}
	other := c.Clone()
	c.Get(t, set("a", "; Path=/; Max-Age=0"))
	c.SetCookie("c", "")
	c.SetCookie("d", "4")
	if got := c.CookieNames(); len(got) != 1 || got[0] != "d" || c.Cookie("d") != "4" {
		t.Error(got)
	}
	if got := other.CookieNames(); len(got) != 2 {
		t.Error("clone shares cookies", got)
	}
}

func TestClientConcurrent(t *testing.T) {
	t.Parallel()
	c := betterauthtest.NewClient(http.HandlerFunc(echo), "http://localhost:3000", nil)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			c.Get(t, "/x?a=1")
			c.SetHeader("X-Y", "z")
			c.SetCookie("b", "2")
			_ = c.Header()
			c.Clone().Post(t, "/y", nil)
		})
	}
	wg.Wait()
}

func TestRecorder(t *testing.T) {
	t.Parallel()
	var r betterauthtest.Recorder[string]
	failed := errors.New("smtp is down")
	r.Fail(failed)
	if err := r.Record(t.Context(), "a"); err != failed {
		t.Error(err)
	}
	r.Reset()
	if err := r.Record(t.Context(), "b"); err != nil || r.Last(t) != "b" || r.Len() != 1 {
		t.Error(err, r.All())
	}
}

func TestNetwork(t *testing.T) {
	t.Parallel()
	n := betterauthtest.NewNetwork()
	n.Handle("api.example.com", http.HandlerFunc(echo))
	res, err := n.Client().PostForm("https://api.example.com/v1?x=1", url.Values{"q": {"1"}})
	if err != nil || res.StatusCode != 200 {
		t.Fatal(res, err)
	}
	_ = res.Body.Close()
	if _, err := n.Client().Get("https://example.com"); err == nil || !strings.Contains(err.Error(), "no handler for example.com") {
		t.Error(err)
	}
	if got := n.Requests("api.example.com"); len(got) != 1 || got[0].Form().Get("q") != "1" || len(n.Requests("")) != 2 {
		t.Error(got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.com", nil)
	if _, err := n.Client().Do(req); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func TestIdentityProvider(t *testing.T) {
	t.Parallel()
	network := betterauthtest.NewNetwork()
	google, github := betterauthtest.NewGoogle(), betterauthtest.NewGitHub()
	network.Add(google)
	network.Add(github)
	cfg := social.Config{ClientID: "test", ClientSecret: "test", HTTPClient: network.Client()}

	for name, tc := range map[string]struct {
		provider oauth.Provider
		subject  string
	}{
		"google": {social.Google(social.GoogleConfig{Config: cfg}), "google-1234567890"},
		"github": {social.GitHub(cfg), "583231"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := map[string]*betterauthtest.IdentityProvider{"google": google, "github": github}[name]
			const callback = "http://localhost:3000/api/auth/callback/x"
			verifier := strings.Repeat("v", 64)
			target, err := tc.provider.AuthorizationURL(t.Context(), oauth.AuthorizationRequest{State: "s", CodeVerifier: verifier, RedirectURI: callback, Nonce: "n"})
			if err != nil {
				t.Fatal(err)
			}
			back, err := fake.Authorize(target.String())
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(back)
			if u.Query().Get("state") != "s" {
				t.Error(back)
			}
			req := oauth.CodeExchange{Code: u.Query().Get("code"), CodeVerifier: verifier, RedirectURI: callback}
			tokens, err := tc.provider.Exchange(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			p, err := tc.provider.Profile(t.Context(), tokens, oauth.ProfileHint{})
			if err != nil {
				t.Fatal(err)
			}
			if p.Subject != tc.subject || p.Email != name+"-user@example.com" || !p.EmailVerified {
				t.Errorf("%+v", p)
			}
			if _, err := tc.provider.Exchange(t.Context(), req); err == nil {
				t.Error("a code was accepted twice")
			}
			back, _ = fake.Authorize(target.String())
			u, _ = url.Parse(back)
			req.Code, req.CodeVerifier = u.Query().Get("code"), "wrong"
			if _, err := tc.provider.Exchange(t.Context(), req); err == nil {
				t.Error("a wrong code verifier was accepted")
			}
			if name == "google" {
				token, err := google.IDToken(map[string]any{"nonce": "x"})
				if err != nil {
					t.Fatal(err)
				}
				if err := oauth.VerifyIDToken(t.Context(), tc.provider, token, "x"); err != nil {
					t.Error(err)
				}
				forged := betterauthtest.ForgedIDToken(map[string]any{"sub": "1", "iss": google.Issuer, "aud": "test"})
				if err := oauth.VerifyIDToken(t.Context(), tc.provider, forged, ""); !errors.Is(err, jose.ErrSignature) {
					t.Error(err)
				}
			}
			next, err := tc.provider.(oauth.Refresher).Refresh(t.Context(), tokens.RefreshToken)
			if err != nil || next.AccessToken == "" || next.AccessToken == tokens.AccessToken {
				t.Error(next, err)
			}
			fake.Deny("access_denied")
			if back, err := fake.Authorize(target.String()); err != nil || !strings.Contains(back, "error=access_denied") {
				t.Error(back, err)
			}
		})
	}
}
