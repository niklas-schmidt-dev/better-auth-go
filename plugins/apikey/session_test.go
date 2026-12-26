package apikey_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

type sessionState struct {
	Session *struct {
		ID        string    `json:"id"`
		Token     string    `json:"token"`
		UserID    string    `json:"userId"`
		ExpiresAt time.Time `json:"expiresAt"`
		IPAddress *string   `json:"ipAddress"`
		UserAgent *string   `json:"userAgent"`
	} `json:"session"`
	User struct {
		ID string `json:"id"`
	} `json:"user"`
}

func TestSession(t *testing.T) {
	t.Parallel()
	calls := 0
	s := newSite(t, apikey.Config{EnableSessions: true, KeyLength: 32, RateLimit: betterauth.RateLimitRule{Max: 100}, Validate: func(_ context.Context, key string) (bool, error) {
		calls++
		return !strings.HasPrefix(key, "bad_"), nil
	}}, func(c *betterauth.Config) { c.Session.ExpiresIn = time.Hour })
	k := s.create(t, apikey.CreateInput{})
	program := s.Client()
	program.SetHeader("X-API-Key", k.Secret)

	r := program.Get(t, "/get-session").Want(t, 200)
	got := r.Decode[sessionState](t)
	if got.User.ID != s.userID || got.Session.ID != k.ID || got.Session.Token != k.Secret || *got.Session.UserAgent != "betterauthtest" {
		t.Errorf("%s", r.Body)
	}
	if d := time.Until(got.Session.ExpiresAt); d < 50*time.Minute || d > time.Hour {
		t.Errorf("expires in %v", d)
	}
	if calls != 1 {
		t.Errorf("validated %d times", calls)
	}
	if r := s.Client().Get(t, "/get-session").Want(t, 200); string(r.Body) != "null" {
		t.Errorf("%s", r.Body)
	}

	// The key works on other endpoints and never turns into cookies.
	if r := program.Post(t, "/update-user", body{"name": "Renamed"}).Want(t, 200); len(r.Cookies()) != 0 {
		t.Errorf("cookies %v", r.Cookies())
	}
	if u, err := s.Users.Get(t.Context(), s.userID); err != nil || u.Name != "Renamed" {
		t.Errorf("%+v, %v", u, err)
	}
	program.Get(t, "/api-key/list").Want(t, 200)
	// Operations that ask the store again do not accept it.
	program.Post(t, "/revoke-sessions", body{}).Want(t, 401)

	// So does the application itself.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-API-Key", k.Secret)
	if su, err := s.Session(req); err != nil || su == nil || su.User.ID != s.userID {
		t.Errorf("%+v, %v", su, err)
	}
	res, err := s.API.GetSession.Call(t.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(req.Header))
	if err != nil || res.User.ID != s.userID || res.Session.UserAgent != nil || res.Session.IPAddress != nil {
		t.Errorf("%+v, %v", res, err)
	}

	for key, want := range map[string]struct {
		status int
		err    *betterauth.Error
	}{
		"short":                 {403, apikey.ErrInvalidKey},
		strings.Repeat("x", 32): {401, apikey.ErrInvalidKey},
		s.create(t, apikey.CreateInput{Prefix: "bad_"}).Secret: {403, apikey.ErrInvalidKey},
	} {
		s.Client().Get(t, "/get-session", betterauthtest.WithHeader("X-API-Key", key)).WantError(t, want.status, want.err)
	}
	// Another program has removed the user and left the key.
	if _, err := s.DB().Delete[betterauth.User](t.Context(), db.Eq("id", s.userID)); err != nil {
		t.Fatal(err)
	}
	program.Get(t, "/get-session").WantError(t, 401, apikey.ErrInvalidReference)
}

func TestSessionEndsWithKey(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{EnableSessions: true, ExpiresIn: 48 * time.Hour})
	k := s.create(t, apikey.CreateInput{})
	got := s.Client().Get(t, "/get-session", betterauthtest.WithHeader("X-API-Key", k.Secret)).Want(t, 200).Decode[sessionState](t)
	if !got.Session.ExpiresAt.Equal(*k.ExpiresAt) {
		t.Errorf("%v, want %v", got.Session.ExpiresAt, k.ExpiresAt)
	}
}

func TestSessionOff(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{Additional: []apikey.Kind{{ID: "a", EnableSessions: true, Headers: []string{"X-A", "X-B"}}, {ID: "b", EnableSessions: true}}})
	get := func(header, key string) *betterauthtest.Reply {
		return s.Client().Get(t, "/get-session", betterauthtest.WithHeader(header, key))
	}
	a, b, off := s.create(t, apikey.CreateInput{ConfigID: "a"}), s.create(t, apikey.CreateInput{ConfigID: "b"}), s.create(t, apikey.CreateInput{})
	for header, k := range map[string]*apikey.CreatedKey{"X-B": a, "X-API-Key": b} {
		if r := get(header, k.Secret).Want(t, 200); string(r.Body) == "null" {
			t.Errorf("%s: no session", header)
		}
	}
	// A key is only good for its own configuration.
	get("X-A", b.Secret).WantError(t, 401, apikey.ErrInvalidKey)
	get("X-API-Key", off.Secret).WantError(t, 401, apikey.ErrInvalidKey)
	if r := get("X-Other", a.Secret).Want(t, 200); string(r.Body) != "null" {
		t.Errorf("%s", r.Body)
	}

	s = newSite(t, apikey.Config{})
	if r := get("X-API-Key", s.create(t, apikey.CreateInput{}).Secret).Want(t, 200); string(r.Body) != "null" {
		t.Errorf("%s", r.Body)
	}
}

func TestSessionRateLimit(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{EnableSessions: true, RateLimit: betterauth.RateLimitRule{Max: 2, Window: time.Minute}})
	program := s.Client()
	program.SetHeader("X-API-Key", s.create(t, apikey.CreateInput{}).Secret)
	for range 2 {
		program.Get(t, "/get-session").Want(t, 200)
	}
	program.Get(t, "/get-session").WantError(t, 429, apikey.ErrRateLimited)
}

const (
	reportRead  access.Permission = "report:read"
	reportWrite access.Permission = "report:write"
)

func TestRequire(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newSite(t, apikey.Config{RateLimit: betterauth.RateLimitRule{Max: 3, Window: time.Minute}, Additional: []apikey.Kind{
			{ID: "partner", FromRequest: apikey.BearerToken, Storage: secret.Plain, RateLimit: betterauth.RateLimitRule{Max: -1}},
		}})
		echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			k, ok := apikey.KeyFrom(r.Context())
			if !ok {
				t.Error("no key in the context")
				return
			}
			_, _ = io.WriteString(w, k.ConfigID+" "+k.ReferenceID)
		})
		mux := http.NewServeMux()
		mux.Handle("/any", s.keys.Require()(echo))
		mux.Handle("/write", s.keys.Require(reportRead, reportWrite)(echo))
		mux.Handle("/either", s.keys.Require(access.Any(reportRead, reportWrite))(echo))
		mux.Handle("/partner", s.keys.RequireFor("partner", reportRead)(echo))
		get := func(path, header, key string) *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
			if key != "" {
				req.Header.Set(header, key)
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			return w
		}
		reader := s.create(t, apikey.CreateInput{Permissions: access.Of(reportRead)})
		if w := get("/any", "X-API-Key", reader.Secret); w.Code != 200 || w.Body.String() != "default "+s.userID {
			t.Errorf("%d %s", w.Code, w.Body)
		}
		if w := get("/either", "X-API-Key", reader.Secret); w.Code != 200 {
			t.Errorf("%d %s", w.Code, w.Body)
		}
		for name, w := range map[string]*httptest.ResponseRecorder{
			"no key": get("/any", "", ""), "unknown key": get("/any", "X-API-Key", "x"), "no permission": get("/write", "X-API-Key", reader.Secret),
			"wrong configuration": get("/partner", "Authorization", "Bearer "+reader.Secret), "wrong header": get("/partner", "X-API-Key", reader.Secret),
		} {
			if w.Code != 401 || !strings.Contains(w.Body.String(), `"code":`) || w.Header().Get("Content-Type") != "application/json" {
				t.Errorf("%s: %d %s", name, w.Code, w.Body)
			}
		}
		if w := get("/any", "X-API-Key", reader.Secret); w.Code != 200 {
			t.Errorf("%d %s", w.Code, w.Body)
		}
		time.Sleep(10*time.Second + time.Millisecond)
		if w := get("/any", "X-API-Key", reader.Secret); w.Code != 429 || w.Header().Get("Retry-After") != "50" || !strings.Contains(w.Body.String(), "RATE_LIMITED") {
			t.Errorf("%d %v %s", w.Code, w.Header(), w.Body)
		}
		partner := s.create(t, apikey.CreateInput{ConfigID: "partner", Permissions: access.Of(reportRead)})
		if w := get("/partner", "Authorization", "bearer "+partner.Secret); w.Code != 200 || w.Body.String() != "partner "+s.userID {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	})
}

// A failing store is no reason to call a key invalid.
func TestRequireStoreFailure(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{Validate: func(context.Context, string) (bool, error) { return false, errors.New("secret detail") }})
	k := s.create(t, apikey.CreateInput{})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-API-Key", k.Secret)
	w := httptest.NewRecorder()
	s.keys.Require()(http.NotFoundHandler()).ServeHTTP(w, req)
	if w.Code != 500 || strings.Contains(w.Body.String(), "secret") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
