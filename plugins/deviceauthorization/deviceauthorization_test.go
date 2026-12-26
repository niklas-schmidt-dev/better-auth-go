package deviceauthorization_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
	device "github.com/niklas-schmidt-dev/better-auth-go/plugins/deviceauthorization"
)

func newServer(t *testing.T, c device.Config, more ...func(*betterauth.Config)) (*device.Plugin, *betterauthtest.Instance) {
	t.Helper()
	p := device.New(c)
	return p, betterauthtest.New(t, append([]func(*betterauth.Config){func(cfg *betterauth.Config) {
		cfg.Plugins = append(cfg.Plugins, p, bearer.New(bearer.Config{}))
	}}, more...)...)
}

type oauthError struct {
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

// refused fails the test unless the reply is an OAuth error with the code and
// the description of want.
func refused(t *testing.T, r *betterauthtest.Reply, status int, code string, want *betterauth.Error) {
	t.Helper()
	if e := r.Want(t, status).Decode[oauthError](t); e.Error != code || want != nil && e.Description != want.Message {
		t.Errorf("error %+v, want %s: %v", e, code, want)
	}
}

func requestCode(t *testing.T, c *betterauthtest.Client, more map[string]any) device.CodeResult {
	t.Helper()
	body := map[string]any{"client_id": "tv"}
	for k, v := range more {
		body[k] = v
	}
	return c.Post(t, "/device/code", body).Want(t, 200).Decode[device.CodeResult](t)
}

func poll(t *testing.T, c *betterauthtest.Client, code string) *betterauthtest.Reply {
	t.Helper()
	return c.Post(t, "/device/token", map[string]any{"grant_type": device.GrantType, "device_code": code, "client_id": "tv"})
}

func lookup(t *testing.T, c *betterauthtest.Client, userCode string) *betterauthtest.Reply {
	t.Helper()
	return c.Get(t, "/device?user_code="+url.QueryEscape(userCode))
}

func decide(t *testing.T, c *betterauthtest.Client, verb, userCode string) *betterauthtest.Reply {
	t.Helper()
	return c.Post(t, "/device/"+verb, map[string]any{"userCode": userCode})
}

func approve(t *testing.T, c *betterauthtest.Client, userCode string) {
	t.Helper()
	lookup(t, c, userCode).Want(t, 200)
	decide(t, c, "approve", userCode).Want(t, 200)
}

func stored(t *testing.T, srv *betterauthtest.Instance, code string) *device.DeviceCode {
	t.Helper()
	row, err := srv.DB().First[device.DeviceCode](t.Context(), db.Eq("deviceCode", code))
	if errors.Is(err, db.ErrNotFound) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func eve(t *testing.T, srv *betterauthtest.Instance) *betterauthtest.Client {
	t.Helper()
	c := srv.Client()
	c.SignUp(t, betterauthtest.Credentials{Name: "Eve", Email: "eve@example.com", Password: "password-1234"})
	return c
}

func TestCodes(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{})
	r := srv.Client().Post(t, "/device/code", map[string]any{"client_id": "tv", "scope": "read write"}).Want(t, 200)
	if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Pragma") != "no-cache" {
		t.Errorf("header %v", r.Header)
	}
	res := r.Decode[device.CodeResult](t)
	if !regexp.MustCompile(`^[a-zA-Z0-9]{40}$`).MatchString(res.DeviceCode) || !regexp.MustCompile(`^[A-HJ-NP-Z2-9]{8}$`).MatchString(res.UserCode) {
		t.Errorf("codes %q and %q", res.DeviceCode, res.UserCode)
	}
	if res.ExpiresIn != 1800 || res.Interval != 5 || res.VerificationURI != betterauthtest.BaseURL+"/device" || res.VerificationURIComplete != betterauthtest.BaseURL+"/device?user_code="+res.UserCode {
		t.Errorf("result %+v", res)
	}
	row := stored(t, srv, res.DeviceCode)
	if row.Status != device.Pending || row.UserID != nil || *row.PollingInterval != 5000 || *row.ClientID != "tv" || *row.Scope != "read write" || row.LastPolledAt != nil {
		t.Errorf("row %+v", row)
	}
}

func TestLifetimes(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{ExpiresIn: time.Minute, Interval: 2500 * time.Millisecond, DeviceCodeLength: 60, UserCodeLength: 6})
	res := requestCode(t, srv.Client(), nil)
	if res.ExpiresIn != 60 || res.Interval != 2 || len(res.DeviceCode) != 60 || len(res.UserCode) != 6 || *stored(t, srv, res.DeviceCode).PollingInterval != 2500 {
		t.Errorf("result %+v", res)
	}
}

func TestVerificationURI(t *testing.T) {
	t.Parallel()
	letters := func(context.Context) (string, error) { return "ABC-123", nil }
	for uri, want := range map[string][2]string{
		"":                                  {betterauthtest.BaseURL + "/device", betterauthtest.BaseURL + "/device?user_code=ABC-123"},
		"/auth/activate":                    {betterauthtest.BaseURL + "/auth/activate", betterauthtest.BaseURL + "/auth/activate?user_code=ABC-123"},
		"https://example.com/device":        {"https://example.com/device", "https://example.com/device?user_code=ABC-123"},
		"/device?lang=en":                   {betterauthtest.BaseURL + "/device?lang=en", betterauthtest.BaseURL + "/device?lang=en&user_code=ABC-123"},
		"https://example.com/d?user_code=x": {"https://example.com/d?user_code=x", "https://example.com/d?user_code=ABC-123"},
	} {
		var p *device.Plugin
		var srv *betterauthtest.Instance
		p, srv = newServer(t, device.Config{VerificationURI: uri, GenerateUserCode: letters, OnRequest: func(ctx context.Context, _ device.CodeRequest) error {
			r, _ := betterauth.RequestFrom(ctx)
			if got, err := p.VerificationURI(r, "ABC-123"); err != nil || got != want[1] {
				t.Errorf("%q: VerificationURI = %s, %v", uri, got, err)
			}
			return nil
		}})
		if res := requestCode(t, srv.Client(), nil); res.VerificationURI != want[0] || res.VerificationURIComplete != want[1] {
			t.Errorf("%q: %s and %s", uri, res.VerificationURI, res.VerificationURIComplete)
		}
	}
	_, srv := newServer(t, device.Config{GenerateUserCode: func(context.Context) (string, error) { return "A&B +/", nil }})
	if res := requestCode(t, srv.Client(), nil); !strings.HasSuffix(res.VerificationURIComplete, "?user_code=A%26B+%2B%2F") {
		t.Errorf("complete URI %s", res.VerificationURIComplete)
	}
}

func TestFlow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, srv := newServer(t, device.Config{})
		tv, phone := srv.Client(), srv.SignIn(t)
		codes := requestCode(t, tv, map[string]any{"scope": "read write"})

		refused(t, poll(t, tv, codes.DeviceCode), 400, "authorization_pending", device.ErrAuthorizationPending)
		refused(t, poll(t, tv, codes.DeviceCode), 400, "slow_down", device.ErrPollingTooFrequently)
		time.Sleep(5 * time.Second)
		refused(t, poll(t, tv, codes.DeviceCode), 400, "authorization_pending", device.ErrAuthorizationPending)

		approve(t, phone, codes.UserCode)
		time.Sleep(5 * time.Second)
		r := poll(t, tv, codes.DeviceCode).Want(t, 200)
		res := r.Decode[device.TokenResult](t)
		if res.TokenType != "Bearer" || res.Scope != "read write" || res.ExpiresIn != 7*24*3600 || r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("result %+v", res)
		}
		if len(r.Cookies()) != 0 {
			t.Errorf("the device got cookies: %v", r.Cookies())
		}
		tv.SetHeader("Authorization", "Bearer "+res.AccessToken)
		if s := tv.Get(t, "/get-session").Want(t, 200).Decode[*betterauth.SessionUser](t); s == nil || s.User.Email != betterauthtest.TestUser().Email {
			t.Errorf("session %+v", s)
		}
		refused(t, poll(t, srv.Client(), codes.DeviceCode), 400, "invalid_grant", device.ErrInvalidDeviceCode)
	})
}

func TestDenied(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{})
	phone := srv.SignIn(t)
	codes := requestCode(t, srv.Client(), nil)
	lookup(t, phone, codes.UserCode).Want(t, 200)
	decide(t, phone, "deny", codes.UserCode).Want(t, 200)
	refused(t, decide(t, phone, "approve", codes.UserCode), 400, "invalid_request", device.ErrAlreadyProcessed)
	refused(t, poll(t, srv.Client(), codes.DeviceCode), 400, "access_denied", device.ErrAccessDenied)
	if stored(t, srv, codes.DeviceCode) != nil {
		t.Error("the denied code is still there")
	}
}

func TestExpired(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, srv := newServer(t, device.Config{ExpiresIn: time.Minute})
		phone := srv.SignIn(t)
		first, second := requestCode(t, srv.Client(), nil), requestCode(t, srv.Client(), nil)
		approve(t, phone, first.UserCode)
		time.Sleep(time.Minute + time.Second)
		// Also an approved code is worth nothing now.
		refused(t, poll(t, srv.Client(), first.DeviceCode), 400, "expired_token", device.ErrExpiredDeviceCode)
		if stored(t, srv, first.DeviceCode) != nil {
			t.Error("the expired code is still there")
		}
		refused(t, lookup(t, phone, second.UserCode), 400, "expired_token", device.ErrExpiredUserCode)
		refused(t, decide(t, phone, "approve", second.UserCode), 400, "expired_token", device.ErrExpiredUserCode)
		refused(t, decide(t, phone, "deny", second.UserCode), 400, "expired_token", device.ErrExpiredUserCode)
	})
}

func TestClients(t *testing.T) {
	t.Parallel()
	var got []string
	_, srv := newServer(t, device.Config{
		ValidateClient: func(_ context.Context, id string) (bool, error) {
			if id == "broken" {
				return false, errors.New("lookup failed")
			}
			return id != "blocked", nil
		},
		OnRequest: func(_ context.Context, req device.CodeRequest) error {
			got = append(got, req.ClientID+":"+req.Scope)
			if req.Scope == "admin" {
				return betterauth.StatusError(403, "no")
			}
			return nil
		},
	})
	c := srv.Client()
	codes := requestCode(t, c, map[string]any{"scope": "read"})
	refused(t, c.Post(t, "/device/code", map[string]any{"client_id": "blocked"}), 400, "invalid_client", nil)
	c.Post(t, "/device/code", map[string]any{"client_id": "broken"}).Want(t, 500)
	c.Post(t, "/device/code", map[string]any{"client_id": "tv", "scope": "admin"}).Want(t, 403)
	if fmt.Sprint(got) != "[tv:read tv:admin]" {
		t.Errorf("OnRequest got %v", got)
	}
	token := func(id string) *betterauthtest.Reply {
		return c.Post(t, "/device/token", map[string]any{"grant_type": device.GrantType, "device_code": codes.DeviceCode, "client_id": id})
	}
	refused(t, token("blocked"), 400, "invalid_client", nil)
	if e := token("radio").Want(t, 400).Decode[oauthError](t); e.Error != "invalid_grant" || e.Description != "Client ID mismatch" {
		t.Errorf("error %+v", e)
	}
	refused(t, poll(t, c, "unknown"), 400, "invalid_grant", device.ErrInvalidDeviceCode)
	c.Post(t, "/device/token", map[string]any{"grant_type": "password", "device_code": codes.DeviceCode, "client_id": "tv"}).WantError(t, 400, betterauth.ErrValidationError)
}

func TestInvalidRequests(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{})
	for name, test := range map[string]struct {
		body any
		want string // description
	}{
		"nothing":         {map[string]any{}, "[body.client_id] Invalid input: expected string, received undefined"},
		"empty client":    {map[string]any{"client_id": ""}, "client_id is required"},
		"scope as list":   {map[string]any{"client_id": "tv", "scope": []string{"a"}}, "[body.scope] Invalid input: expected string, received array"},
		"two clients":     {url.Values{"client_id": {"tv", "radio"}}, "client_id must not be repeated"},
		"two scopes":      {url.Values{"client_id": {"tv"}, "scope": {"a", "", "b"}}, "scope must not be repeated"},
		"form, no client": {url.Values{"scope": {"a"}}, "[body.client_id] Invalid input: expected string, received undefined"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if e := srv.Client().Post(t, "/device/code", test.body).Want(t, 400).Decode[oauthError](t); e.Error != "invalid_request" || e.Description != test.want {
				t.Errorf("error %+v, want %q", e, test.want)
			}
		})
	}
}

// Empty parameters of a form count as missing, wherever they are.
func TestForm(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{})
	owner, other := srv.SignIn(t), eve(t, srv)
	id := owner.Get(t, "/get-session").Decode[betterauth.SessionUser](t).User.ID
	for _, form := range []url.Values{
		{"client_id": {"", "tv"}, "scope": {"", "read write"}, "user_id": {"", id}},
		{"client_id": {"tv", ""}, "scope": {"read write", ""}, "user_id": {id, ""}},
	} {
		codes := srv.Client().Post(t, "/device/code", form).Want(t, 200).Decode[device.CodeResult](t)
		if v := lookup(t, owner, codes.UserCode).Want(t, 200).Decode[map[string]any](t); v["client_id"] != "tv" || v["scope"] != "read write" {
			t.Errorf("request %v", v)
		}
		refused(t, decide(t, other, "approve", codes.UserCode), 403, "access_denied", nil)
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{})
	owner, other := srv.SignIn(t), eve(t, srv)
	codes := requestCode(t, srv.Client(), map[string]any{"scope": "read"})
	public := map[string]any{"user_code": codes.UserCode, "status": "pending"}
	view := func(c *betterauthtest.Client) map[string]any {
		t.Helper()
		return lookup(t, c, codes.UserCode).Want(t, 200).Decode[map[string]any](t)
	}
	if got := view(srv.Client()); fmt.Sprint(got) != fmt.Sprint(public) {
		t.Errorf("signed out: %v", got)
	}
	if got := view(owner); got["client_id"] != "tv" || got["scope"] != "read" {
		t.Errorf("owner: %v", got)
	}
	// Whoever looks a code up first owns it.
	if got := view(other); fmt.Sprint(got) != fmt.Sprint(public) {
		t.Errorf("another user: %v", got)
	}
	for _, verb := range []string{"approve", "deny"} {
		e := decide(t, other, verb, codes.UserCode).Want(t, 403).Decode[oauthError](t)
		if e.Error != "access_denied" || e.Description != "You are not authorized to "+verb+" this device authorization" {
			t.Errorf("error %+v", e)
		}
	}
	approve(t, owner, codes.UserCode)
	if got := view(srv.Client()); got["status"] != "approved" {
		t.Errorf("after approval: %v", got)
	}
	refused(t, lookup(t, owner, "INVALID"), 400, "invalid_request", device.ErrInvalidUserCode)
	refused(t, lookup(t, owner, ""), 400, "invalid_request", device.ErrInvalidUserCode)
	owner.Get(t, "/device").WantError(t, 400, betterauth.ErrValidationError)
	if v := lookup(t, owner, requestCode(t, srv.Client(), nil).UserCode).Decode[map[string]any](t); len(v) != 4 || v["scope"] != nil {
		t.Errorf("without a scope: %v", v)
	}
}

func TestDecisions(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{})
	owner, other := srv.SignIn(t), eve(t, srv)
	id := owner.Get(t, "/get-session").Decode[betterauth.SessionUser](t).User.ID
	for _, verb := range []string{"approve", "deny"} {
		t.Run(verb, func(t *testing.T) {
			t.Parallel()
			codes := requestCode(t, srv.Client(), nil)
			refused(t, decide(t, srv.Client(), verb, codes.UserCode), 401, "unauthorized", device.ErrNotAuthenticated)
			refused(t, decide(t, owner, verb, "INVALID"), 400, "invalid_request", device.ErrInvalidUserCode)
			// A code that only the device has shown must not be decided by
			// somebody who was sent a link.
			refused(t, decide(t, owner, verb, codes.UserCode), 400, "invalid_request", device.ErrNotClaimed)
			lookup(t, owner, codes.UserCode).Want(t, 200)
			decide(t, owner, verb, codes.UserCode).Want(t, 200)
			for _, c := range []*betterauthtest.Client{owner, other} {
				refused(t, decide(t, c, verb, codes.UserCode), 400, "invalid_request", device.ErrAlreadyProcessed)
			}

			bound := requestCode(t, srv.Client(), map[string]any{"user_id": id})
			refused(t, decide(t, other, verb, bound.UserCode), 403, "access_denied", nil)
			decide(t, owner, verb, bound.UserCode).Want(t, 200)

			free := requestCode(t, srv.Client(), map[string]any{"user_id": ""})
			if row := stored(t, srv, free.DeviceCode); row.UserID != nil {
				t.Errorf("an empty user id is stored: %q", *row.UserID)
			}
			refused(t, decide(t, owner, verb, free.UserCode), 400, "invalid_request", device.ErrNotClaimed)
		})
	}
	if res, err := srv.CallByName(t.Context(), "deviceApprove", betterauth.RawCall{Body: map[string]any{"userCode": "X"}}); err != nil || res.Status != 400 {
		t.Errorf("without headers: %+v, %v", res, err)
	}
}

// The cookie cache still knows a session that has been revoked.
func TestRevokedSession(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{}, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true })
	for _, claimFirst := range []bool{false, true} {
		phone := srv.SignIn(t)
		codes := requestCode(t, srv.Client(), nil)
		if claimFirst {
			lookup(t, phone, codes.UserCode).Want(t, 200)
		}
		token := phone.Get(t, "/get-session").Decode[betterauth.SessionUser](t).Session.Token
		if err := srv.Sessions.Delete(t.Context(), token); err != nil {
			t.Fatal(err)
		}
		if claimFirst {
			for _, verb := range []string{"approve", "deny"} {
				refused(t, decide(t, phone.Clone(), verb, codes.UserCode), 401, "unauthorized", device.ErrNotAuthenticated)
			}
		} else if v := lookup(t, phone, codes.UserCode).Want(t, 200).Decode[map[string]any](t); len(v) != 2 {
			t.Errorf("answer %v", v)
		}
		if row := stored(t, srv, codes.DeviceCode); row.Status != device.Pending || (row.UserID != nil) != claimFirst {
			t.Errorf("row %+v", row)
		}
	}
}

func TestUserCodes(t *testing.T) {
	t.Parallel()
	codes := make(chan string, 1)
	generate := func(context.Context) (string, error) { return <-codes, nil }
	_, srv := newServer(t, device.Config{GenerateUserCode: generate})
	for _, test := range []struct {
		code, typed string
		found       bool
	}{
		{"ABCD2345", "abcd2345", true}, {"BCDE2345", " bcde-23.45\t", true}, {"CDEF2345", "CDEF 2345", true},
		{"custom/user-code_01", "custom/user-code_01", true}, {"custom:user-code_02", "custom:user-code_02", true},
		{"Custom/User-Code", "custom/user-code", false}, {"I0O1", "i0o1", false}, {"I0O2", "I0O2", true},
	} {
		codes <- test.code
		if got := requestCode(t, srv.Client(), nil).UserCode; got != test.code {
			t.Errorf("user code %q", got)
		}
		phone := srv.SignIn(t)
		r := lookup(t, phone, test.typed)
		if !test.found {
			refused(t, r, 400, "invalid_request", device.ErrInvalidUserCode)
			continue
		}
		if got := r.Want(t, 200).Decode[device.LookupResult](t).UserCode; got != test.typed {
			t.Errorf("answer for %q is about %q", test.typed, got)
		}
		decide(t, phone, "approve", test.typed).Want(t, 200)
	}
}

func TestGeneratedCodes(t *testing.T) {
	t.Parallel()
	list := func(codes ...string) func(context.Context) (string, error) {
		return func(context.Context) (string, error) {
			code := codes[0]
			if len(codes) > 1 {
				codes = codes[1:]
			}
			return code, nil
		}
	}
	t.Run("collision", func(t *testing.T) {
		t.Parallel()
		_, srv := newServer(t, device.Config{GenerateDeviceCode: list("d1", "d1", "d2", "d3", "d4"), GenerateUserCode: list("U1", "U2", "U1", "U4", "U5")})
		if first := requestCode(t, srv.Client(), nil); first.DeviceCode != "d1" || first.UserCode != "U1" {
			t.Errorf("codes %+v", first)
		}
		if second := requestCode(t, srv.Client(), nil); second.DeviceCode != "d3" || second.UserCode != "U4" {
			t.Errorf("codes %+v", second)
		}
	})
	t.Run("always the same", func(t *testing.T) {
		t.Parallel()
		_, srv := newServer(t, device.Config{GenerateDeviceCode: list("d1"), GenerateUserCode: list("U1")})
		requestCode(t, srv.Client(), nil)
		e := srv.Client().Post(t, "/device/code", map[string]any{"client_id": "tv"}).Want(t, 500).Decode[oauthError](t)
		if e.Error != "server_error" || e.Description != "Failed to generate a unique device code" {
			t.Errorf("error %+v", e)
		}
	})
	t.Run("length", func(t *testing.T) {
		t.Parallel()
		long, letters := strings.Repeat("x", 192), strings.Repeat("🦋", 191)
		for want, c := range map[string]device.Config{
			"Generated device code must be at most 191 characters": {GenerateDeviceCode: list(long)},
			"Generated user code must be at most 191 characters":   {GenerateUserCode: list(long)},
		} {
			_, srv := newServer(t, c)
			if e := srv.Client().Post(t, "/device/code", map[string]any{"client_id": "tv"}).Want(t, 400).Decode[oauthError](t); e.Error != "invalid_request" || e.Description != want {
				t.Errorf("error %+v, want %q", e, want)
			}
		}
		_, srv := newServer(t, device.Config{GenerateDeviceCode: list(letters)})
		if srv.DB().Driver().Name() == "mssql" {
			return // its columns count bytes
		}
		if got := requestCode(t, srv.Client(), nil).DeviceCode; got != letters {
			t.Errorf("code %q", got)
		}
	})
	t.Run("other failure", func(t *testing.T) {
		t.Parallel()
		_, srv := newServer(t, device.Config{GenerateDeviceCode: func(context.Context) (string, error) {
			return "", errors.New("unique constraint failed, says the generator")
		}})
		srv.Client().Post(t, "/device/code", map[string]any{"client_id": "tv"}).Want(t, 500)
	})
}

func TestConcurrent(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{})
	phone := srv.SignIn(t)
	codes := requestCode(t, srv.Client(), nil)

	// Two windows of one user look the code up at once.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if v := lookup(t, phone, codes.UserCode).Decode[map[string]any](t); v["client_id"] != "tv" {
				t.Errorf("answer %v", v)
			}
		})
	}
	wg.Wait()
	decide(t, phone, "approve", codes.UserCode).Want(t, 200)

	before, _ := srv.DB().Count[betterauth.Session](t.Context())
	statuses := make([]int, 8)
	for i := range statuses {
		wg.Go(func() { statuses[i] = poll(t, srv.Client(), codes.DeviceCode).Status })
	}
	wg.Wait()
	won := 0
	for _, status := range statuses {
		if status == http.StatusOK {
			won++
		}
	}
	if after, _ := srv.DB().Count[betterauth.Session](t.Context()); won != 1 || after != before+1 {
		t.Errorf("%d polls won, %d new sessions", won, after-before)
	}
	refused(t, poll(t, srv.Client(), codes.DeviceCode), 400, "invalid_grant", device.ErrInvalidDeviceCode)
	if n, err := srv.DB().Count[device.DeviceCode](t.Context()); n != 0 || err != nil {
		t.Errorf("%d codes are left, %v", n, err)
	}
}

func TestLastLookups(t *testing.T) {
	t.Parallel()
	t.Run("the user is gone", func(t *testing.T) {
		t.Parallel()
		_, srv := newServer(t, device.Config{Interval: time.Nanosecond})
		phone := srv.SignIn(t)
		codes := requestCode(t, srv.Client(), nil)
		approve(t, phone, codes.UserCode)
		if _, err := srv.DB().Update[device.DeviceCode](t.Context(), db.Patch{"userId": "nobody"}, db.Eq("deviceCode", codes.DeviceCode)); err != nil {
			t.Fatal(err)
		}
		refused(t, poll(t, srv.Client(), codes.DeviceCode), 500, "server_error", betterauth.ErrUserNotFound)
		if stored(t, srv, codes.DeviceCode) == nil {
			t.Error("the code was used up")
		}
	})
	t.Run("the session is refused", func(t *testing.T) {
		t.Parallel()
		refuse := false
		_, srv := newServer(t, device.Config{}, func(c *betterauth.Config) {
			c.DatabaseHooks.Session.BeforeCreate = func(context.Context, *betterauth.Session) error {
				if refuse {
					return betterauth.ErrCancelWrite
				}
				return nil
			}
		})
		phone := srv.SignIn(t)
		codes := requestCode(t, srv.Client(), nil)
		approve(t, phone, codes.UserCode)
		refuse = true
		refused(t, poll(t, srv.Client(), codes.DeviceCode), 500, "server_error", betterauth.ErrFailedToCreateSession)
	})
	t.Run("an unknown status", func(t *testing.T) {
		t.Parallel()
		_, srv := newServer(t, device.Config{})
		codes := requestCode(t, srv.Client(), nil)
		if _, err := srv.DB().Update[device.DeviceCode](t.Context(), db.Patch{"status": "odd"}, db.Eq("deviceCode", codes.DeviceCode)); err != nil {
			t.Fatal(err)
		}
		refused(t, poll(t, srv.Client(), codes.DeviceCode), 500, "server_error", device.ErrInvalidStatus)
	})
}

// Somebody else gets the code, or it is gone, between reading and claiming it.
func TestRaceForClaim(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		change func(t *testing.T, srv *betterauthtest.Instance)
		status int
	}{
		"claimed": {func(t *testing.T, srv *betterauthtest.Instance) {
			u, err := srv.Users.ByEmail(t.Context(), "eve@example.com")
			if err == nil {
				_, err = srv.DB().UpdateAll[device.DeviceCode](t.Context(), db.Patch{"userId": u.ID}, db.Ne("id", ""))
			}
			if err != nil {
				t.Error(err)
			}
		}, 200},
		"deleted": {func(t *testing.T, srv *betterauthtest.Instance) {
			if _, err := srv.DB().Delete[device.DeviceCode](t.Context(), db.Ne("id", "")); err != nil {
				t.Error(err)
			}
		}, 400},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var srv *betterauthtest.Instance
			var act func()
			// Loading the session comes after the code is read.
			_, srv = newServer(t, device.Config{}, func(c *betterauth.Config) {
				c.Session.UpdateAge = -1
				c.DatabaseHooks.Session.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.Session]) error {
					if act != nil {
						act()
					}
					return nil
				}
			})
			phone := srv.SignIn(t)
			eve(t, srv)
			codes := requestCode(t, srv.Client(), nil)
			act = func() { act = nil; test.change(t, srv) }
			r := lookup(t, phone, codes.UserCode).Want(t, test.status)
			if test.status == 400 {
				refused(t, r, 400, "invalid_request", device.ErrInvalidUserCode)
				return
			}
			if v := r.Decode[map[string]any](t); len(v) != 2 {
				t.Errorf("answer %v", v)
			}
			refused(t, decide(t, phone, "approve", codes.UserCode), 403, "access_denied", nil)
		})
	}
}

func TestRateLimit(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{}, func(c *betterauth.Config) { c.RateLimit.Enabled = betterauth.On })
	codes := requestCode(t, srv.Client(), nil)
	for i := range 6 {
		want := 400
		if i == 5 {
			want = 429
		}
		lookup(t, srv.Client(), "GUESS").Want(t, want)
	}
	for range 6 {
		poll(t, srv.Client(), codes.DeviceCode).Want(t, 400)
	}
}

func TestSchema(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{Table: db.TableOptions{Name: "device_codes"}})
	table := srv.Schema().Table("deviceCode")
	if table.Name != "device_codes" || table.Column("resources") != nil {
		t.Errorf("table %+v", table)
	}
	for _, name := range []string{"deviceCode", "userCode"} {
		unique := false
		for _, ix := range table.Indexes {
			unique = unique || ix.Unique && len(ix.Columns) == 1 && ix.Columns[0] == name
		}
		if !unique {
			t.Errorf("%s has no unique index", name)
		}
	}
	requestCode(t, srv.Client(), nil)
}

// In Go the reason of a refusal can be told apart.
func TestCallsFromGo(t *testing.T) {
	t.Parallel()
	p, srv := newServer(t, device.Config{Interval: -1})
	codes, err := p.API.RequestCode.Call(t.Context(), device.CodeInput{ClientID: "tv"})
	if err != nil || codes.Interval != 0 {
		t.Fatal(codes, err)
	}
	in := device.TokenInput{GrantType: device.GrantType, DeviceCode: codes.DeviceCode, ClientID: "tv"}
	for range 2 { // there is no interval between two polls
		if _, err := p.API.Token.Call(t.Context(), in); !errors.Is(err, device.ErrAuthorizationPending) {
			t.Errorf("error %v", err)
		}
	}
	approve(t, srv.SignIn(t), codes.UserCode)
	if res, err := p.API.Token.Call(t.Context(), in); err != nil || res.AccessToken == "" {
		t.Errorf("%+v, %v", res, err)
	}
	if _, err := p.API.Token.Call(t.Context(), in); !errors.Is(err, device.ErrInvalidDeviceCode) {
		t.Errorf("error %v", err)
	}
	if _, err := p.API.Lookup.Call(t.Context(), device.LookupInput{UserCode: "unknown"}); !errors.Is(err, device.ErrInvalidUserCode) {
		t.Errorf("error %v", err)
	}
}

func TestRateLimitOption(t *testing.T) {
	t.Parallel()
	for want, c := range map[int]device.Config{5: {}, 2: {RateLimit: betterauth.RateLimitRule{Max: 2}}} {
		p := device.New(c)
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.Plugins, c.RateLimit.Enabled = []betterauth.Plugin{p}, betterauth.On
		})
		n := 0
		for n < 10 && lookup(t, srv.Client(), "x").Status != http.StatusTooManyRequests {
			n++
		}
		if n != want {
			t.Errorf("%d requests allowed, want %d", n, want)
		}
	}
}

// Whoever registers a user with the address of somebody else must not keep a way
// in when the owner takes over.
func TestClaimedAddress(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{Interval: -1})
	owner := srv.SignIn(t)
	codes := requestCode(t, srv.Client(), nil)
	approve(t, owner, codes.UserCode)
	user := owner.Get(t, "/get-session").Decode[betterauth.SessionUser](t).User
	unverified, err := srv.Users.Update(t.Context(), user.ID, db.Patch{"emailVerified": false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Users.ClaimEmail(t.Context(), unverified); err != nil {
		t.Fatal(err)
	}
	refused(t, poll(t, srv.Client(), codes.DeviceCode), 400, "invalid_grant", device.ErrInvalidDeviceCode)
}

func TestConfiguration(t *testing.T) {
	t.Parallel()
	authorize := func(context.Context, *device.CodeInput) (*device.Authorization, error) {
		return nil, nil
	}
	for name, test := range map[string]struct {
		config device.Config
		want   string
	}{
		"defaults":               {device.Config{}, ""},
		"everything":             {device.Config{ExpiresIn: time.Minute, Interval: time.Second, DeviceCodeLength: 50, UserCodeLength: 191, VerificationURI: "/custom"}, ""},
		"device code too long":   {device.Config{DeviceCodeLength: 192}, "DeviceCodeLength must be between 1 and 191"},
		"user code too long":     {device.Config{UserCodeLength: 192}, "UserCodeLength must be between 1 and 191"},
		"negative length":        {device.Config{UserCodeLength: -1}, "UserCodeLength must be between 1 and 191"},
		"negative lifetime":      {device.Config{ExpiresIn: -1}, "must not be negative"},
		"grant without function": {device.Config{Grant: &device.Grant{}}, "Grant.AuthorizeRequest is required"},
		"column of the plugin":   {device.Config{Grant: &device.Grant{AuthorizeRequest: authorize, Columns: []*db.Column{{Name: "scope", Kind: db.KindString}}}}, "must not redefine the column scope"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{device.New(test.config)}})
			if a != nil {
				defer a.Close(t.Context())
			}
			if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Errorf("error %v, want %q", err, test.want)
			}
		})
	}
}

// grant issues tokens for clients whose id begins with "app-", bound to the
// resources they ask for.
func grant() *device.Grant {
	return &device.Grant{
		Errors:  map[int]string{401: "Invalid Basic client authentication"},
		Columns: []*db.Column{{Name: "owner", Kind: db.KindString, Nullable: true}, {Name: "resources", Kind: db.KindStrings, Nullable: true}},
		AuthorizeRequest: func(_ context.Context, in *device.CodeInput) (*device.Authorization, error) {
			if !strings.HasPrefix(in.ClientID, "app-") {
				return nil, nil
			}
			resource, ok := in.Extra["resource"].(string)
			if !ok {
				return nil, &betterauth.Error{Status: 400, Extra: map[string]any{"error": "invalid_target", "error_description": "Invalid resource indicator"}}
			}
			return &device.Authorization{ClientID: in.ClientID, Fields: db.Values{"owner": in.ClientID, "resources": []string{resource}}}, nil
		},
		CheckSession: func(_ context.Context, code *device.DeviceCode) error {
			if code.Extra["owner"] == nil {
				return nil
			}
			return &betterauth.Error{Status: 400, Extra: map[string]any{"error": "invalid_grant", "error_description": "wrong endpoint"}}
		},
		CheckApproval: func(_ context.Context, code *device.DeviceCode) error {
			if code.Extra["owner"] == nil {
				return nil
			}
			return &betterauth.Error{Status: 400, Extra: map[string]any{"error": "invalid_request", "error_description": "wrong page"}}
		},
	}
}

func TestGrant(t *testing.T) {
	t.Parallel()
	requests := 0
	p, srv := newServer(t, device.Config{
		Grant: grant(), Interval: time.Nanosecond,
		ValidateClient: func(_ context.Context, id string) (bool, error) { return id != "radio", nil },
		OnRequest:      func(context.Context, device.CodeRequest) error { requests++; return nil },
	})
	c, phone := srv.Client(), srv.SignIn(t)
	if errs := p.API.RequestCode.Describe().Doc.Errors; errs[400] == "" || errs[401] == "" || errs[500] == "" {
		t.Errorf("documented errors %v", errs)
	}

	refused(t, c.Post(t, "/device/code", map[string]any{"client_id": "app-1", "resource": 42}), 400, "invalid_target", nil)
	refused(t, c.Post(t, "/device/code", map[string]any{"client_id": "radio"}), 400, "invalid_client", nil)
	refused(t, c.Post(t, "/device/code", map[string]any{}), 400, "invalid_request", nil)
	if requests != 0 {
		t.Error("OnRequest ran for a refused request")
	}

	codes := requestCode(t, c, map[string]any{"client_id": "app-1", "resource": "https://api.example.com", "scope": "read write"})
	// The endpoints of the plugin do not serve the codes of the grant.
	for _, r := range []*betterauthtest.Reply{
		lookup(t, phone, codes.UserCode), decide(t, phone, "approve", codes.UserCode), decide(t, phone, "deny", codes.UserCode),
	} {
		if e := r.Want(t, 400).Decode[oauthError](t); e.Error != "invalid_request" || e.Description != "wrong page" {
			t.Errorf("error %+v", e)
		}
	}
	if row := stored(t, srv, codes.DeviceCode); row.Status != device.Pending || row.UserID != nil {
		t.Errorf("row %+v", row)
	}

	// The grant asks the user itself.
	ctx := t.Context()
	user := phone.Get(t, "/get-session").Decode[betterauth.SessionUser](t).User
	code, err := p.FindByUserCode(ctx, strings.ToLower(codes.UserCode))
	if err != nil || code.CheckPending() != nil {
		t.Fatalf("FindByUserCode = %+v, %v", code, err)
	}
	if err := p.Decide(ctx, code, device.Decision{Status: device.Approved, UserID: user.ID, Fields: db.Patch{"scope": "read"}}); err != nil {
		t.Fatal(err)
	}
	refused(t, c.Post(t, "/device/token", map[string]any{"grant_type": device.GrantType, "device_code": codes.DeviceCode, "client_id": "app-1"}), 400, "invalid_grant", nil)

	// The grant redeems the code itself.
	prepare := func(owner string) (*device.Redemption, error) {
		time.Sleep(2 * time.Millisecond) // longer than the interval
		return p.PrepareRedemption(ctx, codes.DeviceCode, func(context.Context, *device.DeviceCode) (db.Query, error) { return db.Eq("owner", owner), nil })
	}
	rd, err := prepare("app-1")
	if err != nil || rd.User.Email != betterauthtest.TestUser().Email || *rd.Code.Scope != "read" || fmt.Sprint(rd.Code.Extra["resources"]) != "[https://api.example.com]" {
		t.Fatalf("PrepareRedemption = %+v, %v", rd, err)
	}
	if other, err := prepare("app-2"); err != nil || !hasError(other.Claim(ctx), "invalid_grant") {
		t.Errorf("another client: %v", err)
	}
	if err := rd.Claim(ctx); err != nil {
		t.Error(err)
	}
	if err := rd.Claim(ctx); !hasError(err, "invalid_grant") {
		t.Errorf("second claim: %v", err)
	}
	if _, err := prepare("app-1"); !hasError(err, "invalid_grant") {
		t.Errorf("second redemption: %v", err)
	}

	// Others still get sessions.
	own := requestCode(t, c, nil)
	approve(t, phone, own.UserCode)
	poll(t, c, own.DeviceCode).Want(t, 200)
}

func hasError(err error, code string) bool {
	e, ok := errors.AsType[*betterauth.Error](err)
	return ok && e.Extra["error"] == code
}

// Without a check for clients, only those of the grant are known.
func TestGrantAlone(t *testing.T) {
	t.Parallel()
	_, srv := newServer(t, device.Config{Grant: grant()})
	refused(t, srv.Client().Post(t, "/device/code", map[string]any{"client_id": "tv"}), 400, "invalid_client", nil)
	requestCode(t, srv.Client(), map[string]any{"client_id": "app-1", "resource": "x"})
}

func TestPolling(t *testing.T) {
	t.Parallel()
	t.Run("a refused poll does not extend the wait", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			_, srv := newServer(t, device.Config{Interval: 2 * time.Second})
			codes := requestCode(t, srv.Client(), nil)
			refused(t, poll(t, srv.Client(), codes.DeviceCode), 400, "authorization_pending", device.ErrAuthorizationPending)
			time.Sleep(time.Second)
			refused(t, poll(t, srv.Client(), codes.DeviceCode), 400, "slow_down", device.ErrPollingTooFrequently)
			time.Sleep(time.Second)
			refused(t, poll(t, srv.Client(), codes.DeviceCode), 400, "authorization_pending", device.ErrAuthorizationPending)
		})
	})
	t.Run("an expired code is not worth waiting for", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			_, srv := newServer(t, device.Config{ExpiresIn: time.Minute})
			codes := requestCode(t, srv.Client(), nil)
			time.Sleep(time.Minute - 500*time.Millisecond)
			refused(t, poll(t, srv.Client(), codes.DeviceCode), 400, "authorization_pending", device.ErrAuthorizationPending)
			time.Sleep(time.Second)
			refused(t, poll(t, srv.Client(), codes.DeviceCode), 400, "expired_token", device.ErrExpiredDeviceCode)
			refused(t, poll(t, srv.Client(), codes.DeviceCode), 400, "invalid_grant", device.ErrInvalidDeviceCode)
		})
	})
}

func TestDecisionRace(t *testing.T) {
	t.Parallel()
	t.Run("a denial comes between reading and writing", func(t *testing.T) {
		t.Parallel()
		var between func()
		_, srv := newServer(t, device.Config{Grant: &device.Grant{
			AuthorizeRequest: func(context.Context, *device.CodeInput) (*device.Authorization, error) { return nil, nil },
			CheckApproval: func(context.Context, *device.DeviceCode) error { // runs after the code is read
				if f := between; f != nil {
					between = nil
					f()
				}
				return nil
			},
		}, ValidateClient: func(context.Context, string) (bool, error) { return true, nil }})
		phone := srv.SignIn(t)
		codes := requestCode(t, srv.Client(), nil)
		lookup(t, phone, codes.UserCode).Want(t, 200)
		between = func() { decide(t, phone, "deny", codes.UserCode).Want(t, 200) }
		refused(t, decide(t, phone, "approve", codes.UserCode), 400, "invalid_request", device.ErrAlreadyProcessed)
		if got := stored(t, srv, codes.DeviceCode).Status; got != device.Denied {
			t.Errorf("status %s", got)
		}
	})
	t.Run("at once", func(t *testing.T) {
		t.Parallel()
		_, srv := newServer(t, device.Config{})
		phone := srv.SignIn(t)
		codes := requestCode(t, srv.Client(), nil)
		lookup(t, phone, codes.UserCode).Want(t, 200)
		statuses := make([]int, 8)
		var wg sync.WaitGroup
		for i := range statuses {
			wg.Go(func() { statuses[i] = decide(t, phone, []string{"approve", "deny"}[i%2], codes.UserCode).Status })
		}
		wg.Wait()
		won, want := 0, device.Status("")
		for i, status := range statuses {
			if status == 200 {
				won++
				want = []device.Status{device.Approved, device.Denied}[i%2]
			}
		}
		if got := stored(t, srv, codes.DeviceCode).Status; won != 1 || got != want {
			t.Errorf("%d decisions counted, the status is %s, want %s", won, got, want)
		}
	})
	// A code is good until the moment it expires, which is too late to write.
	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p, srv := newServer(t, device.Config{ExpiresIn: time.Minute, Interval: -1})
			phone := srv.SignIn(t)
			open, approved := requestCode(t, srv.Client(), nil), requestCode(t, srv.Client(), nil)
			lookup(t, phone, open.UserCode).Want(t, 200)
			approve(t, phone, approved.UserCode)
			rd, err := p.PrepareRedemption(t.Context(), approved.DeviceCode, func(context.Context, *device.DeviceCode) (db.Query, error) { return db.Eq("clientId", "tv"), nil })
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Until(stored(t, srv, open.DeviceCode).ExpiresAt))
			refused(t, decide(t, phone, "approve", open.UserCode), 400, "expired_token", device.ErrExpiredUserCode)
			if got := stored(t, srv, open.DeviceCode).Status; got != device.Pending {
				t.Errorf("status %s", got)
			}
			if err := rd.Claim(t.Context()); !hasError(err, "expired_token") || !errors.Is(err, device.ErrExpiredDeviceCode) {
				t.Errorf("claim of an expired code: %v", err)
			}
		})
	})
}

// A grant that asks the user itself does not depend on a lookup.
func TestDecide(t *testing.T) {
	t.Parallel()
	p, srv := newServer(t, device.Config{})
	owner, other := srv.SignIn(t), eve(t, srv)
	id := func(c *betterauthtest.Client) string {
		return c.Get(t, "/get-session").Decode[betterauth.SessionUser](t).User.ID
	}
	ownerID, otherID, ctx := id(owner), id(other), t.Context()
	find := func(more map[string]any) *device.DeviceCode {
		t.Helper()
		code, err := p.FindByUserCode(ctx, requestCode(t, srv.Client(), more).UserCode)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	for _, status := range []device.Status{device.Approved, device.Denied} {
		code := find(nil)
		if err := p.Decide(ctx, code, device.Decision{Status: status, UserID: ownerID}); err != nil {
			t.Fatal(err)
		}
		if row := stored(t, srv, code.DeviceCode); row.Status != status || *row.UserID != ownerID {
			t.Errorf("row %+v", row)
		}
		// Whoever has read the code before is too late.
		for _, user := range []string{ownerID, otherID} {
			if err := p.Decide(ctx, code, device.Decision{Status: device.Approved, UserID: user}); !errors.Is(err, device.ErrAlreadyProcessed) {
				t.Errorf("second decision: %v", err)
			}
		}
		if code, err := p.FindByUserCode(ctx, code.UserCode); err != nil || !errors.Is(code.CheckPending(), device.ErrAlreadyProcessed) {
			t.Errorf("a decided code: %v", err)
		}
	}
	bound := find(map[string]any{"user_id": ownerID})
	if err := p.Decide(ctx, bound, device.Decision{Status: device.Denied, UserID: otherID}); !hasError(err, "access_denied") {
		t.Errorf("decision about the code of somebody else: %v", err)
	}
	if err := p.Decide(ctx, bound, device.Decision{Status: device.Pending, UserID: ownerID}); err == nil {
		t.Error("pending is no decision")
	}
	if _, err := p.FindByUserCode(ctx, "unknown"); !errors.Is(err, device.ErrInvalidUserCode) {
		t.Errorf("error %v", err)
	}
}
