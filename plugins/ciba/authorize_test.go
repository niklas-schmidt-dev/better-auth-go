package ciba_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/ciba"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

func TestAuthorize(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *ciba.Config) { c.RateLimit.Max = 1000 })
	c, ping := e.client(t), e.client(t, pinged)
	for name, tc := range map[string]struct {
		c      client
		f      form
		code   string
		reason *betterauth.Error
	}{
		"no openid":                {c, form{"scope": "profile"}, "invalid_scope", ciba.ErrInvalidScope},
		"scope of others":          {e.client(t, func(in *input) { in.Scope = ptr("openid email") }), nil, "invalid_scope", nil},
		"repeated scope":           {c, form{"scope": "openid|openid profile"}, "invalid_request", nil},
		"message with a line":      {c, form{"binding_message": "line\nbreak"}, "invalid_binding_message", ciba.ErrInvalidBindingMessage},
		"message that turns":       {c, form{"binding_message": "Code \u202e1234"}, "invalid_binding_message", ciba.ErrInvalidBindingMessage},
		"long message":             {c, form{"binding_message": strings.Repeat("x", 65)}, "invalid_binding_message", nil},
		"unknown user":             {c, form{"login_hint": "nobody@example.com"}, "unknown_user_id", ciba.ErrUnknownUser},
		"no hint":                  {c, form{"login_hint": "-"}, "invalid_request", ciba.ErrExactlyOneHint},
		"two hints":                {c, form{"id_token_hint": "token"}, "invalid_request", ciba.ErrExactlyOneHint},
		"ID token as hint":         {c, form{"login_hint": "-", "id_token_hint": "token"}, "invalid_request", ciba.ErrUnsupportedHint},
		"token as hint":            {c, form{"login_hint": "-", "login_hint_token": "token"}, "invalid_request", ciba.ErrUnsupportedHint},
		"no time":                  {c, form{"requested_expiry": "0"}, "invalid_request", nil},
		"time in words":            {c, form{"requested_expiry": "soon"}, "invalid_request", nil},
		"resource is no URI":       {c, form{"resource": "not a uri"}, "invalid_target", nil},
		"unknown resource":         {c, form{"resource": "https://other.example.com"}, "invalid_target", nil},
		"resource without openid":  {c, form{"resource": reports}, "invalid_scope", ciba.ErrResourceDropsOpenID},
		"ping without a token":     {ping, nil, "invalid_request", ciba.ErrNotificationTokenRequired},
		"ping with spaces":         {ping, form{"client_notification_token": "has spaces"}, "invalid_request", nil},
		"ping with a long token":   {ping, form{"client_notification_token": strings.Repeat("x", 1025)}, "invalid_request", nil},
		"other grant types only":   {e.client(t, func(in *input) { in.GrantTypes = []string{"client_credentials"}; in.Metadata = nil }), nil, "unauthorized_client", nil},
		"public client":            {e.client(t, public), nil, "invalid_client", nil},
		"public client, no openid": {e.client(t, public), form{"scope": "profile"}, "invalid_client", nil},
	} {
		status := 400
		if tc.code == "invalid_client" {
			status = 401
		}
		t.Run(name, func(t *testing.T) { wantError(t, e.request(t, tc.c, tc.f), status, tc.code, tc.reason) })
	}
	if n := e.sent.Len(); n != 0 {
		t.Errorf("%d users were told", n)
	}
	wantError(t, e.poll(t, e.client(t, public), "unknown", nil), 400, "invalid_client", nil)
	e.app.Post(t, "/oauth2/bc-authorize", object{"scope": "openid"}).Want(t, http.StatusUnsupportedMediaType)

	for asked, want := range map[string]int64{"60": 60, "9999": 300, "300": 300, "99999999999": 300} {
		if got := e.request(t, c, form{"requested_expiry": asked}).Want(t, 200).Decode[ciba.AuthorizeResult](t); got.ExpiresIn != want {
			t.Errorf("%s seconds became %d", asked, got.ExpiresIn)
		}
	}
}

// TestUnauthenticated has the answers of CIBA §13.
func TestUnauthenticated(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	inBody := func(id, secret string) reply {
		return e.request(t, nil, form{"client_id": id, "client_secret": secret})
	}
	for name, r := range map[string]reply{
		"no credentials":        inBody(c.ClientID, "-"),
		"wrong secret":          inBody(c.ClientID, "wrong"),
		"wrong secret in Basic": e.request(t, &oauthprovider.ClientInfo{ClientID: c.ClientID, Secret: "wrong"}, nil),
		"nobody":                e.request(t, nil, nil),
		"unknown client":        inBody("unknown-client", "-"),
	} {
		wantError(t, r, 401, "invalid_client", nil)
		if got := r.Header.Get("WWW-Authenticate"); got != `Basic realm="oauth"` || !strings.Contains(r.Header.Get("Access-Control-Expose-Headers"), "WWW-Authenticate") {
			t.Errorf("%s: headers %v", name, r.Header)
		}
	}
}

func TestClientMetadata(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{provider: func(c *oauthprovider.Config) {
		c.Registration = oauthprovider.Registration{Enabled: true, Anonymous: true}
	}})
	refused := map[string]object{
		"no mode":             nil,
		"mode is no text":     {"backchannel_token_delivery_mode": 1},
		"push":                {"backchannel_token_delivery_mode": "push"},
		"ping without a URL":  {"backchannel_token_delivery_mode": "ping"},
		"ping over http":      pingTo("http://client.example.com/ciba"),
		"ping to this host":   pingTo("https://127.0.0.1/ciba"),
		"ping to no text":     pingTo(5),
		"ping with a segment": pingTo(endpoint + "#a"),
	}
	register := func(m object) reply {
		body := object{"client_name": "Agent", "grant_types": []string{ciba.GrantType}, "token_endpoint_auth_method": "client_secret_basic"}
		for name, v := range m {
			body[name] = v
		}
		return e.app.Post(t, "/oauth2/register", body)
	}
	for name, m := range refused {
		if _, err := e.create(t, func(in *input) { in.Metadata = m }); oauthprovider.ErrorCode(err) != "invalid_client_metadata" {
			t.Errorf("%s: error %v", name, err)
		}
		wantError(t, register(m), 400, "invalid_client_metadata", nil)
	}
	// Clients with other grants need none of it.
	e.client(t, func(in *input) { in.GrantTypes, in.Metadata = []string{"client_credentials"}, nil })

	r := register(object{"backchannel_token_delivery_mode": "poll"})
	if r.Status != 200 && r.Status != 201 {
		t.Fatalf("answered with %d %s", r.Status, r.Body)
	}
	c := r.Decode[oauthprovider.ClientInfo](t)
	e.begin(t, &c, nil)

	// The mode is no longer valid.
	for _, m := range refused {
		if m == nil {
			m = object{}
		}
		if _, err := e.DB().Update[oauthprovider.Client](t.Context(), db.Patch{"metadata": m}, db.Eq("clientId", c.ClientID)); err != nil {
			t.Fatal(err)
		}
		wantError(t, e.request(t, &c, nil), 400, "unauthorized_client", ciba.ErrUnsupportedMode)
	}
}

func TestFindUser(t *testing.T) {
	t.Parallel()
	var hints betterauthtest.Recorder[ciba.Hint]
	var found *betterauth.User
	var failure error
	e := start(t, func(c *ciba.Config) {
		c.FindUser = func(ctx context.Context, h ciba.Hint) (*betterauth.User, error) {
			_ = hints.Record(ctx, h)
			return found, failure
		}
	})
	c := e.client(t)
	wantError(t, e.request(t, c, form{"login_hint": "member-7"}), 400, "unknown_user_id", ciba.ErrUnknownUser)
	if h := hints.Last(t); h.Value != "member-7" || h.Client.ClientID != c.ClientID {
		t.Errorf("asked for %+v", h)
	}
	failure = db.ErrNotFound
	wantError(t, e.request(t, c, nil), 400, "unknown_user_id", nil)
	failure = errStore
	e.request(t, c, nil).Want(t, 500)
	var err error
	if found, err = e.Users.ByEmail(t.Context(), betterauthtest.TestUser().Email); err != nil {
		t.Fatal(err)
	}
	failure = nil
	if _, n := e.begin(t, c, nil); n.User.ID != found.ID {
		t.Errorf("told %+v", n.User)
	}
}

func TestFailedNotification(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *ciba.Config) {
		notify := c.Notify
		c.Notify = func(ctx context.Context, n ciba.Notification) error { _ = notify(ctx, n); return errStore }
	})
	id, _ := e.begin(t, e.client(t), nil)
	if id == "" {
		t.Error("no id")
	}
}

func TestACRValues(t *testing.T) {
	t.Parallel()
	var asked []string
	e := start(t, func(c *ciba.Config) { c.Interval = -1 }, options{provider: strength(&asked)})
	c := e.client(t)
	for given, acr := range map[string]string{strong + "  0": strong, "urn:example:other": "0"} {
		id, n := e.begin(t, c, form{"acr_values": given})
		e.approve(t, n.URL)
		if want := strings.Fields(given); !slices.Equal(n.ACRValues, want) || !slices.Equal(asked, want) {
			t.Errorf("told about %q, asked for %q", n.ACRValues, asked)
		}
		if got := claims(t, e.issued(t, c, id, nil).IDToken); got["acr"] != acr {
			t.Errorf("%s: claims %v", given, got)
		}
	}
	asked = []string{"unset"}
	id, n := e.begin(t, c, form{"acr_values": " "})
	e.approve(t, n.URL)
	if got := claims(t, e.issued(t, c, id, nil).IDToken); n.ACRValues != nil || len(asked) != 0 || fmt.Sprint(got["acr"]) != "0" {
		t.Errorf("told about %q, asked for %q, claims %v", n.ACRValues, asked, got)
	}
}
