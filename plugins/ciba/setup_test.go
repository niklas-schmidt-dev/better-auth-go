package ciba_test

import (
	"cmp"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/ciba"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const (
	api      = "https://api.example.com"
	files    = "https://files.example.com"
	reports  = "https://reports.example.com" // does not allow openid
	strong   = "urn:example:acr:strong"
	endpoint = "https://client.example.com/ciba"
	bearer   = "client-token.123"
)

type (
	object  = map[string]any
	form    = map[string]string // several values are separated by |
	browser = *betterauthtest.Client
	reply   = *betterauthtest.Reply
	client  = *oauthprovider.ClientInfo
	input   = oauthprovider.AdminCreateClientInput
	tokens  = oauthprovider.TokenResponse
)

func ptr[T any](v T) *T { return &v }

type env struct {
	*betterauthtest.Instance
	p        *ciba.Plugin
	provider *oauthprovider.Plugin
	sent     *betterauthtest.Recorder[ciba.Notification]
	user     browser
	app      browser // has no cookies and no Origin, like a backend
}

type options struct {
	provider func(c *oauthprovider.Config)
	server   func(c *betterauth.Config)
	on       betterauthtest.Database
}

func start(tb testing.TB, configure func(c *ciba.Config), opts ...options) *env {
	tb.Helper()
	var o options
	if len(opts) > 0 {
		o = opts[0]
	}
	e := &env{sent: &betterauthtest.Recorder[ciba.Notification]{}}
	c := ciba.Config{ResultPage: "/ciba", Notify: e.sent.Record, Interval: time.Second, Modes: []ciba.Mode{ciba.Poll, ciba.Ping}}
	if configure != nil {
		configure(&c)
	}
	pc := oauthprovider.Config{
		LoginPage: "/login", ConsentPage: "/consent", AnyClientResource: true,
		Resources: []oauthprovider.ResourceConfig{{Identifier: api}, {Identifier: files}, {Identifier: reports, AllowedScopes: []string{"profile"}}},
	}
	if o.provider != nil {
		o.provider(&pc)
	}
	e.p, e.provider = ciba.New(c), oauthprovider.New(pc)
	e.Instance = betterauthtest.Options{Database: o.on}.New(tb, func(bc *betterauth.Config) {
		if !pc.OpaqueTokens {
			bc.Plugins = append(bc.Plugins, jwt.New(jwt.Config{}))
		}
		bc.Plugins = append(bc.Plugins, e.provider, e.p)
		if o.server != nil {
			o.server(bc)
		}
	})
	e.user, e.app = e.SignIn(tb), e.Client()
	return e
}

func (e *env) userID(tb testing.TB, b browser) string {
	tb.Helper()
	return b.Get(tb, "/get-session").Decode[betterauth.SessionUser](tb).User.ID
}

// client creates one that polls.
func (e *env) client(tb testing.TB, change ...func(in *input)) client {
	tb.Helper()
	c, err := e.create(tb, change...)
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

func (e *env) create(tb testing.TB, change ...func(in *input)) (client, error) {
	tb.Helper()
	in := input{}
	in.Name, in.GrantTypes, in.Metadata = ptr("Agency"), []string{ciba.GrantType}, object{"backchannel_token_delivery_mode": "poll"}
	for _, f := range change {
		f(&in)
	}
	c, err := e.provider.API.AdminCreateClient.Call(tb.Context(), in, betterauth.WithHeader(e.user.Header()))
	return &c, err
}

func trusted(in *input)    { in.SkipConsent = ptr(true) }
func refreshing(in *input) { in.GrantTypes = append(in.GrantTypes, oauth.GrantRefreshToken) }
func public(in *input)     { in.AuthMethod = ptr("none") }
func pinged(in *input)     { in.Metadata = pingTo(endpoint) }
func pingTo(uri any) object {
	return object{"backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": uri}
}

// post sends a form like a backend, with the credentials of a client.
func (e *env) post(tb testing.TB, path string, c client, f form, opts ...betterauthtest.RequestOption) reply {
	tb.Helper()
	body := url.Values{}
	for name, v := range f {
		for part := range strings.SplitSeq(v, "|") {
			if v != "-" {
				body.Add(name, part)
			}
		}
	}
	opts = append([]betterauthtest.RequestOption{func(r *http.Request) {
		for name := range r.Header {
			if strings.HasPrefix(name, "Sec-") || name == "Origin" {
				delete(r.Header, name)
			}
		}
		if c != nil && c.Secret != "" {
			r.Header.Set("Authorization", oauth.EncodeBasicCredentials(c.ClientID, c.Secret))
		}
	}}, opts...)
	if c != nil && c.Secret == "" {
		body.Set("client_id", c.ClientID)
	}
	return e.app.Post(tb, path, body, opts...)
}

func (e *env) request(tb testing.TB, c client, change form, opts ...betterauthtest.RequestOption) reply {
	tb.Helper()
	f := form{"scope": "openid profile", "login_hint": betterauthtest.TestUser().Email}
	maps.Copy(f, change)
	return e.post(tb, "/oauth2/bc-authorize", c, f, opts...)
}

// begin starts a request and returns its auth_req_id and what the user is told.
func (e *env) begin(tb testing.TB, c client, change form) (string, ciba.Notification) {
	tb.Helper()
	id := e.request(tb, c, change).Want(tb, 200).Decode[ciba.AuthorizeResult](tb).AuthReqID
	return id, e.sent.Last(tb)
}

func (e *env) poll(tb testing.TB, c client, id string, change form, opts ...betterauthtest.RequestOption) reply {
	tb.Helper()
	f := form{"grant_type": ciba.GrantType, "auth_req_id": id}
	maps.Copy(f, change)
	return e.post(tb, "/oauth2/token", c, f, opts...)
}

func (e *env) issued(tb testing.TB, c client, id string, change form, opts ...betterauthtest.RequestOption) tokens {
	tb.Helper()
	return e.poll(tb, c, id, change, opts...).Want(tb, 200).Decode[tokens](tb)
}

func (e *env) introspect(tb testing.TB, c client, token string) object {
	tb.Helper()
	return e.post(tb, "/oauth2/introspect", c, form{"token": token}).Want(tb, 200).Decode[object](tb)
}

func target(tb testing.TB, r reply) *url.URL {
	tb.Helper()
	to := r.Location()
	if to == "" {
		to = r.Decode[oauthprovider.RedirectResult](tb).URL
	}
	u, err := url.Parse(to)
	if err != nil || to == "" {
		tb.Fatalf("no redirect but %d %s", r.Status, r.Body)
	}
	return u
}

// page opens the link of a notification, which leads to the consent page.
func (e *env) page(tb testing.TB, b browser, link string) *url.URL {
	tb.Helper()
	u := target(tb, b.Open(tb, link))
	if u.Path != "/consent" {
		tb.Fatalf("sent to %s", u)
	}
	return u
}

// answer is that of the consent page.
func answer(tb testing.TB, b browser, page *url.URL, accept bool, change object) *url.URL {
	tb.Helper()
	in := object{"accept": accept, "oauth_query": page.RawQuery}
	maps.Copy(in, change)
	return target(tb, b.Post(tb, "/oauth2/consent", in))
}

func (e *env) approve(tb testing.TB, link string) {
	tb.Helper()
	wantResult(tb, answer(tb, e.user, e.page(tb, e.user, link), true, nil), "status", "approved")
}

// wantResult checks the only parameter of the result page, or the error on it.
func wantResult(tb testing.TB, u *url.URL, name, want string) {
	tb.Helper()
	if at := u.Scheme + "://" + u.Host + u.Path; at != betterauthtest.BaseURL+"/ciba" || u.Query().Get(name) != want || name == "status" && len(u.Query()) != 1 {
		tb.Errorf("sent to %s, want %s=%s", u, name, want)
	}
}

func wantError(tb testing.TB, r reply, status int, code string, reason *betterauth.Error) {
	tb.Helper()
	got := r.Decode[object](tb)
	if r.Status != status || got["error"] != code || reason != nil && got["error_description"] != reason.Message {
		tb.Errorf("answered with %d %s, want %d %s", r.Status, r.Body, status, code)
	}
}

func wantCallError(tb testing.TB, err error, code string, reason *betterauth.Error) {
	tb.Helper()
	if oauthprovider.ErrorCode(err) != code || reason != nil && !isCause(err, reason) {
		tb.Errorf("error %v, want %s", err, code)
	}
}

func claims(tb testing.TB, token string) object {
	tb.Helper()
	t, err := jose.DecodeUnverified[object](token)
	if err != nil {
		tb.Fatalf("%q is no JWT: %v", token, err)
	}
	return t.Claims
}

// row returns a request, or nil.
func (e *env) row(tb testing.TB, id string) *ciba.Request {
	tb.Helper()
	rows, err := e.DB().Find[ciba.Request](tb.Context(), db.Eq("id", id))
	if err != nil {
		tb.Fatal(err)
	}
	if len(rows) == 0 {
		return nil
	}
	return &rows[0]
}

func (e *env) patch(tb testing.TB, id string, set db.Patch) {
	tb.Helper()
	if _, err := e.DB().Update[ciba.Request](tb.Context(), set, db.Eq("id", id)); err != nil {
		tb.Fatal(err)
	}
}

func (e *env) expire(tb testing.TB, id string) {
	tb.Helper()
	e.patch(tb, id, db.Patch{"expiresAt": time.Now().Add(-time.Second)})
}

// decide records the decision of a page of the application.
func (e *env) decide(tb testing.TB, d ciba.Decision) error {
	tb.Helper()
	d.UserID, d.Status = cmp.Or(d.UserID, e.userID(tb, e.user)), cmp.Or(d.Status, ciba.Approved)
	_, err := e.p.API.Decide.Call(tb.Context(), d)
	return err
}

func (e *env) another(tb testing.TB) browser {
	tb.Helper()
	b := e.Client()
	b.SignUp(tb, betterauthtest.Credentials{Name: "Eve", Email: "eve@example.com", Password: "password-1234"})
	return b
}
