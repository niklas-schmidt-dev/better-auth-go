package oauthprovider_test

import (
	"cmp"
	"context"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const (
	callback = "https://rp.example.com/callback"
	verifier = "verifier-0123456789-0123456789-0123456789-abc"
	api      = "https://api.example.com"
)

type (
	browser = *betterauthtest.Client
	reply   = *betterauthtest.Reply
	config  = oauthprovider.Config
	params  map[string]string
)

// env is a server with the provider and a signed-in user.
type env struct {
	*betterauthtest.Instance
	p    *oauthprovider.Plugin
	user browser
	app  browser // has no cookies and no Origin, like a backend
}

type options struct {
	jwt     jwt.Config
	server  func(c *betterauth.Config)
	noUser  bool
	on      betterauthtest.Database
	second  bool                // the database has a server already
	plugins []betterauth.Plugin // before the provider
}

func start(tb testing.TB, configure func(c *config), opts ...options) *env {
	tb.Helper()
	var o options
	if len(opts) > 0 {
		o = opts[0]
	}
	c := config{LoginPage: "/login", ConsentPage: "/consent"}
	if configure != nil {
		configure(&c)
	}
	e := &env{p: oauthprovider.New(c)}
	e.Instance = betterauthtest.Options{Database: o.on, DisableTestUser: o.second, DisableMigration: o.second}.New(tb, func(bc *betterauth.Config) {
		if !c.OpaqueTokens {
			bc.Plugins = append(bc.Plugins, jwt.New(o.jwt))
		}
		bc.Plugins = append(append(bc.Plugins, o.plugins...), e.p)
		if o.server != nil {
			o.server(bc)
		}
	})
	if !o.noUser {
		e.user = e.SignIn(tb)
	}
	e.app = e.Client()
	return e
}

func ptr[T any](v T) *T { return &v }

func as(b browser) betterauth.CallOption { return betterauth.WithHeader(b.Header()) }

// client creates a client that needs no consent. Without changes it is a
// confidential one with one redirect URI.
func (e *env) client(tb testing.TB, change ...func(in *oauthprovider.AdminCreateClientInput)) *oauthprovider.ClientInfo {
	tb.Helper()
	in := oauthprovider.AdminCreateClientInput{}
	in.RedirectURIs, in.SkipConsent = []string{callback}, ptr(true)
	for _, f := range change {
		f(&in)
	}
	c, err := e.p.API.AdminCreateClient.Call(tb.Context(), in, as(e.user))
	if err != nil {
		tb.Fatal(err)
	}
	return &c
}

type clientInput = oauthprovider.AdminCreateClientInput

func needsConsent(in *clientInput) { in.SkipConsent = nil }
func public(in *clientInput)       { in.AuthMethod = ptr("none") }
func noPKCE(in *clientInput)       { in.RequirePKCE = ptr(false) }
func machine(scopes ...string) func(in *clientInput) {
	return func(in *clientInput) {
		in.GrantTypes, in.MachineScopes = []string{oauth.GrantClientCredentials}, scopes
		in.RedirectURIs = nil
	}
}

// withScopes adds scopes and lets everybody give them to clients.
func withScopes(scopes ...string) func(c *config) {
	return func(c *config) {
		c.Scopes = append(oauthprovider.DefaultScopes(), scopes...)
		c.AuthorizeClient = func(context.Context, oauthprovider.ClientAction) (bool, error) { return true, nil }
	}
}

func linked(resources ...string) func(in *clientInput) {
	return func(in *clientInput) {
		for _, r := range resources {
			in.Resources = append(in.Resources, oauthprovider.ResourceURI(r))
		}
	}
}

func authorizePath(c *oauthprovider.ClientInfo, change params) string {
	q := url.Values{}
	base := params{
		"response_type": "code", "client_id": c.ClientID, "redirect_uri": callback, "scope": "openid", "state": "state-1",
		"code_challenge": oauth.CodeChallenge(verifier), "code_challenge_method": "S256",
	}
	maps.Copy(base, change)
	for name, v := range base {
		if v == "-" { // left out
			continue
		}
		for part := range strings.SplitSeq(v, "|") {
			q.Add(name, part)
		}
	}
	return "/oauth2/authorize?" + q.Encode()
}

// open sends an authorization request and returns where the browser is sent.
func (e *env) open(tb testing.TB, b browser, c *oauthprovider.ClientInfo, change params) *url.URL {
	tb.Helper()
	return target(tb, b.Open(tb, authorizePath(c, change)))
}

func target(tb testing.TB, r reply) *url.URL {
	tb.Helper()
	to := r.Location()
	if to == "" && r.Status == http.StatusOK {
		to = r.Decode[oauthprovider.RedirectResult](tb).URL
	}
	u, err := url.Parse(to)
	if err != nil || to == "" {
		tb.Fatalf("no redirect but %d %s", r.Status, r.Body)
	}
	return u
}

func page(u *url.URL) string {
	if u.Host == "" {
		return u.Path
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func wantPage(tb testing.TB, u *url.URL, want string) *url.URL {
	tb.Helper()
	if page(u) != want {
		tb.Fatalf("sent to %s, want %s", u, want)
	}
	return u
}

func wantQuery(tb testing.TB, u *url.URL, want params) {
	tb.Helper()
	for name, v := range want {
		if got := u.Query().Get(name); got != v {
			tb.Errorf("%s: %s is %q, want %q", page(u), name, got, v)
		}
	}
}

// code runs an authorization request that needs no interaction.
func (e *env) code(tb testing.TB, c *oauthprovider.ClientInfo, change params) string {
	tb.Helper()
	u := e.open(tb, e.user, c, change)
	code := u.Query().Get("code")
	if code == "" {
		tb.Fatalf("no code but %s", u)
	}
	return code
}

type form map[string]string

// post sends a form of a client, with its credentials in the header unless the
// form has some.
func (e *env) post(tb testing.TB, path string, c *oauthprovider.ClientInfo, f form, opts ...betterauthtest.RequestOption) reply {
	tb.Helper()
	body := url.Values{}
	for name, v := range f {
		if v == "-" {
			continue
		}
		for part := range strings.SplitSeq(v, "|") {
			body.Add(name, part)
		}
	}
	if c != nil {
		if c.Secret == "" {
			if _, ok := f["client_id"]; !ok && !body.Has("client_assertion") {
				body.Set("client_id", c.ClientID)
			}
		} else if !body.Has("client_secret") {
			opts = append([]betterauthtest.RequestOption{basic(c)}, opts...)
		}
	}
	return e.app.Post(tb, path, body, append([]betterauthtest.RequestOption{backend}, opts...)...)
}

// backend removes what browsers add to requests.
func backend(r *http.Request) {
	for name := range r.Header {
		if strings.HasPrefix(name, "Sec-") || name == "Origin" {
			delete(r.Header, name)
		}
	}
}

func basic(c *oauthprovider.ClientInfo) betterauthtest.RequestOption {
	return betterauthtest.WithHeader("Authorization", oauth.EncodeBasicCredentials(c.ClientID, c.Secret))
}

func withToken(token string) betterauthtest.RequestOption {
	return betterauthtest.WithHeader("Authorization", "Bearer "+token)
}

func (e *env) token(tb testing.TB, c *oauthprovider.ClientInfo, f form, opts ...betterauthtest.RequestOption) reply {
	tb.Helper()
	r := e.post(tb, "/oauth2/token", c, f, opts...)
	if r.Status == http.StatusOK || r.Status == http.StatusUnauthorized {
		wantNoStore(tb, r)
	}
	return r
}

func wantNoStore(tb testing.TB, r reply) {
	tb.Helper()
	if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Pragma") != "no-cache" {
		tb.Errorf("an answer with status %d may be cached: %v", r.Status, r.Header)
	}
}

func exchange(code string, change ...form) form {
	f := form{"grant_type": "authorization_code", "code": code, "redirect_uri": callback, "code_verifier": verifier}
	for _, c := range change {
		maps.Copy(f, c)
	}
	return f
}

func refresh(token string, change ...form) form {
	f := form{"grant_type": "refresh_token", "refresh_token": token}
	for _, c := range change {
		maps.Copy(f, c)
	}
	return f
}

// tokens is the token response with everything as sent.
type tokens = oauthprovider.TokenResponse

func decodeTokens(tb testing.TB, r reply) *tokens {
	tb.Helper()
	return ptr(r.Want(tb, http.StatusOK).Decode[tokens](tb))
}

// grant runs the whole flow and returns the tokens.
func (e *env) grant(tb testing.TB, c *oauthprovider.ClientInfo, change params) *tokens {
	tb.Helper()
	f := exchange(e.code(tb, c, change))
	if v, ok := change["code_challenge"]; ok && v == "-" {
		f["code_verifier"] = "-"
	}
	if v, ok := change["redirect_uri"]; ok {
		f["redirect_uri"] = v
	}
	return decodeTokens(tb, e.token(tb, c, f))
}

// wantError checks an answer in the format of RFC 6749 §5.2. An empty
// description is not compared.
func wantError(tb testing.TB, r reply, status int, code, description string) reply {
	tb.Helper()
	r.Want(tb, status)
	body := r.Decode[map[string]any](tb)
	if got, _ := body["error"].(string); got != code {
		tb.Errorf("error is %q, want %q: %s", got, code, r.Body)
	}
	if got, _ := body["error_description"].(string); description != "" && got != description {
		tb.Errorf("description is %q, want %q", got, description)
	}
	return r
}

// wantCallError checks the error of a call from Go.
func wantCallError(tb testing.TB, err error, status int, code string) {
	tb.Helper()
	e, ok := err.(*betterauth.Error)
	if !ok || e.Status != status || oauthprovider.ErrorCode(err) != code {
		tb.Errorf("error is %v (%q), want status %d and code %q", err, oauthprovider.ErrorCode(err), status, code)
	}
}

func claimsOf(tb testing.TB, token string) map[string]any {
	tb.Helper()
	t, err := jose.DecodeUnverified[map[string]any](token)
	if err != nil {
		tb.Fatalf("%q is no JWT: %v", token, err)
	}
	return t.Claims
}

func headerOf(tb testing.TB, token string) jose.Header {
	tb.Helper()
	h, err := jose.ParseHeader(token)
	if err != nil {
		tb.Fatal(err)
	}
	return h
}

func (e *env) userID(tb testing.TB) string {
	tb.Helper()
	return e.user.Get(tb, "/get-session").Decode[betterauth.SessionUser](tb).User.ID
}

func (e *env) sessionID(tb testing.TB) string {
	tb.Helper()
	return e.user.Get(tb, "/get-session").Decode[betterauth.SessionUser](tb).Session.ID
}

func (e *env) userInfo(tb testing.TB, token string, opts ...betterauthtest.RequestOption) reply {
	tb.Helper()
	return e.app.Get(tb, "/oauth2/userinfo", append([]betterauthtest.RequestOption{backend, withToken(token)}, opts...)...)
}

func (e *env) introspect(tb testing.TB, c *oauthprovider.ClientInfo, token string, change ...form) map[string]any {
	tb.Helper()
	f := form{"token": token}
	for _, c := range change {
		maps.Copy(f, c)
	}
	return e.post(tb, "/oauth2/introspect", c, f).Want(tb, http.StatusOK).Decode[map[string]any](tb)
}

func count[T db.Model](tb testing.TB, e *env, where ...db.Query) int {
	tb.Helper()
	n, err := e.DB().Count[T](tb.Context(), where...)
	if err != nil {
		tb.Fatal(err)
	}
	return n
}

func only[T db.Model](tb testing.TB, e *env, where ...db.Query) *T {
	tb.Helper()
	rows, err := e.DB().Find[T](tb.Context(), where...)
	if err != nil {
		tb.Fatal(err)
	}
	if len(rows) != 1 {
		tb.Fatalf("%d rows of %T, want one", len(rows), *new(T))
	}
	return &rows[0]
}

func patch[T db.Model](tb testing.TB, e *env, set db.Patch, where ...db.Query) {
	tb.Helper()
	n, err := e.DB().UpdateAll[T](tb.Context(), set, append(where, db.Everything())...)
	if err != nil || n == 0 {
		tb.Fatalf("changed %d rows: %v", n, err)
	}
}

func remove[T db.Model](tb testing.TB, e *env, where ...db.Query) {
	tb.Helper()
	if _, err := e.DB().Delete[T](tb.Context(), append(where, db.Everything())...); err != nil {
		tb.Fatal(err)
	}
}

// signUpAnother returns the browser of another user.
func (e *env) signUpAnother(tb testing.TB, email string) browser {
	tb.Helper()
	b := e.Client()
	b.SignUp(tb, betterauthtest.Credentials{Name: "Another User", Email: email, Password: "password-1234"})
	return b
}

func same(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func audience(claims map[string]any) []string {
	switch v := claims["aud"].(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, s := range v {
			out = append(out, s.(string))
		}
		return out
	}
	return nil
}

func within(got, want, tolerance time.Duration) bool { return (got - want).Abs() <= tolerance }

func or(a, b string) string { return cmp.Or(a, b) }
