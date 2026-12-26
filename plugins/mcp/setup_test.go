package mcp_test

import (
	"context"
	"encoding/json/v2"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/mcp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const (
	resource = "https://api.example.com/mcp"
	callback = "https://client.example.com/callback"
	verifier = "verifier-0123456789-0123456789-0123456789-abc"

	metadataURL = "https://api.example.com/.well-known/oauth-protected-resource/mcp"
)

type (
	object  = map[string]any
	browser = *betterauthtest.Client
	reply   = *betterauthtest.Reply
	params  = map[string]string
)

func ptr[T any](v T) *T { return &v }

type env struct {
	*betterauthtest.Instance
	p    *mcp.Plugin
	user browser
	app  browser // has no cookies and no Origin, like a backend
}

type options struct {
	jwt     jwt.Config
	server  func(c *betterauth.Config)
	plugins []betterauth.Plugin // after the mcp plugin
}

func start(tb testing.TB, configure func(c *mcp.Config), opts ...options) *env {
	tb.Helper()
	var o options
	if len(opts) > 0 {
		o = opts[0]
	}
	c := mcp.Config{Resource: resource, Provider: oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}}
	if configure != nil {
		configure(&c)
	}
	e := &env{p: mcp.New(c)}
	e.Instance = betterauthtest.New(tb, func(bc *betterauth.Config) {
		bc.Plugins = append(append(bc.Plugins, jwt.New(o.jwt), e.p), o.plugins...)
		if o.server != nil {
			o.server(bc)
		}
	})
	e.user, e.app = e.SignedIn(tb), e.Client()
	return e
}

// withTools adds scopes and lets everybody give them to clients.
func withTools(c *mcp.Config) {
	c.Provider.Scopes = append(oauthprovider.DefaultScopes(), "tools:read", "tools:call", "tools:admin")
	c.Provider.AuthorizeClient = func(context.Context, oauthprovider.ClientAction) (bool, error) { return true, nil }
}

func anybody(c *mcp.Config) {
	c.Provider.Registration.Enabled, c.Provider.Registration.Anonymous = true, true
}

func backend(r *http.Request) {
	for name := range r.Header {
		if strings.HasPrefix(name, "Sec-") || name == "Origin" {
			delete(r.Header, name)
		}
	}
}

func (e *env) post(tb testing.TB, path string, form params, opts ...betterauthtest.RequestOption) reply {
	tb.Helper()
	body := url.Values{}
	for name, v := range form {
		body.Set(name, v)
	}
	return e.app.Post(tb, path, body, append([]betterauthtest.RequestOption{backend}, opts...)...)
}

func basic(id, secret string) betterauthtest.RequestOption {
	return betterauthtest.WithHeader("Authorization", oauth.EncodeBasicCredentials(id, secret))
}

// client creates one that needs no consent.
func (e *env) client(tb testing.TB, change func(in *oauthprovider.AdminCreateClientInput)) *oauthprovider.ClientInfo {
	tb.Helper()
	in := oauthprovider.AdminCreateClientInput{}
	in.RedirectURIs, in.SkipConsent = []string{callback}, ptr(true)
	if change != nil {
		change(&in)
	}
	c, err := e.p.API.AdminCreateClient.Call(tb.Context(), in, betterauth.WithHeader(e.user.Header()))
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

// machine returns an access token without a user.
func (e *env) machine(tb testing.TB, scope string, opts ...betterauthtest.RequestOption) string {
	tb.Helper()
	c := e.client(tb, func(in *oauthprovider.AdminCreateClientInput) {
		in.RedirectURIs, in.GrantTypes = nil, []string{oauth.GrantClientCredentials}
		in.MachineScopes = strings.Fields(scope)
	})
	form := params{"grant_type": "client_credentials", "resource": e.p.Resource(), "scope": scope}
	r := e.post(tb, "/oauth2/token", form, append(opts, basic(c.ClientID, c.Secret))...).Want(tb, 200)
	return r.Decode[oauthprovider.TokenResponse](tb).AccessToken
}

func authorizePath(id string, change params) string {
	q := url.Values{}
	base := params{
		"response_type": "code", "client_id": id, "redirect_uri": callback, "scope": "openid offline_access", "state": "state-1",
		"code_challenge": oauth.CodeChallenge(verifier), "code_challenge_method": "S256",
	}
	maps.Copy(base, change)
	for name, v := range base {
		q.Set(name, v)
	}
	return "/oauth2/authorize?" + q.Encode()
}

// code signs the user in to a client and returns the parameters it gets.
func (e *env) code(tb testing.TB, id string, change params) url.Values {
	tb.Helper()
	r := e.user.Open(tb, authorizePath(id, change)).Want(tb, 302)
	u, err := url.Parse(r.Location())
	if err == nil && u.Path == "/consent" {
		r = e.user.Post(tb, "/oauth2/consent", object{"accept": true, "oauth_query": u.RawQuery}).Want(tb, 200)
		u, err = url.Parse(r.Decode[oauthprovider.RedirectResult](tb).URL)
	}
	if err != nil || u.Query().Get("code") == "" {
		tb.Fatalf("no code but %s, %v", u, err)
	}
	return u.Query()
}

func exchange(code string, change params) params {
	form := params{"grant_type": "authorization_code", "code": code, "redirect_uri": callback, "code_verifier": verifier}
	maps.Copy(form, change)
	return form
}

// call sends a request to a protected handler.
func call(tb testing.TB, h http.Handler, headers ...string) *httptest.ResponseRecorder {
	tb.Helper()
	r := httptest.NewRequestWithContext(tb.Context(), "POST", resource, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// echo is an MCP server that answers with what it knows about the token.
var echo = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	token, ok := oauth.AccessTokenFrom(r.Context())
	if !ok {
		http.Error(w, "no token", 500)
		return
	}
	_ = json.MarshalWrite(w, object{"sub": token.Subject, "client": token.ClientID, "scopes": token.Scopes, "aud": token.Claims["aud"]}, json.Deterministic(true))
})

// unreachable fails the test when it is called.
func unreachable(tb testing.TB) http.Handler {
	return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { tb.Error("the handler was called") })
}

// wantRefused checks the answer to a request that did not reach the MCP server.
func wantRefused(tb testing.TB, w *httptest.ResponseRecorder, status int, message, challenge string) {
	tb.Helper()
	if got := w.Header().Get("WWW-Authenticate"); w.Code != status || got != challenge {
		tb.Errorf("status %d, want %d; challenge\n got %s\nwant %s", w.Code, status, got, challenge)
	}
	if got := w.Header().Get("Access-Control-Expose-Headers"); got != "WWW-Authenticate" {
		tb.Errorf("exposed headers are %q", got)
	}
	want := `{"jsonrpc":"2.0","error":{"code":-32000,"message":"` + message + `"},"id":null}`
	if got := w.Body.String(); got != want || w.Header().Get("Content-Type") != "application/json" {
		tb.Errorf("body\n got %s\nwant %s", got, want)
	}
}

var challengeParam = regexp.MustCompile(`([a-z_]+)="([^"]*)"`)

func challengeParams(challenge string) params {
	p := params{}
	for _, m := range challengeParam.FindAllStringSubmatch(challenge, -1) {
		p[m[1]] = m[2]
	}
	return p
}

func equalSets(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}
