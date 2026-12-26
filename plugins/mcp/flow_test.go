package mcp_test

import (
	"encoding/json/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/mcp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// agent is an MCP client. All it knows at first is the URL of the MCP server; the
// rest it learns from what it is told there, as the specification asks for.
type agent struct {
	e        *env
	document string // the URL of its own metadata document, if it has one

	resource oauthprovider.ResourceMetadata
	server   oauthprovider.ServerMetadata
	client   oauthprovider.ClientInfo
	scopes   []string // granted ones
	tokens   oauthprovider.TokenResponse
}

// call asks the MCP server for something.
func (a *agent) call(t *testing.T, method string) reply {
	t.Helper()
	body := object{"jsonrpc": "2.0", "id": 1, "method": method}
	return a.e.app.Post(t, resource, body, backend, func(r *http.Request) {
		r.Header.Set("Mcp-Method", method)
		if a.tokens.AccessToken != "" {
			r.Header.Set("Authorization", "Bearer "+a.tokens.AccessToken)
		}
	})
}

// authorize follows a refusal: it finds the authorization server, becomes known
// there, and asks the user for the scopes.
func (a *agent) authorize(t *testing.T, refusal reply) {
	t.Helper()
	challenge := challengeParams(refusal.Header.Get("WWW-Authenticate"))
	a.resource = a.e.app.Get(t, challenge["resource_metadata"]).Want(t, 200).Decode[oauthprovider.ResourceMetadata](t)
	issuer, err := url.Parse(a.resource.AuthorizationServers[0])
	if err != nil || a.resource.Resource != resource {
		t.Fatalf("metadata %+v, %v", a.resource, err)
	}
	a.server = a.e.app.Get(t, issuer.Scheme+"://"+issuer.Host+"/.well-known/oauth-authorization-server"+issuer.Path).Want(t, 200).Decode[oauthprovider.ServerMetadata](t)
	if a.server.Issuer != issuer.String() || !a.server.IssuerInResponse {
		t.Fatalf("metadata %+v", a.server)
	}
	if a.client.ClientID == "" {
		a.register(t)
	}
	for scope := range strings.FieldsSeq(challenge["scope"]) {
		if !slices.Contains(a.scopes, scope) {
			a.scopes = append(a.scopes, scope)
		}
	}
	if !slices.Contains(a.scopes, "offline_access") {
		a.scopes = append(a.scopes, "offline_access")
	}
	answer := a.e.code(t, a.client.ClientID, params{"scope": strings.Join(a.scopes, " "), "resource": resource})
	if answer.Get("iss") != a.server.Issuer {
		t.Errorf("answer of %s", answer.Get("iss"))
	}
	a.token(t, exchange(answer.Get("code"), nil))
}

func (a *agent) register(t *testing.T) {
	t.Helper()
	if a.document != "" && a.server.Extra["client_id_metadata_document_supported"] == true {
		a.client.ClientID = a.document
		return
	}
	in := object{"client_name": "Agent", "redirect_uris": []string{callback}, "token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}}
	a.client = a.e.app.Post(t, strings.TrimPrefix(a.server.RegistrationEndpoint, a.e.BaseURL), in, backend).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
}

func (a *agent) token(t *testing.T, form params) {
	t.Helper()
	form["client_id"], form["resource"] = a.client.ClientID, resource
	a.tokens = a.e.post(t, strings.TrimPrefix(a.server.TokenEndpoint, a.e.BaseURL), form).Want(t, 200).Decode[oauthprovider.TokenResponse](t)
}

func (a *agent) refresh(t *testing.T) {
	t.Helper()
	before := a.tokens.AccessToken
	a.token(t, params{"grant_type": "refresh_token", "refresh_token": a.tokens.RefreshToken})
	if a.tokens.AccessToken == before || a.tokens.RefreshToken == "" {
		t.Errorf("tokens %+v", a.tokens)
	}
}

// TestFlow goes the way of an MCP client, from the first refusal to a tool that
// needs another scope.
func TestFlow(t *testing.T) {
	t.Parallel()
	const documentURL = "https://client.example.com/oauth/client.json"
	for name, known := range map[string]bool{"registration": false, "metadata document": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fetched := 0
			documents := cimd.New(cimd.Config{Profile: cimd.ProfileMCP, Limits: cimd.Limits{RetryInterval: -1}, Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
				fetched++
				h := http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-cache"}, "Etag": {`"v1"`}}
				if r.Header.Get("If-None-Match") == `"v1"` {
					return &http.Response{StatusCode: 304, Header: h, Body: http.NoBody}, nil
				}
				b, err := json.Marshal(object{
					"client_id": documentURL, "client_name": "Agent", "redirect_uris": []string{callback}, "token_endpoint_auth_method": "none",
					"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
				})
				return &http.Response{StatusCode: 200, Header: h, Body: body{strings.NewReader(string(b))}, ContentLength: int64(len(b))}, err
			})})
			var o options
			if known {
				o.plugins = []betterauth.Plugin{documents}
			}
			e := start(t, func(c *mcp.Config) {
				c.Provider.Scopes = append(oauthprovider.DefaultScopes(), "tools:read", "tools:call")
				if !known {
					anybody(c)
				}
			}, o)

			// The MCP server is on another host. One of its methods needs more.
			protect := func(scope string) http.Handler {
				h, err := e.p.Protect(echo, scope)
				if err != nil {
					t.Fatal(err)
				}
				return h
			}
			base, tools := protect("tools:read"), protect("tools:call")
			mux := http.NewServeMux()
			mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Mcp-Method") == "tools/call" {
					tools.ServeHTTP(w, r)
				} else {
					base.ServeHTTP(w, r)
				}
			})
			mux.Handle("/.well-known/", e)
			e.Network.Handle("api.example.com", mux)

			a := &agent{e: e, document: documentURL}
			a.authorize(t, a.call(t, "server/discover").Want(t, 401))
			if !slices.Equal(a.resource.Scopes, []string{"tools:read", "tools:call"}) {
				t.Errorf("metadata %+v", a.resource)
			}
			if known != (a.client.ClientID == documentURL) || known == (a.server.RegistrationEndpoint != "") {
				t.Errorf("client %s, metadata %+v", a.client.ClientID, a.server)
			}
			if a.tokens.Scope != "tools:read offline_access" {
				t.Errorf("scope %q", a.tokens.Scope)
			}
			a.call(t, "tools/list").Want(t, 200)

			refusal := a.call(t, "tools/call").Want(t, 403)
			if c := challengeParams(refusal.Header.Get("WWW-Authenticate")); c["error"] != "insufficient_scope" || c["scope"] != "tools:call" {
				t.Errorf("challenge %v", c)
			}
			a.authorize(t, refusal)
			if a.tokens.Scope != "tools:read offline_access tools:call" {
				t.Errorf("scope %q", a.tokens.Scope)
			}
			got := a.call(t, "tools/call").Want(t, 200).Decode[object](t)
			if got["client"] != a.client.ClientID || got["aud"] != resource {
				t.Errorf("answer %v", got)
			}
			a.refresh(t)
			a.call(t, "tools/call").Want(t, 200)

			links, err := e.DB().Find[oauthprovider.ClientResource](t.Context(), db.Eq("clientId", a.client.ClientID))
			if err != nil || len(links) != 1 || links[0].ResourceID != resource {
				t.Errorf("links %+v, %v", links, err)
			}
			if !known {
				return
			}
			// A second device of the user. The consent is there already, so the
			// document is asked for when the code is requested and when it is used.
			before := fetched
			other := &agent{e: e, document: documentURL}
			other.authorize(t, other.call(t, "tools/list").Want(t, 401))
			if fetched == before || other.tokens.AccessToken == "" {
				t.Errorf("%d requests for the document", fetched-before)
			}
		})
	}
}

type body struct{ *strings.Reader }

func (body) Close() error { return nil }

// TestSeveralServers gives each server keys of its own.
func TestSeveralServers(t *testing.T) {
	t.Parallel()
	first, second := start(t, withTools), start(t, withTools)
	protect := func(e *env) http.Handler {
		h, err := e.p.Protect(echo)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	a, b := protect(first), protect(second)
	ofFirst, ofSecond := first.machine(t, "tools:read"), second.machine(t, "tools:read")
	for _, tc := range []struct {
		handler http.Handler
		token   string
		status  int
	}{{a, ofFirst, 200}, {b, ofSecond, 200}, {a, ofFirst, 200}, {a, ofSecond, 401}, {b, ofFirst, 401}} {
		if w := call(t, tc.handler, "Authorization", "Bearer "+tc.token); w.Code != tc.status {
			t.Errorf("status %d, want %d: %s", w.Code, tc.status, w.Body)
		}
	}
}

// TestDynamicBaseURL needs to be told the issuer.
func TestDynamicBaseURL(t *testing.T) {
	t.Parallel()
	p := mcp.New(mcp.Config{Resource: resource, Provider: oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}})
	tokens := jwt.New(jwt.Config{})
	betterauthtest.New(t, func(c *betterauth.Config) {
		c.BaseURL, c.DynamicBaseURL = "", &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"*.example.com"}}
		c.Plugins = append(c.Plugins, tokens, p)
	})
	if _, err := p.Protect(echo); err == nil {
		t.Error("no error without an issuer")
	}
	const issuer = "https://auth.example.com/api/auth"
	c := oauth.AccessTokenConfig{}
	c.Expect.Issuers = []string{issuer}
	v, err := p.AccessTokenVerifier(c)
	if err != nil {
		t.Fatal(err)
	}
	// The records cannot be used, since only a request says which server they are of.
	claims := object{"iss": issuer, "aud": resource, "sub": "user", "azp": "client", "exp": time.Now().Add(time.Minute).Unix()}
	token, err := tokens.Sign(t.Context(), claims, jwt.SignOptions{Type: "at+jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if w := call(t, v.RequireToken(echo), "Authorization", "Bearer "+token); w.Code != 200 {
		t.Errorf("status %d, body %s", w.Code, w.Body)
	}
}
