package main

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/mcp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

func init() {
	register("mcp", func(env *Environment) betterauth.Config {
		server := mcp.New(mcp.Config{
			Resource: "https://api.example.com/mcp",
			Provider: oauthprovider.Config{
				LoginPage: "/login", ConsentPage: "/consent", Scopes: append(oauthprovider.DefaultScopes(), "tools:call"),
				Registration: oauthprovider.Registration{Enabled: true, Anonymous: true},
			},
		})
		return withPlugins(env, jwt.New(jwt.Config{}), server,
			cimd.New(cimd.Config{Transport: env.HTTPClient.Transport, Profile: cimd.ProfileMCP}), &mcpServer{plugin: server})
	})
	register("cimd", func(env *Environment) betterauth.Config {
		host := func(url string) string {
			if u, err := netx.ParseURL(url); err == nil {
				return u.Hostname
			}
			return ""
		}
		message := func(e cimd.Event) Message {
			return Message{"clientId": e.Client.ClientID, "name": text(e.Document.Name)}
		}
		return withPlugins(env, jwt.New(jwt.Config{}), oauthprovider.New(oauthprovider.Config{
			LoginPage: "/login", ConsentPage: "/consent", Scopes: append(oauthprovider.DefaultScopes(), "items:read"),
		}), cimd.New(cimd.Config{
			Transport: env.HTTPClient.Transport, RevalidateAfter: -1, StaleIfError: time.Hour,
			Limits:        cimd.Limits{RetryInterval: -1, PerMinute: 1000, PerOriginPerMinute: 1000},
			AllowDocument: func(_ context.Context, id string) (bool, error) { return host(id) != "blocked.example.net", nil },
			AllowKeysURI:  func(_ context.Context, _, uri string) (bool, error) { return host(uri) == "keys.example.org", nil },
			OnCreated: func(_ context.Context, e cimd.Event) error {
				env.Send("client-created", message(e))
				return nil
			},
			OnRefreshed: func(_ context.Context, e cimd.Event) error {
				m := message(e)
				m["before"] = text(e.Previous.Name)
				env.Send("client-refreshed", m)
				return nil
			},
		}))
	})
}

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// mcpServer is mcpServer in ../reference/configs/enterprise.ts.
type mcpServer struct {
	plugin *mcp.Plugin
	mux    http.ServeMux
}

func (*mcpServer) ID() string { return "mcp-server" }

func (s *mcpServer) Register(reg *betterauth.Registry) error {
	reg.OnInit(func(context.Context) error {
		for path, scopes := range map[string][]string{"/mcp": nil, "/mcp/tools": {"tools:call"}, "/mcp/admin": nil} {
			v, err := s.plugin.AccessTokenVerifier(oauth.AccessTokenConfig{Scopes: scopes, ChallengeScopes: []string{"tools:call"}})
			if err != nil {
				return err
			}
			s.mux.Handle(path, v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if path == "/mcp/admin" {
					v.WriteError(w, r, oauth.InsufficientScope("this tool is for administrators", "tools:admin"))
					return
				}
				token, _ := oauth.AccessTokenFrom(r.Context())
				user := "undefined"
				if token.Subject != "" {
					user = "string"
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.MarshalWrite(w, map[string]any{"client": token.ClientID, "scope": token.Claims["scope"], "user": user})
			})))
		}
		return nil
	})
	reg.OnRequest(func(_ context.Context, r *http.Request) (*http.Request, *betterauth.Response, error) {
		h, pattern := s.mux.Handler(r)
		if pattern == "" {
			return nil, nil, nil
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return nil, &betterauth.Response{Status: w.Code, Header: w.Header(), Body: w.Body.Bytes()}, nil
	})
	return nil
}
