package main

import (
	"context"
	"net/http"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/ciba"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/mcp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// The configurations of ../reference/configs/oauth-delegation.ts.
func init() {
	const (
		api, files, tools = "https://api.example.com", "https://files.example.com", "https://tools.example.com"
		strong            = "urn:example:acr:strong"
		pairwiseSecret    = "pairwise-secret-0123456789-0123456789"
	)
	settings := func(c oauthprovider.Config) oauthprovider.Config {
		c.LoginPage, c.ConsentPage = "/login", "/consent"
		c.Scopes = append(oauthprovider.DefaultScopes(), "items:read", "items:write")
		c.Registration.Enabled, c.Registration.Anonymous = true, true
		c.AuthorizeClient = func(context.Context, oauthprovider.ClientAction) (bool, error) { return true, nil }
		return c
	}
	notify := func(env *Environment) func(context.Context, ciba.Notification) error {
		return func(_ context.Context, n ciba.Notification) error {
			b, err := jsonx.Marshal(n.Pending)
			if err != nil {
				return err
			}
			var m Message
			if err := jsonx.Unmarshal(b, &m); err != nil {
				return err
			}
			if m["to"] = n.User.Email; n.URL != "" {
				m["url"] = n.URL
			}
			env.Send("ciba-request", m)
			return nil
		}
	}
	type details = map[string]func(context.Context, ciba.DetailInput) (bool, error)
	payment := func(_ context.Context, d ciba.DetailInput) (bool, error) {
		for name := range d.Detail.Extra {
			if name != "amount" {
				return false, nil
			}
		}
		return d.Detail.DataTypes == nil && d.Detail.Privileges == nil && d.Detail.Identifier == "", nil
	}

	register("ciba", func(env *Environment) betterauth.Config {
		return withPlugins(env, jwt.New(jwt.Config{}), oauthprovider.New(settings(oauthprovider.Config{
			AnyClientResource: true,
			Resources:         []oauthprovider.ResourceConfig{{Identifier: api}, {Identifier: files}, {Identifier: tools, AllowedScopes: []string{"items:read"}}},
			AuthContext: oauthprovider.AuthContextConfig{
				Supported: []string{"0", strong},
				Resolve: func(_ context.Context, in oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
					if slices.Contains(in.Requested, strong) {
						return oauthprovider.AuthContext{ACR: strong, AMR: []string{"pwd", "otp"}}, nil
					}
					return oauthprovider.AuthContext{}, nil
				},
			},
		})), ciba.New(ciba.Config{
			ResultPage: "/ciba", Modes: []ciba.Mode{ciba.Poll, ciba.Ping}, Notify: notify(env),
			Actor: func(_ context.Context, in ciba.ActorInput) (*oauthprovider.Actor, error) {
				switch text(in.Client.Name) {
				case "Agent":
					return &oauthprovider.Actor{Subject: in.Client.ClientID, Kind: oauthprovider.ActorService, Extra: map[string]any{"version": 2}}, nil
				case "Nameless":
					return &oauthprovider.Actor{}, nil
				case "Stranger":
					return nil, oauthprovider.Error(http.StatusForbidden, "access_denied", "unknown agent")
				}
				return nil, nil
			},
			Details: details{"payment": payment, "account": func(context.Context, ciba.DetailInput) (bool, error) { return true, nil }},
		}))
	})
	register("ciba-own-page", func(env *Environment) betterauth.Config {
		var plugin *ciba.Plugin
		plugin = ciba.New(ciba.Config{
			ApprovalPage: "/approve?ciba_request_id=stale&from=mail", ExpiresIn: time.Minute, Interval: 2 * time.Second, Notify: notify(env),
			FindUser: func(ctx context.Context, h ciba.Hint) (*betterauth.User, error) {
				return plugin.Auth().Users.ByEmail(ctx, h.Value+"@example.com")
			},
		})
		return withPlugins(env, jwt.New(jwt.Config{}), oauthprovider.New(settings(oauthprovider.Config{
			AnyClientResource: true, Resources: []oauthprovider.ResourceConfig{{Identifier: api}},
		})), plugin)
	})
	register("ciba-documents", func(env *Environment) betterauth.Config {
		c := settings(oauthprovider.Config{PushedRequests: oauthprovider.PushedRequests{Enabled: true}})
		c.Registration = oauthprovider.Registration{AllowEndSession: func(context.Context, oauthprovider.NewClient) (bool, error) { return true, nil }}
		c.AuthorizeClient = nil
		return withPlugins(env, jwt.New(jwt.Config{}), oauthprovider.New(c),
			ciba.New(ciba.Config{DisableApprovalLink: true, Notify: func(context.Context, ciba.Notification) error { return nil }, Details: details{"payment": payment}}),
			cimd.New(cimd.Config{
				Transport: env.HTTPClient.Transport, RevalidateAfter: -1,
				Limits: cimd.Limits{RetryInterval: -1, PerMinute: 4, PerOriginPerMinute: 3},
				AllowDocument: func(_ context.Context, id string) (bool, error) {
					u, err := netx.ParseURL(id)
					return err == nil && u.Hostname != "blocked.example.net", err
				},
			}))
	})

	exchange := func(c oauthprovider.Config, x oauthprovider.TokenExchangeConfig) func(env *Environment) betterauth.Config {
		return func(env *Environment) betterauth.Config {
			c, x := settings(c), x
			c.Resources = []oauthprovider.ResourceConfig{{Identifier: tools, AccessTokenExpiresIn: time.Minute}, {Identifier: api}, {Identifier: files}}
			c.AccessTokenClaims = func(_ context.Context, in oauthprovider.ClaimsInput) (map[string]any, error) {
				if may := in.Client.Metadata["may_act"]; may != nil {
					return map[string]any{"may_act": may}, nil
				}
				return nil, nil
			}
			x.Allow = func(_ context.Context, e oauthprovider.Exchange) (bool, error) {
				actor := ""
				if e.Actor != nil {
					if actor = "service"; e.Actor.User != nil {
						actor = e.Actor.User.Email
					}
				}
				env.Send("exchange", Message{
					"client": text(e.Client.Name), "user": e.User.Email, "issuedTo": e.Subject.Text("client_id"), "resources": e.Resources, "scopes": notNil(e.Scopes), "actor": actor, "act": e.Act,
				})
				return text(e.Client.Name) != "Refused", nil
			}
			plugins := []betterauth.Plugin{oauthprovider.New(c), oauthprovider.NewTokenExchange(x)}
			if !c.OpaqueTokens {
				plugins = append([]betterauth.Plugin{jwt.New(jwt.Config{})}, plugins...)
			}
			return withPlugins(env, plugins...)
		}
	}
	delegation := oauthprovider.TokenExchangeConfig{
		MaxActors: 2, PublicClients: true,
		ActorClaims: func(context.Context, oauthprovider.Exchange) (map[string]any, error) {
			return map[string]any{"level": "high", "sub": "forged", "iss": "https://evil.example.com"}, nil
		},
	}
	register("oauth-exchange", exchange(oauthprovider.Config{}, delegation))
	register("oauth-exchange-pairwise", exchange(oauthprovider.Config{PairwiseSecret: pairwiseSecret, PairwiseAccessTokens: true}, delegation))
	register("oauth-exchange-opaque", exchange(oauthprovider.Config{OpaqueTokens: true}, oauthprovider.TokenExchangeConfig{}))

	register("mcp-records", func(env *Environment) betterauth.Config {
		const resource = "https://api.example.com/mcp"
		c := settings(oauthprovider.Config{
			Resources:      []oauthprovider.ResourceConfig{{Identifier: resource, AccessTokenFormat: oauthprovider.FormatOpaque}},
			PairwiseSecret: pairwiseSecret, DPoP: oauthprovider.DPoP{Nonce: oauthprovider.DPoPNonce{Required: true}},
		})
		c.Scopes = append(c.Scopes, "tools:call")
		server := mcp.New(mcp.Config{Resource: resource, Provider: c})
		return withPlugins(env, jwt.New(jwt.Config{Issuer: "https://id.example.com/tenant/"}), server, &mcpServer{plugin: server})
	})
}
