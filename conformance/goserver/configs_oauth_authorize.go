package main

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// The configurations of ../reference/configs/oauth-authorize.ts.
func init() {
	pages := func(c oauthprovider.Config) *oauthprovider.Plugin {
		c.LoginPage, c.ConsentPage = "/login", "/consent"
		c.Registration.Enabled, c.Registration.Anonymous = true, true
		return oauthprovider.New(c)
	}
	register("oauth-par", func(env *Environment) betterauth.Config {
		return withPlugins(env, jwt.New(jwt.Config{}), pages(oauthprovider.Config{
			Registration: oauthprovider.Registration{
				Scopes: []string{"openid", "profile"}, AdditionalScopes: []string{"email", "offline_access"}, SecretExpiresIn: 30 * 24 * time.Hour,
			},
			PushedRequests: oauthprovider.PushedRequests{Enabled: true, ExpiresIn: 90 * time.Second},
			ResolveRequestURI: func(_ context.Context, u oauthprovider.RequestURI) (netx.Query, error) {
				if u.URI != "urn:app:hosted" {
					return nil, nil
				}
				return netx.Params("response_type", "code", "client_id", u.ClientID, "redirect_uri", "https://client.example.com/callback", "scope", "openid",
					"state", "hosted", "request_uri", u.URI, "code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method", "S256"), nil
			},
			BeforeAuthorization: func(_ context.Context, a oauthprovider.AuthorizationAttempt) (bool, error) {
				policy, ok := a.Query.Get("policy")
				if !ok || policy == "" {
					return false, nil
				}
				_, secret := a.Query.Get("client_secret")
				_, reference := a.Query.Get("request_uri")
				env.Send("policy", Message{"policy": policy, "pushed": a.Pushed, "session": a.Session != nil, "secret": secret, "reference": reference})
				switch policy {
				case "refuse":
					return false, oauthprovider.Error(http.StatusForbidden, "access_denied", "not from here")
				case "elsewhere":
					return false, betterauth.Redirect("https://app.example.com/step-up")
				}
				return policy == "recent" && a.Session != nil && time.Since(a.Session.Session.CreatedAt) > time.Minute, nil
			},
			AuthContext: oauthprovider.AuthContextConfig{
				Supported: []string{"0", "high"},
				Resolve: func(_ context.Context, in oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
					env.Send("authentication-context", Message{"requested": notNil(in.Requested), "amr": notNil(in.AMR)})
					if in.User.Email == "ada@example.com" {
						return oauthprovider.AuthContext{ACR: "high", AMR: []string{"pwd", "otp"}}, nil
					}
					return oauthprovider.AuthContext{}, nil
				},
			},
			ResponseFields: func(_ context.Context, in oauthprovider.Issuance) (map[string]any, error) {
				if in.Code == nil || in.Code.ServerData == nil {
					return nil, nil
				}
				return map[string]any{"row": in.Code.ServerData["row"]}, nil
			},
		}), &codePlugin{})
	})
	register("oauth-par-required", func(env *Environment) betterauth.Config {
		return withPlugins(env, jwt.New(jwt.Config{}), pages(oauthprovider.Config{
			RequireOpenID: true, PushedRequests: oauthprovider.PushedRequests{Enabled: true, Required: true},
		}))
	})
	register("oauth-consent", func(env *Environment) betterauth.Config {
		return withPlugins(env, jwt.New(jwt.Config{}), pages(oauthprovider.Config{
			Resources:         []oauthprovider.ResourceConfig{{Identifier: "https://api.example.com"}, {Identifier: "https://files.example.com"}},
			AnyClientResource: true,
			PostLogin: oauthprovider.PostLogin{
				Page: "/organization",
				Needed: func(_ context.Context, i oauthprovider.Interaction) (bool, error) {
					choose, _ := i.Query.Get("choose")
					return choose == "1" && !i.Continued, nil
				},
				Reference: func(_ context.Context, i oauthprovider.Interaction) (string, error) {
					id, _ := i.Query.Get("organization")
					chosen := "no consent"
					if i.Consent != nil {
						if chosen = i.Consent.ReferenceID; chosen != "" {
							id = chosen
						}
					}
					env.Send("reference", Message{"organization": notNil(i.Query.Values()["organization"]), "scopes": i.Scopes, "chosen": chosen})
					if id == "foreign" {
						return "", oauthprovider.Error(http.StatusForbidden, "access_denied", "not a member")
					}
					return id, nil
				},
			},
		}))
	})
	register("oauth-frontchannel", func(env *Environment) betterauth.Config {
		var clients atomic.Int64
		return withPlugins(env, jwt.New(jwt.Config{}), pages(oauthprovider.Config{
			GenerateClientID: func(context.Context) (string, error) { return fmt.Sprintf("client-%d", clients.Add(1)), nil },
			PairwiseSecret:   "pairwise-secret-0123456789-0123456789",
			Registration: oauthprovider.Registration{AllowEndSession: func(_ context.Context, n oauthprovider.NewClient) (bool, error) {
				return n.Document.Name == nil || *n.Document.Name != "Untrusted", nil
			}},
		}))
	})
}

func notNil(list []string) []string { return append([]string{}, list...) }

// codePlugin has an endpoint that issues codes without a redirect.
type codePlugin struct{}

type codeRequest struct {
	Parameters map[string]any `json:",embed"`
}

func (*codePlugin) ID() string { return "codes" }

func (*codePlugin) Register(reg *betterauth.Registry) error {
	provider := func() *oauthprovider.Plugin { p, _ := reg.Auth().Plugin[*oauthprovider.Plugin](); return p }
	query := func(in *codeRequest) netx.Query {
		var q netx.Query
		for name, v := range in.Parameters {
			if s, ok := v.(string); ok {
				q.Add(name, s)
			}
		}
		slices.SortFunc(q, func(a, b netx.Param) int { return len(a.Name) - len(b.Name) })
		return q
	}
	reg.Endpoint(
		betterauth.NewEndpoint(betterauth.Spec{Name: "issueCode", Methods: []string{http.MethodPost}, Path: "/codes/issue", Use: []betterauth.Middleware{betterauth.NeedSession}},
			func(ctx context.Context, r *betterauth.Request, in *codeRequest) (map[string]string, error) {
				issued, err := provider().IssueCode(ctx, r, oauthprovider.CodeInput{Query: query(in), Session: r.Session(), AMR: []string{"pwd"}, ServerData: map[string]any{"row": "row-1"}})
				if err != nil {
					return nil, err
				}
				return map[string]string{"code": issued.Code, "redirectURL": issued.RedirectURL}, nil
			}),
		betterauth.NewEndpoint(betterauth.Spec{Name: "checkCode", Methods: []string{http.MethodPost}, Path: "/codes/check"},
			func(ctx context.Context, r *betterauth.Request, in *codeRequest) (map[string]string, error) {
				checked, err := provider().CheckAuthorization(ctx, r, query(in))
				if err != nil {
					return nil, err
				}
				scope, _ := checked.Query.Get("scope")
				return map[string]string{"scope": scope, "client": checked.Client.ClientID}, nil
			}),
	)
	return nil
}
