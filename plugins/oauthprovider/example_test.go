package oauthprovider_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// A server that signs users in to other applications and protects an API of its
// own.
func Example() {
	const files = "https://api.example.com/files"
	provider := oauthprovider.New(oauthprovider.Config{
		LoginPage:   "/login",
		ConsentPage: "/consent",
		Scopes:      append(oauthprovider.DefaultScopes(), "files:read"),
		Resources:   []oauthprovider.ResourceConfig{{Identifier: files, Name: "Files", AccessTokenExpiresIn: 10 * time.Minute}},
		AuthorizeClient: func(_ context.Context, a oauthprovider.ClientAction) (bool, error) {
			return a.User != nil && a.User.Email == "admin@example.com", nil
		},
		AuthorizeResource: func(_ context.Context, a oauthprovider.ResourceAction) (bool, error) {
			return a.User != nil && a.User.Email == "admin@example.com", nil
		},
	})
	database, err := postgres.Open(os.Getenv("DATABASE_URL"), postgres.Options{})
	if err != nil {
		log.Fatal(err)
	}
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		BaseURL:  "https://auth.example.com",
		Secret:   os.Getenv("AUTH_SECRET"),
		Database: database,
		Plugins:  []betterauth.Plugin{jwt.New(jwt.Config{DisableSessionHeader: true}), provider},
	})
	if err != nil {
		log.Fatal(err)
	}
	verifier, err := provider.AccessTokenVerifier(oauth.AccessTokenConfig{
		Expect: jose.Expect{Audiences: []string{files}},
		Scopes: []string{"files:read"},
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", auth)
	mux.Handle("/.well-known/", auth)
	mux.Handle("/files/", verifier.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := oauth.AccessTokenFrom(r.Context())
		fmt.Fprintf(w, "files of %s for %s", token.Subject, token.ClientID)
	})))
}

// appCodes is a plugin for an app of the operator, in which the user has signed in
// already. It hands out an authorization code without a browser.
type appCodes struct{ provider *oauthprovider.Plugin }

func (appCodes) ID() string { return "app-codes" }

func (p appCodes) Register(reg *betterauth.Registry) error {
	reg.Endpoint(betterauth.NewEndpoint(
		betterauth.Spec{Name: "issueAppCode", Methods: []string{"POST"}, Path: "/app/code", Use: []betterauth.Middleware{betterauth.NeedSession}},
		// The body has the parameters of an authorization request and the credentials of
		// the client.
		func(ctx context.Context, r *betterauth.Request, in *map[string]string) (map[string]string, error) {
			query := netx.Query{}
			for name, value := range *in {
				query.Add(name, value)
			}
			issued, err := p.provider.IssueCode(ctx, r, oauthprovider.CodeInput{Query: query, Session: r.Session()})
			if err != nil {
				return nil, err // such as consent_required, unless the client skips it
			}
			return map[string]string{"code": issued.Code}, nil
		}))
	return nil
}

func ExamplePlugin_IssueCode() {
	provider := oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"})
	config := betterauth.Config{
		Plugins: []betterauth.Plugin{jwt.New(jwt.Config{DisableSessionHeader: true}), provider, appCodes{provider}},
	}
	_ = config
}

// An administrator registers an application.
func ExampleAPI() {
	var provider *oauthprovider.Plugin // from the configuration of the server

	http.HandleFunc("POST /admin/applications", func(w http.ResponseWriter, r *http.Request) {
		in := oauthprovider.AdminCreateClientInput{}
		in.RedirectURIs = []string{"https://app.example.org/callback"}
		in.Name = new("Example app")
		// The session in the headers decides, see Config.AuthorizeClient.
		client, err := provider.API.AdminCreateClient.Call(r.Context(), in, betterauth.WithHeader(r.Header))
		if err != nil {
			http.Error(w, "not possible", http.StatusForbidden)
			return
		}
		// The secret is only known now.
		fmt.Fprintf(w, "%s %s", client.ClientID, client.Secret)
	})
}

// An API that calls another one for its user exchanges the token it has got.
func ExampleNewTokenExchange() {
	const calendar, mail = "https://calendar.example.com", "https://mail.example.com"
	config := betterauth.Config{Plugins: []betterauth.Plugin{
		jwt.New(jwt.Config{DisableSessionHeader: true}),
		oauthprovider.New(oauthprovider.Config{
			LoginPage: "/login", ConsentPage: "/consent",
			Resources: []oauthprovider.ResourceConfig{{Identifier: calendar}, {Identifier: mail}},
		}),
		oauthprovider.NewTokenExchange(oauthprovider.TokenExchangeConfig{
			// Only the calendar may ask for tokens for the mail, and only to send some.
			Allow: func(_ context.Context, e oauthprovider.Exchange) (bool, error) {
				return e.Client.ClientID == "calendar" && slices.Equal(e.Scopes, []string{"mail:send"}), nil
			},
		}),
	}}
	_ = config
}
