package mcp_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/mcp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// An MCP server and the server that signs users in to it, in one process. The
// handler is any http.Handler, such as that of an MCP library.
func Example() {
	server := mcp.New(mcp.Config{
		Resource: "https://example.com/mcp",
		Provider: oauthprovider.Config{
			LoginPage: "/login", ConsentPage: "/consent",
			Scopes: append(oauthprovider.DefaultScopes(), "tools:call"),
		},
	})
	database, err := postgres.Open(os.Getenv("DATABASE_URL"), postgres.Options{})
	if err != nil {
		log.Fatal(err)
	}
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		BaseURL:  "https://example.com",
		Secret:   os.Getenv("AUTH_SECRET"),
		Database: database,
		Plugins: []betterauth.Plugin{
			jwt.New(jwt.Config{DisableSessionHeader: true}),
			server,
			cimd.New(cimd.Config{Profile: cimd.ProfileMCP}),
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	tools := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := oauth.AccessTokenFrom(r.Context())
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"user":%q,"client":%q}}`, token.Subject, token.ClientID)
	})
	protected, err := server.Protect(tools, "tools:call")
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", auth)
	mux.Handle("/.well-known/", auth)
	mux.Handle("/mcp", protected)
}

// A tool that needs another scope than the rest. The client asks the user for it
// and repeats the call.
func ExamplePlugin_AccessTokenVerifier() {
	var server *mcp.Plugin // from the configuration of the server
	var tools http.Handler

	verifier, err := server.AccessTokenVerifier(oauth.AccessTokenConfig{Scopes: []string{"tools:call"}})
	if err != nil {
		log.Fatal(err)
	}
	http.Handle("/mcp", verifier.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := oauth.AccessTokenFrom(r.Context())
		if r.Header.Get("Mcp-Name") == "delete_project" && !slices.Contains(token.Scopes, "tools:admin") {
			verifier.WriteError(w, r, oauth.InsufficientScope("deleting needs another permission", "tools:admin"))
			return
		}
		tools.ServeHTTP(w, r)
	})))
}

// An MCP server that only knows the address of the authorization server.
func ExampleNewAccessTokenVerifier() {
	const issuer = "https://auth.example.com/api/auth"
	verifier, err := mcp.NewAccessTokenVerifier(oauth.AccessTokenConfig{
		Keys:   jose.NewRemoteKeySet(issuer+"/jwks", jose.RemoteOptions{}),
		Expect: jose.Expect{Issuers: []string{issuer}, Audiences: []string{"https://api.example.com/mcp"}, Type: "at+jwt"},
	})
	if err != nil {
		log.Fatal(err)
	}
	metadata := oauthprovider.ResourceMetadata{
		Resource: "https://api.example.com/mcp", AuthorizationServers: []string{issuer}, BearerMethods: []string{"header"},
	}
	http.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, r *http.Request) {
		res, err := oauthprovider.MetadataResponse(r.Method, func() (any, error) { return metadata, nil })
		if err != nil {
			http.Error(w, "not available", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(res.Body)
	})
	http.Handle("/mcp", verifier.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
}
