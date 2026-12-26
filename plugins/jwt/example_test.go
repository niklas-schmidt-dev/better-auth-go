package jwt_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
)

// A service checks a token with the published keys. It needs neither the database nor
// the secret of the server.
func Example() {
	ctx := context.Background()
	tokens := jwt.New(jwt.Config{Issuer: "https://example.com", Audience: []string{"https://api.example.com"}})
	auth, err := betterauth.New(ctx, betterauth.Config{
		Secret: "a-secret-of-at-least-32-characters", Database: memory.New(),
		Plugins: []betterauth.Plugin{tokens},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx)
	server := httptest.NewServer(auth)
	defer server.Close()

	type claims struct {
		Subject string `json:"sub"`
		Plan    string `json:"plan"`
	}
	token, err := tokens.Sign(ctx, map[string]any{
		"iss": "https://example.com", "aud": "https://api.example.com", "sub": "user-1", "plan": "pro",
		"exp": time.Now().Add(time.Minute).Unix(),
	}, jwt.SignOptions{})
	if err != nil {
		log.Fatal(err)
	}

	keys := jose.NewRemoteKeySet(server.URL+"/api/auth/jwks", jose.RemoteOptions{Client: http.DefaultClient})
	verified, err := jose.Verify[claims](ctx, token, keys, jose.Expect{
		Algorithms: []jose.Algorithm{jose.EdDSA},
		Issuers:    []string{"https://example.com"},
		Audiences:  []string{"https://api.example.com"},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(verified.Claims.Subject, verified.Claims.Plan)
	// Output: user-1 pro
}
