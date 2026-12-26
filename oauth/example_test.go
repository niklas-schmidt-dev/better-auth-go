package oauth_test

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// An API accepts the access tokens of an authorization server.
func ExampleAccessTokenVerifier() {
	key, err := jose.GenerateKey(jose.EdDSA)
	if err != nil {
		log.Fatal(err)
	}
	verifier, err := oauth.NewAccessTokenVerifier(oauth.AccessTokenConfig{
		Keys: key, // usually jose.NewRemoteKeySet
		Expect: jose.Expect{
			Issuers:   []string{"https://auth.example.com"},
			Audiences: []string{"https://api.example.com"},
		},
		Scopes: []string{"files:read"},
	})
	if err != nil {
		log.Fatal(err)
	}
	files := verifier.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := oauth.AccessTokenFrom(r.Context())
		fmt.Fprintln(w, "files of", token.Subject)
	}))

	for _, scope := range []string{"files:read", "files:write"} {
		token, err := jose.Sign(key, jose.Header{}, map[string]any{
			"iss": "https://auth.example.com", "aud": "https://api.example.com", "sub": "user-1", "scope": scope,
			"exp": time.Now().Add(time.Minute).Unix(),
		})
		if err != nil {
			log.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/files/", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		files.ServeHTTP(w, r)
		fmt.Println(w.Code)
	}
	// Output:
	// 200
	// 403
}

// A provider of your own is a struct with the methods of Provider. Client does the
// requests of the protocol.
func ExampleClient() {
	client := oauth.Client{
		ID: "client", Secret: "secret",
		Endpoints: oauth.Endpoints{
			AuthorizationURL: "https://id.example.com/authorize",
			TokenURL:         "https://id.example.com/token",
		},
	}
	url, err := client.AuthorizationURL(oauth.AuthorizationRequest{
		State: "state", RedirectURI: "https://example.com/api/auth/callback/example", Scopes: []string{"email"},
	}, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(url)
	// Output: https://id.example.com/authorize?response_type=code&client_id=client&state=state&scope=email&redirect_uri=https%3A%2F%2Fexample.com%2Fapi%2Fauth%2Fcallback%2Fexample
}
