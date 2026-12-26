package openapi_test

import (
	"context"
	"fmt"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/openapi"
)

// The document of the server becomes a part of that of the application.
func ExamplePlugin_Document() {
	ctx := context.Background()
	docs := openapi.New(openapi.Config{})
	auth, err := betterauth.New(ctx, betterauth.Config{
		Secret:  "a-secret-of-at-least-32-characters",
		Plugins: []betterauth.Plugin{docs},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx)

	doc, err := docs.Document("https://example.com/api/auth")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(doc.OpenAPI, doc.Servers[0].URL)
	// Output: 3.1.1 https://example.com/api/auth
}
