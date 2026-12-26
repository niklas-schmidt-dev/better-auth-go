package jose_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

func Example() {
	type claims struct {
		Issuer    string `json:"iss"`
		Subject   string `json:"sub"`
		ExpiresAt int64  `json:"exp"`
	}
	key, err := jose.GenerateKey(jose.ES256)
	if err != nil {
		log.Fatal(err)
	}
	token, err := jose.Sign(key, jose.Header{}, claims{"https://example.com", "user-1", time.Now().Add(time.Minute).Unix()})
	if err != nil {
		log.Fatal(err)
	}
	verified, err := jose.Verify[claims](context.Background(), token, key, jose.Expect{Issuers: []string{"https://example.com"}})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(verified.Claims.Subject)

	_, err = jose.Verify[claims](context.Background(), token, key, jose.Expect{Issuers: []string{"https://other.example"}})
	fmt.Println(err)
	// Output:
	// user-1
	// unexpected "iss" claim value
}
