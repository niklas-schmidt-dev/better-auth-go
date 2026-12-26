package cimd_test

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
)

// Only clients of partners, and no interruption if their servers have a problem.
func Example() {
	_ = cimd.New(cimd.Config{
		AllowDocument: func(_ context.Context, clientID string) (bool, error) {
			return strings.HasPrefix(clientID, "https://partner.example.com/"), nil
		},
		StaleIfError: 6 * time.Hour,
	})
}

// The publisher of a client can check its document, for example in a test.
func ExampleConfig_ParseDocument() {
	const id = "https://app.example.com/client.json"
	c := cimd.Config{Profile: cimd.ProfileMCP}
	_, _, err := c.ParseDocument(id, []byte(`{
		"client_id": "https://app.example.com/client.json",
		"client_name": "Example app",
		"redirect_uris": ["http://127.0.0.1/callback"],
		"token_endpoint_auth_method": "client_secret_basic"
	}`))
	fmt.Println(err)
	// Output: symmetric auth method "client_secret_basic" is prohibited for Client ID Metadata Document clients
}
