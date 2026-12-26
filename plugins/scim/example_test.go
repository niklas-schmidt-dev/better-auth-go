package scim_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

func Example() {
	ctx := context.Background()
	directories := scim.New(scim.Config{
		Connections: []scim.Connection{{
			ID: "workforce-acme", ProvisioningDomainID: "workspace-acme",
			Credentials: []scim.Credential{{ID: "2026", Token: "a-long-random-token"}},
		}},
		Projection: scim.Projection{
			// Members of the Group with this external id manage the billing.
			MapRoles: func(_ context.Context, m scim.RoleMapping) ([]string, error) {
				if m.Group.ExternalID == "finance" {
					return []string{"billing-manager"}, nil
				}
				return nil, nil
			},
			RoleExists: func(_ context.Context, q scim.RoleQuery) (bool, error) { return q.Role == "billing-manager", nil },
			Reconcile: func(_ context.Context, s scim.AccessState) error {
				fmt.Printf("%s: active %t, %d roles\n", s.ProvisioningDomainID, s.Active, len(s.Grants))
				return nil
			},
		},
	})
	auth, err := betterauth.New(ctx, betterauth.Config{
		BaseURL: "https://example.com", Secret: "a-secret-with-at-least-32-characters", Database: memory.New(),
		Plugins: []betterauth.Plugin{directories},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx)

	send := func(method, path, body string) string {
		req := httptest.NewRequest(method, "https://example.com/api/auth/scim/v2"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer a-long-random-token")
		req.Header.Set("Content-Type", "application/scim+json")
		w := httptest.NewRecorder()
		auth.ServeHTTP(w, req)
		_, id, _ := strings.Cut(w.Header().Get("Location"), "Users/")
		return id
	}
	id := send(http.MethodPost, "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"ada@example.com"}`)
	send(http.MethodPost, "/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Finance","externalId":"finance","members":[{"value":"`+id+`"}]}`)
	send(http.MethodPatch, "/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)
	// Output:
	// workspace-acme: active true, 0 roles
	// workspace-acme: active true, 1 roles
	// workspace-acme: active false, 0 roles
}

// Connections of customers live in the database. A page of the application, which
// checks who may do this, creates one and shows the token once.
func ExampleAPI_catalog() {
	ctx := context.Background()
	directories := scim.New(scim.Config{Managed: scim.ManagedConfig{Secret: "another-secret-with-at-least-32-characters"}})
	auth, err := betterauth.New(ctx, betterauth.Config{
		BaseURL: "https://example.com", Secret: "a-secret-with-at-least-32-characters", Database: memory.New(),
		Plugins: []betterauth.Plugin{directories},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx)

	in := scim.CreateConnectionInput{
		CreationRequestID: "9f0c6f1e-6a0d-4a35-93d7-6c1d3ff0a1b2", ProvisioningDomainID: "workspace-acme", ActorID: "admin",
		Policy: scim.Policy{Scopes: scim.AllScopes(), ExpiresAt: time.Now().AddDate(1, 0, 0)},
	}
	issued, err := directories.API.CreateConnection.Call(ctx, in)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(issued.Connection.Status, strings.HasPrefix(issued.Token, "ba_scim_credential_"))
	_, err = directories.API.CreateConnection.Call(ctx, in)
	fmt.Println(errors.Is(err, scim.ErrCreationRequestUsed))
	// Output:
	// active true
	// true
}
