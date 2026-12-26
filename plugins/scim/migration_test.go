package scim_test

import (
	"database/sql"
	"encoding/json/v2"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

// TestMigration starts with a table from before the column serializedAttributes.
func TestMigration(t *testing.T) {
	t.Parallel()
	pool, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = pool.Close() })
	if _, err := pool.ExecContext(t.Context(), `
		CREATE TABLE "scimUser" (
			"id" text PRIMARY KEY NOT NULL, "connectionId" text NOT NULL, "provisioningDomainId" text NOT NULL, "userId" text NOT NULL,
			"connectionUserKey" text NOT NULL, "userName" text NOT NULL, "userNameKey" text NOT NULL, "primaryEmail" text NOT NULL,
			"workEmailValueIndex" text NOT NULL, "emailValueIndex" text NOT NULL, "displayName" text NOT NULL, "formattedName" text NOT NULL,
			"givenName" text, "familyName" text, "serializedEmails" text NOT NULL, "externalId" text, "externalIdKey" text,
			"active" integer NOT NULL, "orderKey" text NOT NULL, "createdAt" integer NOT NULL, "updatedAt" integer NOT NULL
		);
		INSERT INTO "scimUser" (
			"id", "connectionId", "provisioningDomainId", "userId", "connectionUserKey", "userName", "userNameKey", "primaryEmail",
			"workEmailValueIndex", "emailValueIndex", "displayName", "formattedName", "givenName", "familyName", "serializedEmails",
			"active", "orderKey", "createdAt", "updatedAt"
		) VALUES (
			'legacy-scim-user', 'workforce', 'workforce', 'legacy-user', 'legacy:user', 'legacy@example.com', 'legacy:username', 'legacy@example.com',
			'|legacy|', '|legacy|', 'Legacy User', 'Legacy User', 'Legacy', 'User', '[{"value":"legacy@example.com","primary":true}]',
			1, 'legacy-order', 0, 0
		)`); err != nil {
		t.Fatal(err)
	}
	database := func(c *betterauth.Config) { c.Database = sqlite.New(pool, sqlite.Options{}) }

	p := scim.New(configure(scim.Config{}))
	auth, err := betterauth.New(t.Context(), betterauth.Config{Database: sqlite.New(pool, sqlite.Options{}), Secret: betterauthtest.Secret, BaseURL: betterauthtest.BaseURL, Plugins: []betterauth.Plugin{p}})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := auth.PlanMigration(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var changes []string
	for _, s := range plan.Statements {
		if s = strings.ToLower(s); strings.HasPrefix(s, `alter table "scimuser"`) {
			changes = append(changes, s)
		}
	}
	if len(changes) != 1 || changes[0] != `alter table "scimuser" add column "serializedattributes" text` || len(plan.Unsafe) > 0 {
		t.Fatalf("changes %q, unsafe %q", changes, plan.Unsafe)
	}

	f := start(t, scim.Config{}, database) // applies the migration
	checkMembers(t, f.get(t, "/Users/legacy-scim-user"), object{
		"userName": "legacy@example.com", "name": object{"formatted": "Legacy User", "givenName": "Legacy", "familyName": "User"},
		"emails": list{object{"value": "legacy@example.com", "primary": true}},
	})

	name := object{"formatted": "Ms. Upgraded User", "givenName": "Upgraded", "familyName": "User"}
	emails := list{object{"value": "upgraded@example.com", "type": "work", "primary": true}}
	f.create(t, "/Users", person("upgraded@example.com", object{"displayName": "Upgraded User", "name": name, "emails": emails, "active": true}))
	var formatted, given, family, storedEmails, attributes string
	if err := pool.QueryRowContext(t.Context(), `SELECT "formattedName", "givenName", "familyName", "serializedEmails", "serializedAttributes" FROM "scimUser" WHERE "userName" = 'upgraded@example.com'`).
		Scan(&formatted, &given, &family, &storedEmails, &attributes); err != nil {
		t.Fatal(err)
	}
	if formatted != "Ms. Upgraded User" || given != "Upgraded" || family != "User" {
		t.Errorf("stored the name %s, %s, %s", formatted, given, family)
	}
	var gotEmails list
	var gotAttributes object
	if err := json.Unmarshal([]byte(storedEmails), &gotEmails); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(attributes), &gotAttributes); err != nil {
		t.Fatal(err)
	}
	if !equal(gotEmails, emails) {
		t.Errorf("stored the addresses %v", gotEmails)
	}
	checkMembers(t, gotAttributes, object{"schemas": list{scim.UserSchema}, "name": name, "emails": emails})
}
