package db

import (
	"strings"
	"testing"
)

func TestSchemaMismatchError(t *testing.T) {
	t.Parallel()
	issuer := SchemaFinding{UnexpectedRequiredColumn, "account", "issuer"}
	for _, tt := range []struct {
		name     string
		findings []SchemaFinding
		want     string
	}{
		{"missing tables", []SchemaFinding{{MissingTable, "user", ""}, {MissingTable, "session", ""}}, `Database schema mismatch

  Missing tables
    user, session

  help: Run the migration to add the missing tables and columns.`},
		{"mixed", []SchemaFinding{{MissingColumn, "user", "email"}, issuer, {MissingTable, "verification", ""}}, `Database schema mismatch

  Missing tables
    verification

  Missing columns
    user.email

  Required columns Better Auth never writes
    account.issuer

  Inserts into account will fail.

  help: Make the listed columns nullable, give them defaults, or remove them.
        Run the migration to add the missing tables and columns.

  note: If this column came from Better Auth 1.7.0 through 1.7.2,
        follow the upgrade guide before removing it:
        https://www.better-auth.com/docs/guides/1-7-upgrade-guide`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := (&SchemaMismatchError{tt.findings}).Error(); got != tt.want {
				t.Errorf("got\n%s\nwant\n%s", got, tt.want)
			}
		})
	}

	for finding, parts := range map[SchemaFinding][]string{
		{MissingTable, "user", ""}:       {`Table "user" is missing`},
		{MissingColumn, "user", "email"}: {`Column "email" is missing from table "user"`},
		issuer:                           {`Column "issuer" on table "account" is required`, "1.7.0 through 1.7.2"},
		{UnexpectedRequiredColumn, "plugin_tokens", "kind"}: {`every insert into "plugin_tokens" fails`, "make it nullable"},
	} {
		for _, part := range parts {
			if s := finding.String(); !strings.Contains(s, part) {
				t.Errorf("%v: %q does not contain %q", finding.Problem, s, part)
			}
		}
	}
	if strings.Contains((SchemaFinding{UnexpectedRequiredColumn, "user", "kind"}).String(), "1.7.0") {
		t.Error("the upgrade note is only for the issuer column")
	}
}
