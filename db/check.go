package db

import (
	"context"
	"slices"
	"strings"
)

// SchemaChecker is implemented by drivers that can compare the live database
// with the configured schema without planning a migration.
type SchemaChecker interface {
	Driver
	// CheckSchema returns what keeps the database from holding the configured
	// models. An empty result means that it can.
	CheckSchema(ctx context.Context) ([]SchemaFinding, error)
}

// SchemaProblem classifies a [SchemaFinding].
type SchemaProblem string

const (
	MissingTable  SchemaProblem = "missing-table"
	MissingColumn SchemaProblem = "missing-column"
	// UnexpectedRequiredColumn is a column that is not part of the schema, not
	// nullable and without a default: every insert into its table fails.
	UnexpectedRequiredColumn SchemaProblem = "unexpected-required-column"
)

// SchemaFinding is one difference between the database and the configured
// schema, in physical names.
type SchemaFinding struct {
	Problem SchemaProblem
	Table   string
	Column  string // empty for MissingTable
}

const upgradeGuide = "https://www.better-auth.com/docs/guides/1-7-upgrade-guide"

// String describes the finding and the change that resolves it.
func (f SchemaFinding) String() string {
	switch f.Problem {
	case MissingTable:
		return `Table "` + f.Table + `" is missing. Run the migration to add it.`
	case MissingColumn:
		return `Column "` + f.Column + `" is missing from table "` + f.Table + `". Run the migration to add it.`
	default:
		s := `Column "` + f.Column + `" on table "` + f.Table + `" is required but Better Auth never writes it, so every insert into "` +
			f.Table + `" fails. Drop the column, make it nullable, or give it a database default.`
		if f.Column == "issuer" {
			s += " If this column came from Better Auth 1.7.0 through 1.7.2, follow the upgrade guide before removing it: " + upgradeGuide
		}
		return s
	}
}

// SchemaMismatchError reports a database that cannot hold the configured
// models.
type SchemaMismatchError struct {
	Findings []SchemaFinding
}

func (e *SchemaMismatchError) Error() string {
	var tables, columns, required, affected []string
	issuer := false
	for _, f := range e.Findings {
		switch f.Problem {
		case MissingTable:
			tables = append(tables, f.Table)
		case MissingColumn:
			columns = append(columns, f.Table+"."+f.Column)
		case UnexpectedRequiredColumn:
			required = append(required, f.Table+"."+f.Column)
			if !slices.Contains(affected, f.Table) {
				affected = append(affected, f.Table)
			}
			issuer = issuer || f.Column == "issuer"
		}
	}
	sections := []string{"Database schema mismatch"}
	if len(tables) > 0 {
		sections = append(sections, "  Missing tables\n    "+strings.Join(tables, ", "))
	}
	if len(columns) > 0 {
		sections = append(sections, "  Missing columns\n    "+strings.Join(columns, "\n    "))
	}
	if len(required) > 0 {
		sections = append(sections,
			"  Required columns Better Auth never writes\n    "+strings.Join(required, "\n    "),
			"  Inserts into "+strings.Join(affected, ", ")+" will fail.")
	}
	var help []string
	if len(required) > 0 {
		help = append(help, "Make the listed columns nullable, give them defaults, or remove them.")
	}
	if len(tables) > 0 || len(columns) > 0 {
		help = append(help, "Run the migration to add the missing tables and columns.")
	}
	if len(help) > 0 {
		sections = append(sections, "  help: "+strings.Join(help, "\n        "))
	}
	if issuer {
		sections = append(sections, "  note: If this column came from Better Auth 1.7.0 through 1.7.2,\n"+
			"        follow the upgrade guide before removing it:\n        "+upgradeGuide)
	}
	return strings.Join(sections, "\n\n")
}
