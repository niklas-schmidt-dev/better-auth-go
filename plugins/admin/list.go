package admin

import (
	"context"
	"math"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// ListUsersInput selects users. Search and Filter apply together.
type ListUsersInput struct {
	SearchValue string `query:"searchValue" check:"optional" doc:"The value to search for. Eg: \"some name\""`
	// SearchField defaults to "email" and SearchOperator to "contains".
	SearchField    string "query:\"searchField\" check:\"oneof=email name,optional\" doc:\"The field to search in, defaults to email. Can be `email` or `name`. Eg: \\\"name\\\"\""
	SearchOperator string "query:\"searchOperator\" check:\"oneof=contains starts_with ends_with,optional\" doc:\"The operator to use for the search. Can be `contains`, `starts_with` or `ends_with`. Eg: \\\"contains\\\"\""
	Limit          Number `query:"limit" check:"type=string|number,optional" doc:"The number of users to return"` // default 100
	Offset         Number `query:"offset" check:"type=string|number,optional" doc:"The offset to start from"`
	// SortBy is a column of the user and SortDirection "asc" or "desc".
	SortBy        string `query:"sortBy" check:"optional" doc:"The field to sort by"`
	SortDirection string `query:"sortDirection" check:"oneof=asc desc,optional" doc:"The direction to sort by"`
	// FilterField is a column of the user, "email" by default. FilterValue is a
	// string, number, bool or, for the operators "in" and "not_in", a list.
	FilterField string `query:"filterField" check:"optional" doc:"The field to filter by"`
	FilterValue any    `query:"filterValue" check:"type=string|number|boolean|string[]|number[],optional" doc:"The value to filter by"`
	// FilterOperator defaults to "eq".
	FilterOperator string `query:"filterOperator" check:"oneof=eq ne lt lte gt gte in not_in contains starts_with ends_with,optional" doc:"The operator to use for the filter"`
}

// Number is a number in a query. Text that is no number counts as not given.
type Number int

// UnmarshalValue implements bind.Unmarshaler.
func (n *Number) UnmarshalValue(v any) error {
	f := js.Number(v)
	if math.IsNaN(f) || math.Abs(f) > math.MaxInt32 {
		f = 0
	}
	*n = Number(f)
	return nil
}

// JSONSchema implements bind.Schemaer.
func (Number) JSONSchema() *bind.Schema {
	return &bind.Schema{AnyOf: []*bind.Schema{{Type: bind.Types{"string"}}, {Type: bind.Types{"number"}}}}
}

// ListUsersResult is a page of users. Total counts all that match.
type ListUsersResult struct {
	Users  []betterauth.PublicUser `json:"users"`
	Total  int                     `json:"total"`
	Limit  int                     `json:"limit,omitzero"`
	Offset int                     `json:"offset,omitzero"`
}

func (p *Plugin) listUsers(ctx context.Context, r *betterauth.Request, in *ListUsersInput) (*ListUsersResult, error) {
	if err := p.require(r, UserList, ErrNotAllowedToListUsers); err != nil {
		return nil, err
	}
	res, err := p.findUsers(ctx, in)
	if err != nil {
		// Clients expect an empty list, also for a column that does not exist.
		p.auth.Logger().WarnContext(ctx, "failed to list users", "error", err)
		return &ListUsersResult{Users: []betterauth.PublicUser{}}, nil
	}
	return res, nil
}

func (p *Plugin) findUsers(ctx context.Context, in *ListUsersInput) (*ListUsersResult, error) {
	var where []db.Query
	if in.SearchValue != "" {
		q, err := p.condition(or(in.SearchField, "email"), or(in.SearchOperator, "contains"), in.SearchValue)
		if err != nil {
			return nil, err
		}
		where = append(where, q)
	}
	if in.FilterValue != nil {
		q, err := p.condition(or(in.FilterField, "email"), or(in.FilterOperator, "eq"), in.FilterValue)
		if err != nil {
			return nil, err
		}
		where = append(where, q)
	}
	total, err := p.auth.DB().Count[betterauth.User](ctx, where...)
	if err != nil {
		return nil, err
	}
	if in.SortBy != "" {
		order := db.OrderBy
		if in.SortDirection == "desc" {
			order = db.OrderByDesc
		}
		where = append(where, order(p.columnName(in.SortBy)))
	}
	if in.Limit != 0 {
		where = append(where, db.Limit(int(in.Limit)))
	}
	if in.Offset != 0 {
		where = append(where, db.Offset(int(in.Offset)))
	}
	users, err := p.auth.DB().Find[betterauth.User](ctx, where...)
	if err != nil {
		return nil, err
	}
	res := &ListUsersResult{Users: make([]betterauth.PublicUser, len(users)), Total: total, Limit: int(in.Limit), Offset: int(in.Offset)}
	for i := range users {
		res.Users[i] = *p.auth.PublicUser(&users[i])
	}
	return res, nil
}

func or(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// column returns the column with a logical or physical name, or nil.
func (p *Plugin) column(name string) *db.Column {
	if name == "_id" {
		name = "id"
	}
	for _, c := range p.columns {
		if c.Name == name {
			return c
		}
	}
	for _, c := range p.columns {
		if c.Physical() == name {
			return c
		}
	}
	return nil
}

func (p *Plugin) columnName(name string) string {
	if c := p.column(name); c != nil {
		return c.Name
	}
	return name // which the query refuses
}

var operators = map[string]db.Op{
	"eq": db.OpEq, "ne": db.OpNe, "lt": db.OpLt, "lte": db.OpLte, "gt": db.OpGt, "gte": db.OpGte, "in": db.OpIn, "not_in": db.OpNotIn,
	"contains": db.OpContains, "starts_with": db.OpHasPrefix, "ends_with": db.OpHasSuffix,
}

func (p *Plugin) condition(field, operator string, value any) (db.Query, error) {
	c := p.column(field)
	if c == nil {
		return db.Query{}, &db.ColumnError{Table: "user", Column: field, Err: db.ErrUnknownColumn}
	}
	if text, ok := value.(string); ok && c.Kind == db.KindBool {
		value = strings.TrimSpace(text) == "true"
	}
	op := operators[operator]
	if _, list := value.([]any); op == db.OpNotIn && !list {
		value = []any{value}
	}
	return db.Compare(op, c.Name, value), nil
}
