package admin

import (
	"cmp"
	"context"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/listing"
)

// ListUsersInput selects users. Search and Filter apply together.
type ListUsersInput struct {
	SearchValue string `query:"searchValue" check:"optional" doc:"The value to search for. Eg: \"some name\""`
	// SearchField defaults to "email" and SearchOperator to "contains".
	SearchField    string      "query:\"searchField\" check:\"oneof=email name,optional\" doc:\"The field to search in, defaults to email. Can be `email` or `name`. Eg: \\\"name\\\"\""
	SearchOperator string      "query:\"searchOperator\" check:\"oneof=contains starts_with ends_with,optional\" doc:\"The operator to use for the search. Can be `contains`, `starts_with` or `ends_with`. Eg: \\\"contains\\\"\""
	Limit          bind.Number `query:"limit" check:"type=string|number,optional" doc:"The number of users to return"` // default 100
	Offset         bind.Number `query:"offset" check:"type=string|number,optional" doc:"The offset to start from"`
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

// ListUsersResult is a page of users. Total counts all that match.
type ListUsersResult struct {
	Users  []betterauth.PublicUser `json:"users"`
	Total  int                     `json:"total"`
	Limit  int                     `json:"limit,omitzero"`
	Offset int                     `json:"offset,omitzero"`
}

func (p *Plugin) listUsers(ctx context.Context, r *betterauth.Request, in *ListUsersInput) (ListUsersResult, error) {
	if err := p.require(r, UserList, ErrNotAllowedToListUsers); err != nil {
		return ListUsersResult{}, err
	}
	res, err := p.findUsers(ctx, in)
	if err != nil {
		// Clients expect an empty list, also for a column that does not exist.
		p.Auth().Logger().WarnContext(ctx, "failed to list users", "error", err)
		return ListUsersResult{Users: []betterauth.PublicUser{}}, nil
	}
	return res, nil
}

func (p *Plugin) findUsers(ctx context.Context, in *ListUsersInput) (ListUsersResult, error) {
	var where []db.Query
	if in.SearchValue != "" {
		q, err := p.condition(cmp.Or(in.SearchField, "email"), cmp.Or(in.SearchOperator, "contains"), in.SearchValue)
		if err != nil {
			return ListUsersResult{}, err
		}
		where = append(where, q)
	}
	if in.FilterValue != nil {
		q, err := p.condition(cmp.Or(in.FilterField, "email"), cmp.Or(in.FilterOperator, "eq"), in.FilterValue)
		if err != nil {
			return ListUsersResult{}, err
		}
		where = append(where, q)
	}
	total, err := p.Auth().DB().Count[betterauth.User](ctx, where...)
	if err != nil {
		return ListUsersResult{}, err
	}
	if in.SortBy != "" {
		c, err := p.column(in.SortBy)
		if err != nil {
			return ListUsersResult{}, err
		}
		where = append(where, listing.Sort(c, in.SortDirection))
	}
	if in.Limit != 0 {
		where = append(where, db.Limit(int(in.Limit)))
	}
	if in.Offset != 0 {
		where = append(where, db.Offset(int(in.Offset)))
	}
	users, err := p.Auth().DB().Find[betterauth.User](ctx, where...)
	if err != nil {
		return ListUsersResult{}, err
	}
	res := ListUsersResult{Users: make([]betterauth.PublicUser, len(users)), Total: total, Limit: int(in.Limit), Offset: int(in.Offset)}
	for i := range users {
		res.Users[i] = *p.Auth().PublicUser(&users[i])
	}
	return res, nil
}

// column returns the column with a logical or physical name. A hidden one is not
// known to clients, so it does not exist here either.
func (p *Plugin) column(name string) (*db.Column, error) {
	if name == "_id" {
		name = "id"
	}
	c := listing.Column(p.columns, name)
	if c == nil {
		if i := slices.IndexFunc(p.columns, func(c *db.Column) bool { return c.Physical() == name && !c.Hidden }); i >= 0 {
			c = p.columns[i]
		}
	}
	if c == nil {
		return nil, &db.ColumnError{Table: "user", Column: name, Err: db.ErrUnknownColumn}
	}
	return c, nil
}

func (p *Plugin) condition(field, operator string, value any) (db.Query, error) {
	c, err := p.column(field)
	if err != nil {
		return db.Query{}, err
	}
	if text, ok := value.(string); ok && c.Kind == db.KindBool {
		value = strings.TrimSpace(text) == "true"
	}
	return listing.Compare(c, operator, value), nil
}
