package oauthprovider

import (
	"context"
	"maps"
	"net/http"
	"slices"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
)

// formRules are the endpoints whose forms follow RFC 6749 §3.2, each with the
// parameters that may be there more than once.
var formRules = map[string][]string{
	pathPush:       {"resource"},
	pathToken:      {"resource", "audience"}, // RFC 8707 §2, RFC 8693 §2.1
	pathIntrospect: nil,
	pathRevoke:     nil,
}

func hasFormRules(r *betterauth.Request) bool {
	_, ok := formRules[r.Path]
	return ok
}

// readForm applies them. The decoded body holds only the last of several values. A
// parameter that is repeated is refused, or becomes a list if it may be, and one
// without a value counts as not sent. What another hook has replaced stays. A request
// without a body is one without parameters.
func readForm(r *betterauth.Request, repeatable []string) error {
	if r.Body() == nil {
		r.SetBody(map[string]any{})
	}
	form, ok := rawForm(r)
	if !ok || len(form) == 0 {
		return nil
	}
	body := maps.Clone(r.Body())
	if body == nil {
		body = map[string]any{}
	}
	seen := map[string]bool{}
	for _, p := range form {
		if seen[p.Name] {
			continue
		}
		seen[p.Name] = true
		sent := values(form, p.Name)
		last := sent[len(sent)-1]
		given := slices.DeleteFunc(sent, func(s string) bool { return s == "" })
		if len(given) > 1 && !slices.Contains(repeatable, p.Name) {
			return uncached(r, badRequest(codeInvalidRequest, p.Name+" must not be repeated"))
		}
		if body[p.Name] != last {
			continue
		}
		switch len(given) {
		case 0:
			delete(body, p.Name)
		case 1:
			body[p.Name] = given[0]
		default:
			list := make([]any, len(given))
			for i, s := range given {
				list[i] = s
			}
			body[p.Name] = list
		}
	}
	r.SetBody(body)
	return nil
}

// uncached forbids caching an error of an endpoint whose answers must not be cached.
func uncached(r *betterauth.Request, e *betterauth.Error) *betterauth.Error {
	if !r.Endpoint().NoStore {
		return e
	}
	return e.WithHeader("Cache-Control", "no-store").WithHeader("Pragma", "no-cache")
}

// invalidTokenRequest answers a token request whose members are wrong.
func invalidTokenRequest(ctx context.Context, r *betterauth.Request, invalid *bind.Error) error {
	if description := resourceProblem(invalid, r.Body()); description != "" {
		return uncached(r, Error(http.StatusBadRequest, codeInvalidTarget, description))
	}
	return tokenErrors.answer(ctx, r, invalid)
}

// resourceProblem says which rule for resources a parameter breaks, or "" if something
// else is wrong. The issue tells only that neither one nor a list of them would do.
func resourceProblem(invalid *bind.Error, params map[string]any) string {
	if len(invalid.Issues) == 0 || invalid.Issues[0].Path.Field() != "resource" {
		return ""
	}
	list, ok := params["resource"].([]any)
	if !ok {
		list = []any{params["resource"]}
	}
	for _, v := range list {
		if s, ok := v.(string); ok {
			if err := ResourceURI(s).Validate(); err != nil {
				return "resource: " + err.Error()
			}
		}
	}
	return ""
}
