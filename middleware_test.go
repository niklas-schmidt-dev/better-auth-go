package betterauth_test

import (
	"context"
	"net/http"
	"slices"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
)

// middlewarePlugin has an endpoint with three middlewares. Each sets a cookie, and
// the one with the number of the query fails.
type middlewarePlugin struct{}

func (middlewarePlugin) ID() string { return "middleware-test" }

func (middlewarePlugin) Register(reg *betterauth.Registry) error {
	type input struct {
		Fail string `query:"fail" check:"optional"`
	}
	step := func(name string) betterauth.Middleware {
		return func(_ context.Context, r *betterauth.Request) error {
			if err := r.SetCookie(cookie.Cookie{Name: name, Value: "x"}); err != nil {
				return err
			}
			if r.Input().(*input).Fail == name {
				return betterauth.StatusError(http.StatusForbidden, "refused by "+name)
			}
			return nil
		}
	}
	reg.Before(betterauth.Paths("/steps"), func(_ context.Context, r *betterauth.Request) error {
		return r.SetCookie(cookie.Cookie{Name: "hook", Value: "x"})
	})
	reg.Endpoint(betterauth.NewEndpoint(betterauth.Spec{
		Name: "steps", Methods: []string{http.MethodGet}, Path: "/steps", Use: []betterauth.Middleware{step("a"), step("b"), step("c")},
	}, func(_ context.Context, r *betterauth.Request, in *input) (betterauth.SuccessResult, error) {
		if in.Fail == "handler" {
			return betterauth.SuccessResult{}, betterauth.StatusError(http.StatusForbidden, "refused")
		}
		return betterauth.SuccessResult{Success: true}, nil
	}))
	return nil
}

func TestMiddlewareHeaders(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, middlewarePlugin{}) })
	for fail, want := range map[string][]string{
		"":        {"hook", "a", "b", "c"},
		"a":       {"hook", "a"},
		"b":       {"hook", "b"},
		"c":       {"hook", "c"},
		"handler": {"hook", "a", "b", "c"},
	} {
		var got []string
		for _, k := range srv.Client().Get(t, "/steps?fail="+fail).Cookies() {
			got = append(got, k.Name)
		}
		if !slices.Equal(got, want) {
			t.Errorf("after a failure of %q the cookies are %v, want %v", fail, got, want)
		}
	}
}
