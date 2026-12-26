package oauthprovider_test

import (
	"context"
	"net/url"
	"slices"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// replacing is a plugin whose hook changes a parameter of token requests.
type replacing struct{ name, value string }

func (*replacing) ID() string { return "replacing" }

func (p *replacing) Register(reg *betterauth.Registry) error {
	reg.Before(betterauth.Paths("/oauth2/token"), func(_ context.Context, r *betterauth.Request) error {
		if p.name != "" {
			r.Body()[p.name] = p.value
		}
		return nil
	})
	return nil
}

// TestFormParameters is about parameters that are repeated or empty (RFC 6749 §3.2).
func TestFormParameters(t *testing.T) {
	t.Parallel()
	const second = "https://b.example.com"
	var audiences any
	hook := &replacing{}
	x := &oauthprovider.Extension{Grants: map[string]oauthprovider.GrantHandler{
		ownGrant: func(_ context.Context, g *oauthprovider.Grant) (oauthprovider.TokenResponse, error) {
			audiences = g.Input.Extra["audience"]
			return oauthprovider.TokenResponse{AccessToken: "x"}, nil
		},
	}}
	e := start(t, func(c *config) { withScopes("read", "write")(c); anyResource(c) }, options{plugins: []betterauth.Plugin{hook, &extending{"x", x}}})
	c := e.client(t, machine("read", "write"))
	send := func(path string, pairs ...string) reply {
		t.Helper()
		body := url.Values{}
		for i := 0; i < len(pairs); i += 2 {
			body.Add(pairs[i], pairs[i+1])
		}
		return e.app.Post(t, path, body, backend, basic(c))
	}
	const token = "/oauth2/token"
	issued := func(t *testing.T, r reply) (*tokens, []string) {
		t.Helper()
		got := decodeTokens(t, r)
		if row := only[oauthprovider.AccessToken](t, e); true {
			remove[oauthprovider.AccessToken](t, e)
			return got, row.Resources
		}
		return got, nil
	}

	for _, tc := range []struct {
		path  string
		name  string
		pairs []string
	}{
		{token, "grant_type", []string{"grant_type", "client_credentials", "grant_type", "client_credentials"}},
		{token, "scope", []string{"grant_type", "client_credentials", "scope", "read", "scope", "read"}},
		{token, "code", []string{"grant_type", "authorization_code", "code", "a", "code", "b"}},
		{token, "code_verifier", []string{"grant_type", "authorization_code", "code_verifier", "a", "code_verifier", "b"}},
		{token, "redirect_uri", []string{"grant_type", "authorization_code", "redirect_uri", callback, "redirect_uri", callback}},
		{token, "refresh_token", []string{"grant_type", "refresh_token", "refresh_token", "a", "refresh_token", "b"}},
		{token, "unknown", []string{"grant_type", "client_credentials", "unknown", "a", "unknown", "b"}},
		{"/oauth2/introspect", "token", []string{"token", "a", "token", "b"}},
		{"/oauth2/introspect", "token_type_hint", []string{"token", "a", "token_type_hint", "x", "token_type_hint", "y"}},
		{"/oauth2/revoke", "token", []string{"token", "a", "token", "b"}},
		{"/oauth2/revoke", "resource", []string{"token", "a", "resource", api, "resource", second}},
	} {
		r := wantError(t, send(tc.path, tc.pairs...), 400, "invalid_request", tc.name+" must not be repeated")
		if tc.path != "/oauth2/revoke" {
			wantNoStore(t, r)
		}
	}
	// An empty value is the same as none, wherever it is.
	for _, pairs := range [][]string{{"scope", "", "scope", "read"}, {"scope", "read", "scope", ""}, {"scope", "read", "scope", "", "scope", ""}} {
		if got, _ := issued(t, send(token, append([]string{"grant_type", "client_credentials"}, pairs...)...)); got.Scope != "read" {
			t.Errorf("%q: got %+v", pairs, got)
		}
	}
	for _, pairs := range [][]string{{"scope", ""}, {"resource", ""}, {"resource", "", "resource", ""}, {"redirect_uri", ""}, {"client_id", ""}} {
		if got, resources := issued(t, send(token, append([]string{"grant_type", "client_credentials"}, pairs...)...)); got.Scope != "read write" || resources != nil {
			t.Errorf("%q: got %+v for %q", pairs, got, resources)
		}
	}
	wantNoStore(t, wantError(t, send(token, "grant_type", ""), 400, "invalid_request", "grant_type is required"))
	wantError(t, send("/oauth2/introspect", "token", ""), 400, "invalid_request", "token is required")

	// Resources and audiences may be repeated.
	for _, tc := range []struct{ given, want []string }{
		{[]string{api}, []string{api}}, {[]string{api, second}, []string{api, second}}, {[]string{"", api, ""}, []string{api}},
	} {
		pairs := []string{"grant_type", "client_credentials"}
		for _, r := range tc.given {
			pairs = append(pairs, "resource", r)
		}
		if got := audience(claimsOf(t, decodeTokens(t, send(token, pairs...)).AccessToken)); !slices.Equal(got, tc.want) {
			t.Errorf("the audience is %q, want %q", got, tc.want)
		}
	}
	for _, bad := range []struct {
		pairs []string
		text  string
	}{
		{[]string{"resource", api + "#fragment"}, "resource: resource must not contain a fragment"},
		{[]string{"resource", "/api"}, "resource: resource must be an absolute URI"},
		{[]string{"resource", "/api", "resource", ""}, "resource: resource must be an absolute URI"},
		{[]string{"resource", "/api", "resource", api}, "resource: resource must be an absolute URI"},
		{[]string{"resource", "data:text/plain,x"}, "resource: resource cannot use javascript:, data:, or vbscript: scheme"},
	} {
		wantNoStore(t, wantError(t, send(token, append([]string{"grant_type", "client_credentials"}, bad.pairs...)...), 400, "invalid_target", bad.text))
	}
	send(token, "grant_type", ownGrant, "audience", "a", "audience", "b").Want(t, 200)
	if list, _ := audiences.([]any); !slices.Equal(list, []any{"a", "b"}) {
		t.Errorf("the audiences are %v", audiences)
	}

	// What a hook has decided stays.
	hook.name, hook.value = "scope", "write"
	for _, pairs := range [][]string{{"scope", "read"}, {"scope", ""}, {}} {
		if got, _ := issued(t, send(token, append([]string{"grant_type", "client_credentials"}, pairs...)...)); got.Scope != "write" {
			t.Errorf("%q: the scope is %q", pairs, got.Scope)
		}
	}
}
