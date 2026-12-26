package betterauth_test

import (
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

func TestMatchers(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		pattern string
		yes, no []string
	}{
		{"/ok", []string{"/ok"}, []string{"/ok/", "/okay", "/", ""}},
		{"/callback/{id}", []string{"/callback/{id}"}, []string{"/callback/google"}},
		{"/sign-in/*", []string{"/sign-in/email", "/sign-in/{id}"}, []string{"/sign-in", "/sign-in/a/b", "/sign-up/email"}},
		{"/v?/ok", []string{"/v1/ok"}, []string{"/v/ok", "/v12/ok"}},
		{"/scim/**", []string{"/scim", "/scim/v2", "/scim/v2/Users"}, []string{"/scimitar", "/a/scim"}},
		{"/orgs/*/teams/**", []string{"/orgs/1/teams", "/orgs/1/teams/2/3"}, []string{"/orgs/1/teamsters", "/orgs/1"}},
		{"/**", []string{"/", "/a", "/a/b"}, nil},
		{"/a/**/z", []string{"/a/z", "/a/b/c/z"}, []string{"/a/b"}},
		{`/a\*`, []string{"/a*"}, []string{"/ab"}},
	} {
		match := betterauth.Paths("/other", tt.pattern)
		for _, path := range tt.yes {
			if !match(&betterauth.Request{Path: path}) {
				t.Errorf("%s does not match %s", tt.pattern, path)
			}
		}
		for _, path := range tt.no {
			if match(&betterauth.Request{Path: path}) {
				t.Errorf("%s matches %s", tt.pattern, path)
			}
		}
	}
	prefix := betterauth.PathPrefix("/sign-in", "/sign-up")
	for path, want := range map[string]bool{"/sign-in": true, "/sign-in-as": true, "/sign-up/email": true, "/sign-out": false} {
		if prefix(&betterauth.Request{Path: path}) != want {
			t.Errorf("%s: %t", path, !want)
		}
	}
	if betterauth.Paths()(&betterauth.Request{Path: "/ok"}) || !betterauth.Always(nil) {
		t.Error("no path matches everything, or Always does not")
	}
}
