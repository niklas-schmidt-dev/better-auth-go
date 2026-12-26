package passkey

import (
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

func TestCovers(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		hosts []string
		rpID  string
		want  bool
	}{
		{[]string{"*.localhost:3000"}, "localhost", true}, {[]string{"app-?.localhost:3000"}, "localhost", true},
		{[]string{"example.com", "*.vercel.app"}, "example.com", false}, {[]string{"*.localhost:3000"}, "", false},
		{[]string{"https://*.example.com"}, "example.com", true}, {[]string{"*.eu.example.com"}, "example.com", true},
		{[]string{"*.example.com"}, "auth.example.com", true}, {[]string{"*"}, "example.com", true},
		{[]string{"example.com", "auth.example.com"}, "example.com", false}, {[]string{"*.badexample.com"}, "example.com", false},
	} {
		if got := covers(&betterauth.DynamicBaseURLConfig{AllowedHosts: tt.hosts}, tt.rpID); got != tt.want {
			t.Errorf("covers(%q, %q) = %t", tt.hosts, tt.rpID, got)
		}
	}
	if covers(nil, "example.com") {
		t.Error("a fixed base URL has no wildcard")
	}
}
