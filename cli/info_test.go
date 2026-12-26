package cli_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/cli"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/captcha"
	keys "github.com/niklas-schmidt-dev/better-auth-go/secret"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

func TestInfo(t *testing.T) {
	t.Parallel()
	p := newProject(t, func(c *betterauth.Config) {
		c.Social = append(c.Social, social.GitHub(social.Config{ClientID: "github-client", ClientSecret: "github-key"}))
		c.Secret, c.Secrets = "", []keys.Version{{Number: 2, Value: secret + "-2"}, {Number: 1, Value: secret + "-1"}}
		c.SecondaryStorage = db.NewMemoryKV()
		c.Advanced.IDs = db.UUIDs
	})
	p.plugins = func() []betterauth.Plugin {
		return []betterauth.Plugin{admin.New(admin.Config{}), captcha.New(captcha.Config{Provider: captcha.Turnstile{Secret: "turnstile-key"}})}
	}
	hidden := []string{secret, "turnstile-key", "github-client", "github-key"}

	r := p.run(t, "info", "--json").want(t, 0)
	r.lacks(t, hidden...)
	if r.stderr != "" {
		t.Errorf("stderr = %s", r.stderr)
	}
	var info cli.Info
	if err := json.Unmarshal([]byte(r.stdout), &info); err != nil {
		t.Fatal(err)
	}
	if info.System.OS != runtime.GOOS || info.System.Go != runtime.Version() || info.BetterAuth.CompatibleWith != betterauth.UpstreamVersion {
		t.Errorf("info = %+v", info)
	}
	if !slices.ContainsFunc(info.Modules, func(m cli.ModuleInfo) bool {
		return m.Path == "modernc.org/sqlite" && strings.HasPrefix(m.Version, "v1.")
	}) {
		t.Errorf("modules = %+v", info.Modules)
	}
	s := info.Server
	if s == nil || s.BaseURL != "http://localhost:3000/api/auth" || s.Database != "sqlite" || s.IDs != "uuid" || !s.SecondaryStorage || !s.Password || s.SecretVersions != 2 {
		t.Fatalf("server = %+v", s)
	}
	if !slices.Equal(s.Plugins, []string{"admin", "captcha"}) || !slices.Equal(s.Providers, []string{"github"}) || !slices.Contains(s.Tables, "account") {
		t.Errorf("server = %+v", s)
	}
	if short := p.run(t, "info", "-j"); short.stdout != r.stdout {
		t.Errorf("-j printed %s", short.stdout)
	}

	text := p.run(t, "info").want(t, 0, "Platform", runtime.Version(), "sqlite, uuid ids", "admin, captcha", "github")
	text.lacks(t, append(hidden, "bug reports")...)
	p.at().run(t, "info").want(t, 0, "Add this to bug reports.")
}

// TestInfoWithoutServer shows the versions if the configuration is broken.
func TestInfoWithoutServer(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][]string{"text": {"info"}, "json": {"info", "--json"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			app := &cli.App{Open: func(context.Context) (*betterauth.Auth, error) { return nil, errors.New("the settings are missing") }}
			r := run(t.Context(), app, &project{}, args...).want(t, 0, betterauth.UpstreamVersion, "the settings are missing")
			if name == "json" {
				var info cli.Info
				if err := json.Unmarshal([]byte(r.stdout), &info); err != nil || info.Server != nil || info.Error == "" {
					t.Errorf("info = %+v, %v", info, err)
				}
			}
		})
	}
}
