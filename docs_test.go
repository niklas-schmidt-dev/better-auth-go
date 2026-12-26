package betterauth_test

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// configFields returns the paths of all settings, as in "Session.ExpiresIn".
func configFields(t reflect.Type, prefix string) []string {
	var out []string
	for f := range t.Fields() {
		path := prefix + f.Name
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		switch {
		case !f.IsExported():
		case ft.Kind() == reflect.Struct && ft.PkgPath() == t.PkgPath() && !slices.Contains([]string{"DatabaseHooks", "ErrorPage"}, ft.Name()),
			ft == reflect.TypeFor[netx.ClientIP]():
			out = append(out, configFields(ft, path+".")...)
		default:
			out = append(out, path)
		}
	}
	return out
}

// TestConfigurationDocs keeps docs/configuration.md in step with Config.
func TestConfigurationDocs(t *testing.T) {
	t.Parallel()
	doc, err := os.ReadFile("docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	fields := configFields(reflect.TypeFor[betterauth.Config](), "")
	named := map[string]bool{}
	name := regexp.MustCompile("`([A-Z][A-Za-z0-9]*(?:\\.[A-Z][A-Za-z0-9]*)*)`")
	for line := range strings.Lines(string(doc)) {
		if strings.HasPrefix(line, "## Tables and columns") {
			break
		}
		cells := strings.Split(line, "|")
		if len(cells) < 5 {
			continue
		}
		for _, cell := range cells[1:3] { // the Go field is in the second, or the first without a counterpart
			for _, m := range name.FindAllStringSubmatch(cell, -1) {
				named[m[1]] = true
				if !slices.Contains(fields, m[1]) {
					t.Errorf("Config has no field %s", m[1])
				}
			}
		}
	}
	for _, f := range fields {
		if !named[f] {
			t.Errorf("%s is not documented", f)
		}
	}
}

// Custom names, additional columns and a hook, as in docs/configuration.md.
func ExampleConfig() {
	ctx := context.Background()
	auth, err := betterauth.New(ctx, betterauth.Config{
		BaseURL:       "https://example.com",
		Secret:        secret.RandomString(32),
		Database:      memory.New(),
		EmailPassword: betterauth.EmailPassword{Enabled: true},
		User: betterauth.UserConfig{Table: db.TableOptions{
			Name:    "app_users",
			Columns: map[string]string{"email": "e_mail"},
			Extra: []*db.Column{
				{Name: "locale", Kind: db.KindString, Nullable: true},
				{Name: "role", Kind: db.KindString, ReadOnly: true, Default: func() any { return "member" }, DefaultConst: true},
			},
		}},
		DatabaseHooks: betterauth.DatabaseHooks{
			User: betterauth.Hooks[betterauth.User]{
				BeforeCreate: func(ctx context.Context, u *betterauth.User) error {
					if strings.HasSuffix(u.Email, "@example.org") {
						return betterauth.ErrCancelWrite
					}
					u.Name = strings.TrimSpace(u.Name)
					return nil
				},
			},
		},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer auth.Close(ctx)

	res, err := auth.API.SignUpEmail.Call(ctx, betterauth.SignUpEmailInput{Name: " Ada ", Email: "ada@example.com", Password: "correct horse"})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(res.User.Name, res.User.Extra["role"], res.User.Extra["locale"])
	// Output: Ada member <nil>
}
