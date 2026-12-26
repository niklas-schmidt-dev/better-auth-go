package cli_test

import (
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
)

// staffed is a migrated project with the admin plugin.
func staffed(t *testing.T, change ...func(*betterauth.Config)) *project {
	t.Helper()
	p := newProject(t, append(change, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, admin.New(admin.Config{})) })...)
	p.migrate(t)
	return p
}

type row struct {
	name, email, role, image string
	verified                 bool
}

func (p *project) users(t *testing.T) (out []row) {
	t.Helper()
	rows, err := p.db.QueryContext(t.Context(), `SELECT name, email, coalesce(role, ''), coalesce(image, ''), emailVerified FROM user ORDER BY createdAt, id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.name, &r.email, &r.role, &r.image, &r.verified); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

const password = "secure-password"

func TestCreateAdmin(t *testing.T) {
	t.Parallel()
	base := []string{"create-admin", "--email", "Admin@Example.com", "--password", password}
	for name, c := range map[string]struct {
		args  []string
		input string
		want  row
	}{
		"with a name":  {append(base, "--name", "Root Admin"), "", row{"Root Admin", "admin@example.com", "admin", "", true}},
		"default name": {base, "", row{"Admin", "admin@example.com", "admin", "", true}},
		"data":         {append(base, "--data", `{"image":"https://example.com/avatar.png"}`), "", row{"Admin", "admin@example.com", "admin", "https://example.com/avatar.png", true}},
		"unverified":   {append(base, "--no-email-verified"), "", row{"Admin", "admin@example.com", "admin", "", false}},
		"another role": {append(base, "--role", "user"), "", row{"Admin", "admin@example.com", "user", "", true}},
		"stdin":        {[]string{"create-admin", "--email", "admin@example.com", "--password-stdin"}, password + "\r\n", row{"Admin", "admin@example.com", "admin", "", true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := staffed(t, func(c *betterauth.Config) { c.EmailPassword.RequireEmailVerification = name != "unverified" })
			p.input = strings.NewReader(c.input)
			p.run(t, c.args...).want(t, 0, "Created an administrator.", "admin@example.com").lacks(t, password)
			if users := p.users(t); len(users) != 1 || users[0] != c.want {
				t.Fatalf("users = %+v", users)
			}
			in, err := p.auth(t).API.SignInEmail.Call(t.Context(), betterauth.SignInEmailInput{Email: "admin@example.com", Password: password})
			if err != nil {
				t.Fatal(err)
			}
			if in.User.Email != "admin@example.com" {
				t.Errorf("signed in %+v", in.User)
			}
		})
	}
}

func TestCreateAdminQuestions(t *testing.T) {
	t.Parallel()
	p := staffed(t)
	p.at("root@example.com", password).run(t, "create-admin").want(t, 0, "Email address:", "Password:").lacks(t, password)
	if users := p.users(t); len(users) != 1 || users[0].email != "root@example.com" {
		t.Fatalf("users = %+v", users)
	}

	second := []string{"create-admin", "--email", "second@example.com", "--password", password}
	p.at("n").run(t, second...).want(t, 130, "The database has 1 user. Create an administrator anyway?", "No user was created.")
	p.run(t, second...).want(t, 2, "without --yes")
	if n := len(p.users(t)); n != 1 {
		t.Fatalf("there are %d users", n)
	}
	p.at("y").run(t, second...).want(t, 0)
	p.run(t, "create-admin", "--email", "third@example.com", "--password", password, "--yes").want(t, 0)
	p.run(t, "create-admin", "--email", "fourth@example.com", "--password", password, "--force").want(t, 0)
	if n := len(p.users(t)); n != 4 {
		t.Errorf("there are %d users", n)
	}
}

func TestCreateAdminErrors(t *testing.T) {
	t.Parallel()
	p := staffed(t)
	args := func(more ...string) []string { return append([]string{"create-admin"}, more...) }
	valid := args("--email", "admin@example.com", "--password", password)
	for name, c := range map[string]struct {
		args   []string
		status int
		want   string
	}{
		"no address":        {args("--password", password), 2, "cannot create an administrator without --email"},
		"no password":       {args("--email", "admin@example.com"), 2, "without --password-stdin"},
		"empty stdin":       {args("--email", "admin@example.com", "--password-stdin"), 2, "standard input holds no password"},
		"both passwords":    {append(valid, "--password-stdin"), 2, "exclude each other"},
		"malformed address": {args("--email", "admin", "--password", password), 2, `"admin" is no email address`},
	} {
		t.Run(name, func(t *testing.T) { p.run(t, c.args...).want(t, c.status, c.want).lacks(t, password) })
	}
	if n := len(p.users(t)); n != 0 {
		t.Fatalf("there are %d users", n)
	}

	t.Run("declined address", func(t *testing.T) {
		q := p.at()
		q.input = strings.NewReader("")
		q.run(t, "create-admin").want(t, 2, "without --email")
	})
	t.Run("duplicate", func(t *testing.T) {
		p.run(t, valid...).want(t, 0)
		p.run(t, append(valid, "--force")...).want(t, 1, "already exists")
		if n := len(p.users(t)); n != 1 {
			t.Errorf("there are %d users", n)
		}
	})
	t.Run("no plugin", func(t *testing.T) {
		q := newProject(t)
		q.migrate(t)
		q.run(t, valid...).want(t, 1, "the server has no admin plugin")
	})
	t.Run("not migrated", func(t *testing.T) {
		q := newProject(t, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, admin.New(admin.Config{})) })
		q.run(t, valid...).want(t, 1, "the existing users could not be counted, is the database migrated?", "user")
	})
	t.Run("memory", func(t *testing.T) {
		q := newProject(t, func(c *betterauth.Config) {
			c.Database = nil
			c.Plugins = append(c.Plugins, admin.New(admin.Config{}))
		})
		q.run(t, valid...).want(t, 1, "the server has no database")
	})
}
