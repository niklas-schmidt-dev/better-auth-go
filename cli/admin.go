package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
)

type adminFlags struct {
	email, password, name, role, data string
	passwordStdin, unverified         bool
	force, yes                        *bool
}

var createAdminCommand = command{
	name: "create-admin", summary: "Create an administrator", server: true,
	about:   "Create a user with the role of an administrator. The server needs the admin plugin.\nWhat is missing is asked for. In scripts pass the password through standard input,\nsince other users of the machine can see arguments.",
	example: "create-admin --email admin@example.com\ncreate-admin --email admin@example.com --password-stdin --yes < password.txt",
	setup: func(flags *flag.FlagSet) func(context.Context, *run) error {
		f := &adminFlags{}
		flags.StringVar(&f.email, "email", "", "the `address` of the user")
		flags.StringVar(&f.password, "password", "", "the `password` of the user")
		flags.BoolVar(&f.passwordStdin, "password-stdin", false, "read the password from standard input")
		flags.StringVar(&f.name, "name", "Admin", "the `name` of the user")
		flags.StringVar(&f.role, "role", "admin", "the `role` of the user")
		flags.StringVar(&f.data, "data", "", "values for additional columns, as a `JSON` object")
		flags.BoolVar(&f.unverified, "no-email-verified", false, "do not mark the address as verified")
		f.force = flags.Bool("force", false, "create the user even if there are others")
		f.yes = yesFlag(flags)
		return func(ctx context.Context, r *run) error {
			if err := r.noArguments(); err != nil {
				return err
			}
			data := map[string]any{}
			if f.data != "" {
				v, err := jsonx.Decode([]byte(f.data))
				if err != nil {
					return Usagef("--data must be valid JSON")
				}
				var ok bool
				if data, ok = v.(map[string]any); !ok {
					return Usagef("--data must be a JSON object")
				}
			}
			data["emailVerified"] = !f.unverified
			return r.withServer(ctx, func(auth *betterauth.Auth) error { return r.createAdmin(ctx, auth, f, data) })
		}
	},
}

func (r *run) createAdmin(ctx context.Context, auth *betterauth.Auth, f *adminFlags, data map[string]any) error {
	plugin, ok := betterauth.Lookup[*admin.Plugin](auth)
	if !ok {
		return errors.New("the server has no admin plugin. Add admin.New(admin.Config{}) to Config.Plugins")
	}
	if err := needDatabase(auth); err != nil {
		return err
	}
	if err := r.askForUser(ctx, f); err != nil {
		return err
	}
	n, err := auth.DB().Count[betterauth.User](ctx)
	if err != nil {
		return fmt.Errorf("the existing users could not be counted, is the database migrated? %w", err)
	}
	if n > 0 && !*f.yes && !*f.force {
		question := fmt.Sprintf("The database has %s. Create an administrator anyway?", count(int(n), "user", "users"))
		if err := r.confirm(ctx, question, "create an administrator next to other users"); err != nil {
			return declined(r, err, "No user was created.")
		}
	}
	res, err := plugin.CreateUser.Call(ctx, admin.CreateUserInput{Email: f.email, Password: f.password, Name: f.name, Role: []string{f.role}, Data: data})
	if err != nil {
		return err
	}
	fmt.Fprintf(r.Stdout, "Created an administrator.\nID:    %s\nEmail: %s\nRole:  %s\n", res.User.ID, res.User.Email, f.role)
	return nil
}

// askForUser completes the address and password.
func (r *run) askForUser(ctx context.Context, f *adminFlags) (err error) {
	const action = "create an administrator"
	if f.passwordStdin {
		if f.password != "" {
			return Usagef("--password and --password-stdin exclude each other")
		}
		line, err := r.lines.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if f.password = strings.TrimRight(line, "\r\n"); f.password == "" {
			return Usagef("standard input holds no password")
		}
	}
	if f.email == "" {
		if f.email, err = r.ask(ctx, "Email address:", action, "--email", false); err != nil {
			return declined(r, err, "No user was created.")
		}
	}
	if !netx.IsEmail(f.email) {
		return Usagef("%q is no email address", f.email)
	}
	if f.password == "" {
		if f.password, err = r.ask(ctx, "Password:", action, "--password-stdin", true); err != nil {
			return declined(r, err, "No user was created.")
		}
		if f.password == "" {
			return Usagef("a password is required")
		}
	}
	return nil
}
