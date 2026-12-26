package cli_test

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/cli"
)

// TestMain turns the test binary into a program that hangs while it opens the
// server, for TestSignals.
func TestMain(m *testing.M) {
	if os.Getenv("BETTERAUTH_CLI_HANGS") != "" {
		go func() { // ends with the test, even if that crashes
			_, _ = io.Copy(io.Discard, os.Stdin)
			os.Exit(3)
		}()
		app := cli.App{Open: func(ctx context.Context) (*betterauth.Auth, error) {
			fmt.Println("opening")
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		app.Main()
	}
	os.Exit(m.Run())
}

func TestSignals(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		signal os.Signal
		status int
	}{"interrupt": {os.Interrupt, 130}, "terminate": {syscall.SIGTERM, 143}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			program, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), program, "migrate")
			cmd.Env = append(os.Environ(), "BETTERAUTH_CLI_HANGS=1")
			if _, err := cmd.StdinPipe(); err != nil {
				t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if line, err := bufio.NewReader(stdout).ReadString('\n'); line != "opening\n" {
				t.Fatalf("read %q, %v", line, err)
			}
			if err := cmd.Process.Signal(c.signal); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			if got := cmd.ProcessState.ExitCode(); got != c.status {
				t.Errorf("exit status %d, want %d", got, c.status)
			}
		})
	}
}

func TestHelp(t *testing.T) {
	t.Parallel()
	p := newProject(t)
	all := []string{"secret", "info", "generate", "migrate", "check", "create-admin", "version"}
	for _, args := range [][]string{nil, {"help"}, {"--help"}, {"-h"}} {
		r := p.run(t, args...).want(t, 0, "Usage:\n  auth <command> [flags]")
		if r.stderr != "" {
			t.Errorf("%q wrote to stderr: %s", args, r.stderr)
		}
		for _, name := range all {
			if !regexp.MustCompile(`(?m)^  ` + name + ` +[A-Z]`).MatchString(r.stdout) {
				t.Errorf("%q does not list %s", args, name)
			}
		}
	}
	for _, name := range all[:6] {
		a, b := p.run(t, name, "--help"), p.run(t, "help", name)
		a.want(t, 0, "Usage:\n  auth "+name+" [flags]\n", "Examples:\n  auth "+name)
		if a.stdout != b.stdout {
			t.Errorf("help %s and %s --help differ", name, name)
		}
	}
	p.run(t, "migrate", "--help").want(t, 0, "  -y, --yes   do not ask for confirmation\n")
	if tables := p.tables(t); len(tables) > 0 {
		t.Errorf("the help created %q", tables)
	}
}

func TestWithoutServer(t *testing.T) {
	t.Parallel()
	app := func() *cli.App { return &cli.App{} }
	p := &project{}
	run(t.Context(), app(), p).want(t, 0, "secret", "info").lacks(t, "migrate")
	run(t.Context(), app(), p, "migrate").want(t, 2, `unknown command "migrate"`)
	run(t.Context(), app(), p, "info").want(t, 0, "Platform").lacks(t, "Server", "Error")
	run(t.Context(), app(), p, "version").want(t, 0)
}

func TestWrongUsage(t *testing.T) {
	t.Parallel()
	p := newProject(t)
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"command":        {[]string{"migrat"}, `unknown command "migrat". Run "auth help" for the list.`},
		"help of what":   {[]string{"help", "migrat"}, `unknown command "migrat"`},
		"flag":           {[]string{"migrate", "--force"}, `-force. Run "auth migrate --help" for the flags.`},
		"argument":       {[]string{"migrate", "now"}, `unexpected argument "now"`},
		"check what":     {[]string{"check", "tables"}, `unexpected argument "tables"`},
		"secret for":     {[]string{"secret", "x"}, `unexpected argument "x"`},
		"data":           {[]string{"create-admin", "--data", "{"}, "--data must be valid JSON"},
		"data of a list": {[]string{"create-admin", "--data", "[]"}, "--data must be a JSON object"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if r := p.run(t, c.args...).want(t, 2, c.want); r.stdout != "" {
				t.Errorf("wrote to stdout: %s", r.stdout)
			}
		})
	}
}

func TestOpen(t *testing.T) {
	t.Parallel()
	p := newProject(t)
	t.Run("fails", func(t *testing.T) {
		t.Parallel()
		app := &cli.App{Open: func(context.Context) (*betterauth.Auth, error) { return nil, errors.New("the settings are missing") }}
		run(t.Context(), app, p, "migrate").want(t, 1, "Error: the settings are missing\n")
	})
	t.Run("without a cause", func(t *testing.T) {
		t.Parallel()
		app := &cli.App{Open: func(context.Context) (*betterauth.Auth, error) { return nil, nil }}
		run(t.Context(), app, p, "migrate").want(t, 1, "there is no server")
	})
	t.Run("flags", func(t *testing.T) {
		t.Parallel()
		var region string
		app := func() *cli.App {
			return &cli.App{
				Flags: func(f *flag.FlagSet) { f.StringVar(&region, "region", "eu", "the `place` of the database") },
				Open: func(ctx context.Context) (*betterauth.Auth, error) {
					if region != "eu" {
						return nil, cli.Usagef("there is no database in %s", region)
					}
					return p.open(ctx)
				},
			}
		}
		run(t.Context(), app(), p, "check", "--region", "mars").want(t, 2, "Error: there is no database in mars")
		run(t.Context(), app(), p, "info", "--region", "mars").want(t, 2, "Error: there is no database in mars")
		run(t.Context(), app(), p, "generate").want(t, 0, `create table "user"`)
		run(t.Context(), app(), p, "migrate", "--help").want(t, 0, `--region place   the place of the database (default "eu")`)
		run(t.Context(), app(), p, "secret", "--region", "eu").want(t, 2)
	})
}

// TestRun checks that the server of the application stays open.
func TestRun(t *testing.T) {
	t.Parallel()
	p := newProject(t)
	closed := false
	p.config.Plugins = append(p.config.Plugins, &closer{func() { closed = true }})
	auth := p.auth(t)
	if status := cli.Run(t.Context(), auth, []string{"migrate", "--yes"}); status != 0 {
		t.Errorf("exit status %d", status)
	}
	if len(p.tables(t)) == 0 {
		t.Error("nothing was migrated")
	}
	if closed {
		t.Error("the server was closed")
	}
	if p.run(t, "check").want(t, 0); !closed {
		t.Error("the server of App.Open was not closed")
	}
}

type closer struct{ f func() }

func (*closer) ID() string { return "closer" }
func (c *closer) Register(reg *betterauth.Registry) error {
	reg.OnClose(func(context.Context) error { c.f(); return nil })
	return nil
}

func TestSecret(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for range 3 {
		r := run(t.Context(), &cli.App{}, &project{}, "secret").want(t, 0)
		if !regexp.MustCompile(`^BETTER_AUTH_SECRET=[0-9a-f]{64}\n$`).MatchString(r.stdout) {
			t.Errorf("stdout = %q", r.stdout)
		}
		if !strings.Contains(r.stderr, ".env") {
			t.Errorf("stderr = %q", r.stderr)
		}
		seen[r.stdout] = true
	}
	if len(seen) != 3 {
		t.Error("a secret was repeated")
	}
}

// TestTerminals covers who can be asked, and where the question goes.
func TestTerminals(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		terminal []string
		env      map[string]string
		asks     bool
	}{
		"terminal":          {[]string{"stdin", "stdout", "stderr"}, nil, true},
		"stdout redirected": {[]string{"stdin", "stderr"}, nil, true},
		"stdin piped":       {[]string{"stdout", "stderr"}, nil, false},
		"stderr redirected": {[]string{"stdin", "stdout"}, nil, false},
		"CI":                {[]string{"stdin", "stdout", "stderr"}, map[string]string{"CI": "1"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProject(t).at("y")
			p.terminal, p.env = c.terminal, c.env
			r := p.run(t, "migrate")
			if strings.Contains(r.stdout, "Run it?") {
				t.Error("the question went to stdout")
			}
			if c.asks {
				r.want(t, 0, "Run it? [y/N]", "The migration is complete.")
				return
			}
			r.want(t, 2, "cannot run the migration without --yes, since there is no terminal to ask").lacks(t, "Run it?")
			if tables := p.tables(t); len(tables) > 0 {
				t.Errorf("it created %q", tables)
			}
		})
	}
}

func TestColors(t *testing.T) {
	t.Parallel()
	const escape = "\x1b["
	for name, c := range map[string]struct {
		terminal []string
		env      map[string]string
		colors   bool
	}{
		"terminal":     {[]string{"stderr"}, nil, true},
		"no terminal":  {[]string{"stdout"}, nil, false},
		"NO_COLOR":     {[]string{"stderr"}, map[string]string{"NO_COLOR": "1"}, false},
		"dumb":         {[]string{"stderr"}, map[string]string{"TERM": "dumb"}, false},
		"an old xterm": {[]string{"stderr"}, map[string]string{"TERM": "xterm"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := run(t.Context(), &cli.App{}, &project{terminal: c.terminal, env: c.env}, "secret").want(t, 0)
			if strings.Contains(r.stderr, escape) != c.colors || strings.Contains(r.stdout, escape) {
				t.Errorf("stdout = %q, stderr = %q", r.stdout, r.stderr)
			}
		})
	}
}

// TestInterrupted cancels the context while a question waits for its answer.
func TestInterrupted(t *testing.T) {
	t.Parallel()
	p := newProject(t).at()
	ctx, cancel := context.WithCancel(t.Context())
	p.input = &hanging{func() { cancel(); <-t.Context().Done() }}
	p.runContext(ctx, "migrate").want(t, 130, "Nothing ran.")
	if tables := p.tables(t); len(tables) > 0 {
		t.Errorf("it created %q", tables)
	}
}

type hanging struct{ f func() }

func (h *hanging) Read([]byte) (int, error) { h.f(); return 0, io.EOF }

func TestVersion(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"version"}, {"--version"}} {
		if r := run(t.Context(), &cli.App{}, &project{}, args...).want(t, 0); strings.TrimSpace(r.stdout) == "" || strings.Count(r.stdout, "\n") != 1 {
			t.Errorf("stdout = %q", r.stdout)
		}
	}
}
