// Package cli is the command line of an auth server. It writes and runs database
// migrations, checks the database, shows the configuration, creates secrets and
// the first administrator.
//
// The configuration of a server is Go code, so the commands belong into a program
// of the application. Either into one of its own, for example cmd/auth/main.go:
//
//	func main() {
//		auth, err := app.NewAuth(context.Background())
//		if err != nil {
//			log.Fatal(err)
//		}
//		cli.Main(auth)
//	}
//
//	$ go run ./cmd/auth migrate
//
// or as a subcommand of the server itself:
//
//	if len(os.Args) > 1 && os.Args[1] == "auth" {
//		os.Exit(cli.Run(ctx, auth, os.Args[2:]))
//	}
//
// The program cmd/better-auth does the same for a connection string and plugins
// with their default options, without an application.
//
// Results go to standard output, everything else to standard error. The exit
// status is 0 on success, 1 for a failure, 2 for wrong usage, which includes a
// question that nobody can answer because there is no terminal, and 130 if the
// user declines or interrupts.
package cli

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// The exit status of a run.
const (
	statusOK       = 0
	statusFailed   = 1
	statusUsage    = 2
	statusCanceled = 130
)

// App is a command line. The zero value of a field is its default.
type App struct {
	// Name is the command users type, as shown in help texts. The default is the
	// name of the program.
	Name string
	// Open returns the server. Only commands that need it call Open, and close
	// the server afterwards. Without it, those commands do not exist. For the info
	// command it may return nil if there is no server to show.
	Open func(ctx context.Context) (*betterauth.Auth, error)
	// Flags adds flags to the commands that call Open.
	Flags func(flags *flag.FlagSet)

	// The streams of the process are the default.
	Stdin          io.Reader
	Stdout, Stderr io.Writer

	// Replaced by tests.
	terminal func(stream any) bool
	getenv   func(string) string

	lines *bufio.Reader // of Stdin
}

// Main runs the command line of a server with the arguments of the process and
// exits.
func Main(auth *betterauth.Auth) { (&App{Open: opened(auth)}).Main() }

// Run runs the command line of a server and returns the exit status. The arguments
// do not include the name of the program. The server stays open.
func Run(ctx context.Context, auth *betterauth.Auth, args []string) int {
	return (&App{Open: opened(auth)}).Run(ctx, args)
}

func opened(auth *betterauth.Auth) func(context.Context) (*betterauth.Auth, error) {
	return func(context.Context) (*betterauth.Auth, error) { return auth, errKeepOpen }
}

// errKeepOpen is returned along with a server that belongs to the caller.
var errKeepOpen = errors.New("cli: the server belongs to the caller")

var errNoServer = errors.New("there is no server")

// Main runs the command line with the arguments of the process and exits. An
// interrupt cancels the running command, and a second one ends the process.
func (a *App) Main() {
	ctx, cancel := context.WithCancel(context.Background())
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	done := make(chan int, 1)
	go func() { done <- a.Run(ctx, os.Args[1:]) }()
	select {
	case status := <-done:
		os.Exit(status)
	case s := <-signals:
		cancel()
		select {
		case <-done:
		case <-signals:
		case <-time.After(5 * time.Second): // for a transaction to roll back
		}
		status := statusCanceled
		if s == syscall.SIGTERM {
			status = 128 + int(syscall.SIGTERM)
		}
		os.Exit(status)
	}
}

// command is an entry of the help text.
type command struct {
	name    string
	summary string // in the list of commands
	about   string // in the help of the command
	example string // arguments, one example per line
	// server says that the command calls App.Open, and optional that it also works
	// without.
	server, optional bool
	// setup declares the flags and returns the function that runs the command.
	setup func(flags *flag.FlagSet) func(ctx context.Context, r *run) error
}

func commands() []command {
	return []command{
		secretCommand, infoCommand, generateCommand, migrateCommand, checkCommand, createAdminCommand,
	}
}

// run is one invocation.
type run struct {
	*App
	args []string // after the flags
}

// failure is an error with an exit status. One without a text was reported before.
type failure struct {
	status int
	err    error
}

func (f *failure) Error() string {
	if f.err == nil {
		return ""
	}
	return f.err.Error()
}

func (f *failure) Unwrap() error { return f.err }

// Usagef returns an error for Open to report wrong flags. The exit status is 2.
func Usagef(format string, args ...any) error {
	return &failure{statusUsage, fmt.Errorf(format, args...)}
}

// reported ends the run without another message.
func reported(status int) error { return &failure{status: status} }

var errCanceled = &failure{status: statusCanceled}

// Run runs the command line and returns the exit status.
func (a *App) Run(ctx context.Context, args []string) int {
	c := *a
	c.Name = cmp.Or(c.Name, programName())
	if c.Stdin == nil {
		c.Stdin = os.Stdin
	}
	c.lines = bufio.NewReader(c.Stdin)
	if c.Stdout == nil {
		c.Stdout = os.Stdout
	}
	if c.Stderr == nil {
		c.Stderr = os.Stderr
	}
	if c.terminal == nil {
		c.terminal = isTerminal
	}
	if c.getenv == nil {
		c.getenv = os.Getenv
	}
	err := c.run(ctx, args)
	if err == nil {
		return statusOK
	}
	status := statusFailed
	if f, ok := errors.AsType[*failure](err); ok {
		status = f.status
	}
	if ctx.Err() != nil {
		return statusCanceled
	}
	if text := err.Error(); text != "" {
		c.errorf("%s", text)
	}
	return status
}

func programName() string {
	name := os.Args[0]
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	return strings.TrimSuffix(name, ".exe")
}

func (a *App) commands() []command {
	return slices.DeleteFunc(commands(), func(c command) bool { return c.server && !c.optional && a.Open == nil })
}

func (a *App) run(ctx context.Context, args []string) error {
	name := "help"
	if len(args) > 0 {
		name, args = args[0], args[1:]
	}
	switch name {
	case "help", "-h", "-help", "--help":
		if len(args) == 0 {
			a.help()
			return nil
		}
		name, args = args[0], []string{"--help"}
	case "version", "-version", "--version":
		fmt.Fprintln(a.Stdout, version())
		return nil
	}
	list := a.commands()
	i := slices.IndexFunc(list, func(c command) bool { return c.name == name })
	if i < 0 {
		return Usagef("unknown command %q. Run %q for the list.", name, a.Name+" help")
	}
	c := list[i]
	flags := flag.NewFlagSet(c.name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	action := c.setup(flags)
	if c.server && a.Open != nil && a.Flags != nil {
		a.Flags(flags)
	}
	switch err := flags.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		a.commandHelp(c, flags)
		return nil
	case err != nil:
		return Usagef("%w. Run %q for the flags.", err, a.Name+" "+c.name+" --help")
	}
	return action(ctx, &run{App: a, args: flags.Args()})
}

// noArguments refuses arguments that are no flags.
func (r *run) noArguments() error {
	if len(r.args) > 0 {
		return Usagef("unexpected argument %q", r.args[0])
	}
	return nil
}

// withServer opens the server for f.
func (r *run) withServer(ctx context.Context, f func(auth *betterauth.Auth) error) error {
	auth, err := r.Open(ctx)
	if errors.Is(err, errKeepOpen) {
		return f(auth)
	}
	if err != nil {
		return err
	}
	if auth == nil {
		return errNoServer
	}
	return errors.Join(f(auth), auth.Close(context.WithoutCancel(ctx)))
}

func (a *App) help() {
	w := a.Stdout
	fmt.Fprintf(w, "Manage the database and configuration of Better Auth.\n\nUsage:\n  %s <command> [flags]\n\nCommands:\n", a.Name)
	t := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
	for _, c := range a.commands() {
		fmt.Fprintf(t, "  %s\t%s\n", c.name, c.summary)
	}
	fmt.Fprint(t, "  version\tPrint the version\n")
	t.Flush()
	fmt.Fprintf(w, "\nRun %q for the flags of a command.\n", a.Name+" <command> --help")
}

func (a *App) commandHelp(c command, flags *flag.FlagSet) {
	w := a.Stdout
	fmt.Fprintf(w, "%s\n\nUsage:\n  %s %s [flags]\n", c.about, a.Name, c.name)
	if lines := flagLines(flags); len(lines) > 0 {
		fmt.Fprint(w, "\nFlags:\n")
		t := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
		for _, line := range lines {
			fmt.Fprintln(t, "  "+line)
		}
		t.Flush()
	}
	if c.example != "" {
		fmt.Fprint(w, "\nExamples:\n")
		for line := range strings.Lines(c.example) {
			fmt.Fprintf(w, "  %s %s", a.Name, line)
		}
		fmt.Fprintln(w)
	}
}

// flagLines describes the flags. One with a single letter is the short form of the
// one with the same description.
func flagLines(flags *flag.FlagSet) []string {
	short := map[string]string{}
	flags.VisitAll(func(f *flag.Flag) {
		if len(f.Name) == 1 {
			short[f.Usage] = f.Name
		}
	})
	var lines []string
	flags.VisitAll(func(f *flag.Flag) {
		if len(f.Name) == 1 {
			return
		}
		value, usage := flag.UnquoteUsage(f)
		line := "    --" + f.Name
		if s := short[f.Usage]; s != "" {
			line = "-" + s + ", --" + f.Name
		}
		if value != "" {
			line += " " + value
		}
		if f.DefValue != "" && f.DefValue != "false" {
			usage += fmt.Sprintf(" (default %q)", f.DefValue)
		}
		lines = append(lines, line+"\t"+usage)
	})
	return lines
}

// version returns the version of this module in the running program.
func version() string {
	const path = "github.com/niklas-schmidt-dev/better-auth-go"
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	if info.Main.Path == path {
		return cmp.Or(info.Main.Version, "(devel)")
	}
	for _, m := range info.Deps {
		if m.Path == path {
			if m.Replace != nil {
				return m.Replace.Version
			}
			return m.Version
		}
	}
	return "unknown"
}
