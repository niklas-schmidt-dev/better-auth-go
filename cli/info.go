package cli

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"text/tabwriter"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// Info is what the info command shows. It holds no secrets.
type Info struct {
	System     SystemInfo     `json:"system"`
	BetterAuth BetterAuthInfo `json:"betterAuth"`
	// Modules are the database drivers and similar dependencies in the program.
	Modules []ModuleInfo `json:"modules"`
	// Server is nil if there is none or it could not be opened.
	Server *ServerInfo `json:"server,omitzero"`
	Error  string      `json:"error,omitzero"`
}

// SystemInfo describes the machine.
type SystemInfo struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
	CPUs int    `json:"cpus"`
	Go   string `json:"go"`
}

// BetterAuthInfo holds versions.
type BetterAuthInfo struct {
	Version string `json:"version"`
	// CompatibleWith is the version of the TypeScript server.
	CompatibleWith string `json:"compatibleWith"`
}

// ModuleInfo is a dependency.
type ModuleInfo struct {
	Path    string `json:"path"`
	Version string `json:"version"`
}

// ServerInfo describes a configuration without its secrets.
type ServerInfo struct {
	BaseURL          string   `json:"baseURL"` // empty if it follows the request
	Database         string   `json:"database"`
	IDs              string   `json:"ids"`
	Tables           []string `json:"tables"`
	SecondaryStorage bool     `json:"secondaryStorage"`
	Password         bool     `json:"password"` // sign-in with a password
	Providers        []string `json:"providers"`
	Plugins          []string `json:"plugins"`
	SessionLifetime  string   `json:"sessionLifetime"`
	CookieCache      bool     `json:"cookieCache"`
	SecretVersions   int      `json:"secretVersions"`
}

var infoCommand = command{
	name: "info", summary: "Show versions and the configuration in use", server: true, optional: true,
	about:   "Show the versions and the configuration of the server, for bug reports. Secrets,\nconnection strings and client credentials are left out.",
	example: "info\ninfo --json",
	setup: func(flags *flag.FlagSet) func(context.Context, *run) error {
		const usage = "write JSON"
		asJSON := flags.Bool("json", false, usage)
		flags.BoolVar(asJSON, "j", false, usage)
		return func(ctx context.Context, r *run) error {
			if err := r.noArguments(); err != nil {
				return err
			}
			info, err := r.info(ctx)
			if err != nil {
				return err
			}
			if *asJSON {
				b, err := json.Marshal(info, jsontext.WithIndent("  "))
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(r.Stdout, "%s\n", b)
				return err
			}
			r.printInfo(info)
			return nil
		}
	},
}

// interesting are the modules worth mentioning in a bug report.
var interesting = []string{
	"github.com/jackc/pgx/v5", "github.com/lib/pq", "github.com/go-sql-driver/mysql", "modernc.org/sqlite", "github.com/mattn/go-sqlite3",
	"github.com/microsoft/go-mssqldb", "go.mongodb.org/mongo-driver/v2", "github.com/redis/go-redis/v9", "github.com/go-webauthn/webauthn",
}

func (r *run) info(ctx context.Context) (*Info, error) {
	info := &Info{
		System:     SystemInfo{OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU(), Go: runtime.Version()},
		BetterAuth: BetterAuthInfo{Version: version(), CompatibleWith: betterauth.UpstreamVersion},
	}
	if build, ok := debug.ReadBuildInfo(); ok {
		for _, path := range interesting {
			for _, m := range build.Deps {
				if m.Path == path {
					info.Modules = append(info.Modules, ModuleInfo{m.Path, m.Version})
				}
			}
		}
	}
	if r.Open == nil {
		return info, nil
	}
	err := r.withServer(ctx, func(auth *betterauth.Auth) error {
		info.Server = describe(auth)
		return nil
	})
	if _, wrongUsage := errors.AsType[*failure](err); wrongUsage {
		return nil, err
	}
	if err != nil && !errors.Is(err, errNoServer) {
		info.Error = err.Error()
	}
	return info, nil
}

func describe(auth *betterauth.Auth) *ServerInfo {
	c := auth.Config()
	s := &ServerInfo{
		BaseURL: auth.BaseURL(), Database: auth.DB().Driver().Name(), IDs: "random", SecondaryStorage: auth.KV() != nil,
		Password: c.EmailPassword.Enabled, SessionLifetime: c.Session.ExpiresIn.String(), CookieCache: c.Session.CookieCache.Enabled,
		SecretVersions: len(c.Secrets),
	}
	switch ids := c.Advanced.IDs; {
	case ids.UUID():
		s.IDs = "uuid"
	case ids.Serial():
		s.IDs = "serial"
	case ids.Database():
		s.IDs = "database"
	case ids.Custom():
		s.IDs = "custom"
	}
	for _, t := range auth.Schema() {
		s.Tables = append(s.Tables, t.Name)
	}
	for _, p := range auth.Providers() {
		s.Providers = append(s.Providers, p.ID())
	}
	for _, p := range c.Plugins {
		s.Plugins = append(s.Plugins, p.ID())
	}
	return s
}

func (r *run) printInfo(info *Info) {
	w := tabwriter.NewWriter(r.Stdout, 0, 0, 2, ' ', 0)
	section := func(title string, rows ...[2]string) {
		fmt.Fprintf(w, "%s\n", r.paint(r.Stdout, bold, title))
		for _, row := range rows {
			fmt.Fprintf(w, "  %s\t%s\n", row[0], row[1])
		}
	}
	section("System", [2]string{"Platform", fmt.Sprintf("%s/%s, %d CPUs", info.System.OS, info.System.Arch, info.System.CPUs)}, [2]string{"Go", info.System.Go})
	section("Better Auth", [2]string{"Version", info.BetterAuth.Version}, [2]string{"Compatible with", info.BetterAuth.CompatibleWith})
	if len(info.Modules) > 0 {
		var rows [][2]string
		for _, m := range info.Modules {
			rows = append(rows, [2]string{m.Path, m.Version})
		}
		section("Modules", rows...)
	}
	if s := info.Server; s != nil {
		list := func(v []string) string {
			if len(v) == 0 {
				return "none"
			}
			return strings.Join(v, ", ")
		}
		onOff := map[bool]string{true: "on", false: "off"}
		base := s.BaseURL
		if base == "" {
			base = "from the request"
		}
		section("Server",
			[2]string{"Base URL", base}, [2]string{"Database", s.Database + ", " + s.IDs + " ids"}, [2]string{"Tables", list(s.Tables)},
			[2]string{"Secondary storage", onOff[s.SecondaryStorage]}, [2]string{"Password sign-in", onOff[s.Password]}, [2]string{"Providers", list(s.Providers)},
			[2]string{"Plugins", list(s.Plugins)}, [2]string{"Session lifetime", s.SessionLifetime}, [2]string{"Cookie cache", onOff[s.CookieCache]})
	}
	w.Flush()
	if info.Error != "" {
		r.errorf("the server could not be opened: %s", info.Error)
	}
	if r.interactive() {
		r.notef("Add this to bug reports. --json writes it for machines.")
	}
}
