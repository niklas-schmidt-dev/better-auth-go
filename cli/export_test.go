package cli

// Fake replaces the terminal and the environment of a command line.
func (a *App) Fake(terminal func(stream any) bool, getenv func(string) string) {
	a.terminal, a.getenv = terminal, getenv
}

// The output of the info command as JSON.
type (
	Info       = report
	ModuleInfo = moduleInfo
)
