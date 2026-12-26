package betterauth_test

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// TestDependencies guards the size of every program that uses this package.
// Both template packages call methods by name. The linker then keeps all exported
// methods of all types it can reach, which is about 5 MB.
func TestDependencies(t *testing.T) {
	t.Parallel()
	tool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	out, err := exec.CommandContext(t.Context(), tool, "list", "-deps", ".", "./adapters/...", "./plugins/...", "./social").Output()
	if err != nil {
		t.Fatal("go list:", err)
	}
	for _, banned := range []string{"text/template", "html/template"} {
		if slices.Contains(strings.Fields(string(out)), banned) {
			t.Errorf("a library package depends on %s", banned)
		}
	}
}
