// Command manifestdiff prints the difference between two manifests as
// Markdown.
//
//	go run ./tools/manifestdiff stable beta
//	go run ./tools/manifestdiff 1.7.32 path/to/manifest.json
//
// The arguments are versions with a manifest in upstream/, "stable", "beta",
// or files. Without arguments it compares the tracked stable version with the
// tracked beta.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/manifest"
	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/upstream"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "manifestdiff:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch len(args) {
	case 0:
		args = []string{"stable", "beta"}
	case 2:
	default:
		return fmt.Errorf("want two manifests, got %d arguments", len(args))
	}
	root, err := upstream.Root()
	if err != nil {
		return err
	}
	versions, err := upstream.LoadVersions(root)
	if err != nil {
		return err
	}
	var manifests [2]manifest.Manifest
	for i, arg := range args {
		if !strings.HasSuffix(arg, ".json") {
			arg = filepath.Join(root, "upstream", versions.Resolve(arg), "manifest.json")
		}
		if manifests[i], err = manifest.Load(arg); err != nil {
			return err
		}
	}
	fmt.Printf("# Better Auth %s compared with %s\n\n", manifests[1].Version(), manifests[0].Version())
	return manifest.WriteMarkdown(os.Stdout, manifest.Diff(manifests[0], manifests[1]))
}
