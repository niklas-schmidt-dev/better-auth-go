// Command upstreamwatch looks for Better Auth releases that are newer than
// the tracked ones and describes what changed.
//
//	go run ./tools/upstreamwatch                       # both channels, report on standard output
//	go run ./tools/upstreamwatch -channel stable
//	go run ./tools/upstreamwatch -channel beta -to 1.8.0
//	go run ./tools/upstreamwatch -out dir              # one Markdown file per new version and index.json
//
// It asks npm for the dist-tags latest and beta. For each new version it
// extracts the manifest of the published packages (this needs Node and pnpm),
// clones both versions, and reports changed manifest entries, changed source
// files per module, and new and removed test cases that the parity ledger does
// not know. The working tree stays as it is.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/manifest"
	"github.com/niklas-schmidt-dev/better-auth-go/tools/internal/upstream"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "upstreamwatch:", err)
		os.Exit(1)
	}
}

var validVersion = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$`)

// tags maps a channel to the npm dist-tag it follows.
var tags = map[string]string{"stable": "latest", "beta": "beta"}

func run(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("upstreamwatch", flag.ExitOnError)
	channel := flags.String("channel", "", "stable or beta; default both")
	to := flags.String("to", "", "compare with this `version` instead of asking npm; needs -channel")
	registry := flags.String("registry", "https://registry.npmjs.org", "npm registry `URL`")
	dir := flags.String("out", "", "`directory` for the reports; default standard output")
	noManifest := flags.Bool("no-manifest", false, "do not extract manifests")
	flags.Parse(args)

	channels := []string{"stable", "beta"}
	if *channel != "" {
		if tags[*channel] == "" {
			return fmt.Errorf("unknown channel %q", *channel)
		}
		channels = []string{*channel}
	} else if *to != "" {
		return fmt.Errorf("-to needs -channel")
	}

	root, err := upstream.Root()
	if err != nil {
		return err
	}
	versions, err := upstream.LoadVersions(root)
	if err != nil {
		return err
	}
	latest := map[string]string{}
	if *to != "" {
		latest[tags[*channel]] = *to
	} else if latest, err = distTags(ctx, *registry); err != nil {
		return err
	}

	index := []indexEntry{}
	for _, name := range channels {
		release, _ := versions.Channel(name)
		next := latest[tags[name]]
		if !validVersion.MatchString(next) { // It becomes part of paths and URLs.
			return fmt.Errorf("dist-tag %s: %q is not a version", tags[name], next)
		}
		if next == release.Version {
			fmt.Fprintf(os.Stderr, "%s: %s is current\n", name, next)
			continue
		}
		fmt.Fprintf(os.Stderr, "%s: %s -> %s\n", name, release.Version, next)
		r, err := inspect(ctx, root, name, release.Version, next, !*noManifest)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		entry := indexEntry{Channel: name, From: release.Version, To: next, Title: r.title(), File: name + ".md"}
		index = append(index, entry)
		if *dir == "" {
			fmt.Fprintf(out, "# %s\n\n%s", entry.Title, r.markdown())
			continue
		}
		if err := os.MkdirAll(*dir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*dir, entry.File), []byte(truncate(r.markdown())), 0o644); err != nil {
			return err
		}
	}
	if *dir == "" {
		return nil
	}
	data, err := json.MarshalIndent(index, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(*dir, "index.json"), append(data, '\n'), 0o644)
}

// indexEntry tells the workflow what to do with a report.
type indexEntry struct {
	Channel string `json:"channel"`
	From    string `json:"from"`
	To      string `json:"to"`
	Title   string `json:"title"`
	File    string `json:"file"`
}

func distTags(ctx context.Context, registry string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	url := strings.TrimSuffix(registry, "/") + "/-/package/better-auth/dist-tags"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, res.Status)
	}
	var tags map[string]string
	err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&tags)
	return tags, err
}

// inspect compares two versions. Its steps are independent and slow, so they
// run at the same time.
func inspect(ctx context.Context, root, channel, from, to string, withManifest bool) (*report, error) {
	r := &report{channel: channel, from: from, to: to}
	var before, after string
	clones, cloneCtx := errgroup.WithContext(ctx)
	clones.Go(func() (err error) { before, err = upstream.Checkout(cloneCtx, from); return err })
	clones.Go(func() (err error) { after, err = upstream.Checkout(cloneCtx, to); return err })

	if withManifest {
		// A failure is part of the report: a release that cannot be extracted
		// needs attention as well.
		changes, err := manifestChanges(ctx, root, from, to)
		r.manifest, r.manifestErr = changes, err
	} else {
		r.manifestErr = errSkipped
	}
	if err := clones.Wait(); err != nil {
		return nil, err
	}

	work, ctx := errgroup.WithContext(ctx)
	work.Go(func() (err error) { r.files, err = changedFiles(ctx, before, after); return err })
	work.Go(func() (err error) { r.tests, err = changedCases(root, before, after); return err })
	return r, work.Wait()
}

// manifestChanges extracts both manifests with the current extractor, into a
// temporary directory. A tracked manifest may come from an older extractor.
func manifestChanges(ctx context.Context, root, from, to string) ([]manifest.Change, error) {
	dir, err := os.MkdirTemp("", "upstreamwatch-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	var manifests [2]manifest.Manifest
	for i, version := range []string{from, to} {
		out := filepath.Join(dir, version)
		cmd := exec.CommandContext(ctx, "node", filepath.Join(root, "upstream", "with-version.mjs"), version, filepath.Join(root, "upstream", "extract"), "node", "src/extract.ts", out)
		// The extractor's messages are for humans, standard output is ours.
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("extracting the manifest of %s: %w", version, err)
		}
		if manifests[i], err = manifest.Load(filepath.Join(out, "manifest.json")); err != nil {
			return nil, err
		}
	}
	return manifest.Diff(manifests[0], manifests[1]), nil
}
