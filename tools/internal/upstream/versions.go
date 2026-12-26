// Package upstream locates releases of the TypeScript original and reads the
// test cases in their source.
package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
)

// Repository is where releases are cloned from.
const Repository = "https://github.com/better-auth/better-auth"

// Release is one tracked upstream version.
type Release struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	// ExtraPackages are packages that only this release publishes.
	ExtraPackages []string `json:"extraPackages,omitempty"`
	// Base is the newest stable release whose changes a prerelease contains.
	// Prereleases leave the main line early and get its later fixes with delay.
	Base string `json:"base,omitempty"`
}

// Versions is the content of upstream/versions.json.
type Versions struct {
	// Track names the channel this branch follows, "stable" or "beta".
	Track  string  `json:"track"`
	Stable Release `json:"stable"`
	Beta   Release `json:"beta"`
}

// Channel returns the release of a channel. "track" is the one this branch
// follows.
func (v *Versions) Channel(name string) (Release, bool) {
	if name == "track" {
		name = v.Track
	}
	switch name {
	case "stable":
		return v.Stable, true
	case "beta":
		return v.Beta, true
	}
	return Release{}, false
}

// Resolve turns "stable", "beta", "track" or a version into a version.
func (v *Versions) Resolve(name string) string {
	if release, ok := v.Channel(name); ok {
		return release.Version
	}
	return name
}

// LoadVersions reads upstream/versions.json below the repository root.
func LoadVersions(root string) (*Versions, error) {
	data, err := os.ReadFile(filepath.Join(root, "upstream", "versions.json"))
	if err != nil {
		return nil, err
	}
	v := new(Versions)
	if err := json.Unmarshal(data, v); err != nil {
		return nil, fmt.Errorf("upstream/versions.json: %w", err)
	}
	if _, ok := v.Channel(v.Track); !ok {
		return nil, fmt.Errorf("upstream/versions.json: unknown track %q", v.Track)
	}
	return v, nil
}

// Root returns the directory of the go.mod file above the working directory.
func Root() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("no go.mod above the working directory")
		}
		dir = parent
	}
}

// Checkout returns a directory with the source of a version. It keeps shallow
// clones in the user's cache directory.
func Checkout(ctx context.Context, version string) (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(cache, "better-auth-go", "upstream", "v"+version)
	if _, err := os.Stat(filepath.Join(dir, "packages")); err == nil {
		return dir, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return "", err
	}
	// Clone next to the target, so that an interrupted clone is never used.
	temporary, err := os.MkdirTemp(filepath.Dir(dir), ".clone-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(temporary)
	cmd := exec.CommandContext(ctx, "git", "-c", "advice.detachedHead=false", "clone", "--quiet", "--depth=1", "--branch=v"+version, Repository, temporary)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("cloning v%s: %w", version, err)
	}
	if err := os.Rename(temporary, dir); err != nil {
		return "", err
	}
	return dir, nil
}
