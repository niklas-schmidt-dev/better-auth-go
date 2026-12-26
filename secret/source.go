package secret

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode/utf16"
)

// Default is the well-known secret for development. It protects nothing.
const Default = "better-auth-secret-12345678901234567890"

const (
	minSecretLength = 32
	minSecretBits   = 120
)

// Source lists where the secrets of a server come from.
type Source struct {
	// Versions are rotating secrets, the current one first. They default to
	// the environment variable BETTER_AUTH_SECRETS.
	Versions []Version
	// Secret defaults to BETTER_AUTH_SECRET, then AUTH_SECRET. Next to
	// Versions it only opens values from the time before them.
	Secret string
	// Getenv reads the environment, usually os.Getenv. Nil ignores it.
	Getenv func(name string) string
	// AllowDefault falls back to [Default] when nothing is configured. It is
	// meant for development and tests.
	AllowDefault bool
}

// Keyring resolves the configured secrets. The warnings describe weak ones and
// are safe to log.
func (s Source) Keyring() (keys *Keyring, warnings []string, err error) {
	getenv := s.Getenv
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	single := s.Secret
	for _, name := range []string{"BETTER_AUTH_SECRET", "AUTH_SECRET"} {
		if single == "" {
			single = getenv(name)
		}
	}

	versions := s.Versions
	if versions == nil {
		if versions, err = ParseVersions(getenv("BETTER_AUTH_SECRETS")); err != nil {
			return nil, nil, err
		}
	}
	if versions != nil {
		if single == Default {
			single = ""
		}
		if keys, err = NewVersioned(versions, single); err != nil {
			return nil, nil, err
		}
		current := versions[0]
		if length(current.Value) < minSecretLength {
			warnings = append(warnings, fmt.Sprintf("the current secret (version %d) should be at least 32 characters long", current.Number))
		}
		if entropy(current.Value) < minSecretBits {
			warnings = append(warnings, "the current secret has low entropy, use a randomly generated one")
		}
		return keys, warnings, nil
	}

	if single == "" {
		single = Default
	}
	if single == Default {
		if !s.AllowDefault {
			return nil, nil, errors.New("secret: no secret is configured, or it is the public default; set BETTER_AUTH_SECRET")
		}
		return newSingle(single), nil, nil
	}
	if length(single) < minSecretLength {
		warnings = append(warnings, "BETTER_AUTH_SECRET should be at least 32 characters long, generate one with `openssl rand -base64 32`")
	}
	if entropy(single) < minSecretBits {
		warnings = append(warnings, "BETTER_AUTH_SECRET has low entropy, use a randomly generated one")
	}
	return newSingle(single), warnings, nil
}

// ParseVersions reads the BETTER_AUTH_SECRETS format, "2:current,1:previous".
// An empty string yields nil. Errors never contain secrets.
func ParseVersions(s string) ([]Version, error) {
	if s == "" {
		return nil, nil
	}
	var versions []Version
	for i, entry := range strings.Split(s, ",") {
		number, value, ok := strings.Cut(strings.TrimSpace(entry), ":")
		if !ok {
			return nil, fmt.Errorf(`secret: invalid BETTER_AUTH_SECRETS entry at position %d: expected "<version>:<secret>"`, i+1)
		}
		n, ok := parseVersion(strings.TrimSpace(number))
		if !ok {
			return nil, fmt.Errorf("secret: invalid version in BETTER_AUTH_SECRETS at position %d: must be a non-negative integer", i+1)
		}
		if value = strings.TrimSpace(value); value == "" {
			return nil, fmt.Errorf("secret: version %d in BETTER_AUTH_SECRETS is empty", n)
		}
		versions = append(versions, Version{n, value})
	}
	return versions, nil
}

// length counts UTF-16 units, like the servers sharing this configuration do.
func length(s string) int {
	n := 0
	for _, r := range s {
		n += max(utf16.RuneLen(r), 1)
	}
	return n
}

// entropy is a rough upper bound in bits: every character is assumed to be an
// independent choice from the characters that occur.
func entropy(s string) float64 {
	unique := map[rune]struct{}{}
	for _, r := range s {
		unique[r] = struct{}{}
	}
	if len(unique) == 0 {
		return 0
	}
	return float64(length(s)) * math.Log2(float64(len(unique)))
}
