package secret

import (
	"cmp"
	"slices"
	"strings"
	"testing"
)

const strong = "k7Jq2vXw9ZpL4sRt8NbY1mCd6GhF3aEu"

func TestParseVersions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		in      string
		want    []Version
		wantErr string
	}{
		{"empty", "", nil, ""},
		{"several", "2:" + secretB + ",1:" + secretA, []Version{{2, secretB}, {1, secretA}}, ""},
		{"whitespace", "1: foo , 2:bar ", []Version{{1, "foo"}, {2, "bar"}}, ""},
		{"colon in secret", "1:a:b", []Version{{1, "a:b"}}, ""},
		{"no colon", "noseparator", nil, "expected"},
		{"negative version", "-1:secret", nil, "non-negative integer"},
		{"non-integer version", "abc:secret", nil, "non-negative integer"},
		{"empty secret", "1:", nil, "is empty"},
		{"position of the bad entry", "1:valid-secret,bare-secret-0123456789", nil, "position 2"},
		{"secret before the colon", "Zm9vYmFyYmF6cXV4cXV1eA:tail", nil, "position 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseVersions(tt.in)
			if tt.wantErr == "" {
				if err != nil || !slices.Equal(got, tt.want) {
					t.Errorf("ParseVersions = %v, %v; want %v", got, err, tt.want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ParseVersions = %v, want %q", err, tt.wantErr)
			}
			for _, leak := range []string{"bare-secret", "Zm9v", "noseparator"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error reveals the entry: %v", err)
				}
			}
		})
	}
}

func TestNewVersioned(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		versions []Version
		wantErr  string
	}{
		{"empty", nil, "at least one"},
		{"duplicate", []Version{{1, secretA}, {1, secretB}}, "duplicate version 1"},
		{"negative", []Version{{-1, secretA}}, "non-negative integer"},
		{"empty secret", []Version{{1, ""}}, "is empty"},
		{"valid", []Version{{2, secretB}, {1, secretA}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewVersioned(tt.versions, "")
			if (err == nil) != (tt.wantErr == "") || err != nil && !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("NewVersioned = %v, want %q", err, tt.wantErr)
			}
		})
	}
	if _, err := New(""); err == nil {
		t.Error("New accepts an empty secret")
	}
}

func TestSource(t *testing.T) {
	t.Parallel()
	env := func(pairs ...string) func(string) string {
		return func(name string) string {
			if i := slices.Index(pairs, name); i >= 0 && i%2 == 0 {
				return pairs[i+1]
			}
			return ""
		}
	}
	tests := []struct {
		name         string
		source       Source
		signs        string // the secret expected to sign
		opens        string // a legacy secret expected to decrypt bare values
		wantWarnings int
		wantErr      bool
	}{
		{"option wins over environment", Source{Secret: strong, Getenv: env("BETTER_AUTH_SECRET", secretB, "AUTH_SECRET", secretA)}, strong, strong, 0, false},
		{"BETTER_AUTH_SECRET", Source{Getenv: env("BETTER_AUTH_SECRET", strong, "AUTH_SECRET", secretA)}, strong, strong, 0, false},
		{"AUTH_SECRET", Source{Getenv: env("AUTH_SECRET", strong)}, strong, strong, 0, false},
		{"environment is ignored without Getenv", Source{}, "", "", 0, true},
		{"default is refused", Source{Secret: Default}, "", "", 0, true},
		{"default when allowed", Source{AllowDefault: true}, Default, Default, 0, false},
		{"short secret", Source{Secret: "short"}, "short", "short", 2, false},
		{"low entropy", Source{Secret: strings.Repeat("ab", 20)}, strings.Repeat("ab", 20), strings.Repeat("ab", 20), 1, false},
		{"versions with legacy secret", Source{Versions: []Version{{2, strong}}, Secret: secretA}, strong, secretA, 0, false},
		{"versions from the environment", Source{Getenv: env("BETTER_AUTH_SECRETS", "2:"+strong+",1:"+secretB, "BETTER_AUTH_SECRET", secretA)}, strong, secretA, 0, false},
		{"weak current version", Source{Versions: []Version{{2, "short"}, {1, strong}}}, "short", "", 2, false},
		{"default is no legacy secret", Source{Versions: []Version{{1, strong}}, Secret: Default}, strong, "", 0, false},
		{"empty versions", Source{Versions: []Version{}, Secret: strong}, "", "", 0, true},
		{"invalid versions in the environment", Source{Getenv: env("BETTER_AUTH_SECRETS", "nope")}, "", "", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			keys, warnings, err := tt.source.Keyring()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Keyring = %v, want error %t", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if len(warnings) != tt.wantWarnings {
				t.Errorf("warnings = %q, want %d", warnings, tt.wantWarnings)
			}
			message := []byte("m")
			if !keys.Verify(message, must(New(tt.signs)).Sign(message)) {
				t.Error("another secret signs")
			}
			legacy := must(New(cmp.Or(tt.opens, Default))).Encrypt("x")
			if _, err := keys.Decrypt(legacy); (err == nil) != (tt.opens != "") {
				t.Errorf("Decrypt of a legacy value = %v", err)
			}
		})
	}
}
