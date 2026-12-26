package secret

import (
	"strings"
	"testing"
)

func TestRandomString(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 6, 32, 1000} {
		got := RandomString(n)
		if len(got) != n || strings.Trim(got, urlSafe) != "" {
			t.Errorf("RandomString(%d) = %q", n, got)
		}
	}
	if first, second := RandomString(32), RandomString(32); first == second {
		t.Error("two random strings are equal")
	}
	if got := RandomStringFrom(200, Digits); strings.Trim(got, Digits) != "" {
		t.Errorf("RandomStringFrom(digits) = %q", got)
	}
}

// Taking a random byte modulo 100 would draw the first 56 characters three
// times for every two draws of the others.
func TestRandomStringIsUniform(t *testing.T) {
	t.Parallel()
	alphabet := make([]byte, 100)
	for i := range alphabet {
		alphabet[i] = byte(i + 1)
	}
	const draws = 1_000_000
	first := 0
	for _, c := range []byte(RandomStringFrom(draws, string(alphabet))) {
		if c <= 56 {
			first++
		}
	}
	if share := float64(first) / draws; share < 0.555 || share > 0.565 {
		t.Errorf("the first 56 of 100 characters make up %.4f of the output, want 0.56", share)
	}
}

func TestRandomStringRejectsMisuse(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]func(){
		"zero length":    func() { RandomString(0) },
		"no alphabet":    func() { RandomStringFrom(5, "") },
		"one character":  func() { RandomStringFrom(5, "a") },
		"large alphabet": func() { RandomStringFrom(5, strings.Repeat("ab", 129)) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			f()
		})
	}
}

func TestHashes(t *testing.T) {
	t.Parallel()
	if got, want := HashHex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"; got != want {
		t.Errorf("HashHex = %s, want %s", got, want)
	}
	if got, want := HashBase64URL("abc"), "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"; got != want {
		t.Errorf("HashBase64URL = %s, want %s", got, want)
	}
}

func TestEqual(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		a, b string
		want bool
	}{{"", "", true}, {"a", "a", true}, {"a", "b", false}, {"a", "ab", false}, {"", "a", false}} {
		if got := Equal(tt.a, tt.b); got != tt.want {
			t.Errorf("Equal(%q, %q) = %t", tt.a, tt.b, got)
		}
	}
}
