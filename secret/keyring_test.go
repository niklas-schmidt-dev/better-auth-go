package secret

import (
	"bytes"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
)

const (
	secretA = "secret-a-at-least-32-chars-long!!"
	secretB = "secret-b-at-least-32-chars-long!!"
)

// vectors come from the published npm package, see testdata/vectors.mjs.
type vectors struct {
	Keyrings   map[string]testKeyring `json:"keyrings"`
	Passwords  []passwordVector       `json:"passwords"`
	Encrypted  []valueVector          `json:"encrypted"`
	Purposes   []valueVector          `json:"purposes"`
	Signatures []valueVector          `json:"signatures"`
}

type testKeyring struct {
	Secret   string   `json:"secret"`
	Versions [][2]any `json:"versions"`
	Legacy   string   `json:"legacy"`
}

type passwordVector struct {
	Password string `json:"password"`
	Hash     string `json:"hash"`
}

type valueVector struct {
	Keyring string  `json:"keyring"`
	Purpose Purpose `json:"purpose,omitzero"`
	Text    string  `json:"text"`
	Value   string  `json:"value"`
}

func readVectors(t testing.TB) vectors {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (k testKeyring) build(t testing.TB) *Keyring {
	t.Helper()
	if k.Secret != "" {
		return must(New(k.Secret))
	}
	var versions []Version
	for _, v := range k.Versions {
		versions = append(versions, Version{int(v[0].(float64)), v[1].(string)})
	}
	return must(NewVersioned(versions, k.Legacy))
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func versioned(legacy string, versions ...Version) *Keyring {
	return must(NewVersioned(versions, legacy))
}

func TestVectors(t *testing.T) {
	t.Parallel()
	v := readVectors(t)
	t.Run("encrypted", func(t *testing.T) {
		for _, c := range v.Encrypted {
			if got, err := v.Keyrings[c.Keyring].build(t).Decrypt(c.Value); err != nil || got != c.Text {
				t.Errorf("%s: Decrypt = %.20q, %v; want %.20q", c.Keyring, got, err, c.Text)
			}
		}
	})
	t.Run("purposes", func(t *testing.T) {
		for _, c := range v.Purposes {
			if got, err := v.Keyrings[c.Keyring].build(t).Derive(c.Purpose).Decrypt(c.Value); err != nil || got != c.Text {
				t.Errorf("%s, %s: Decrypt = %q, %v; want %q", c.Keyring, c.Purpose, got, err, c.Text)
			}
		}
	})
	t.Run("signatures", func(t *testing.T) {
		for _, c := range v.Signatures {
			keys := v.Keyrings[c.Keyring].build(t)
			if got := base64.StdEncoding.EncodeToString(keys.Sign([]byte(c.Text))); got != c.Value {
				t.Errorf("%s: Sign(%.20q) = %s, want %s", c.Keyring, c.Text, got, c.Value)
			}
		}
	})
}

func TestEncrypt(t *testing.T) {
	t.Parallel()
	oldKeys := versioned("", Version{1, secretA})
	rotated := versioned("", Version{2, secretB}, Version{1, secretA})
	tests := []struct {
		name      string
		seal      *Keyring
		open      *Keyring
		format    string
		wantError error
	}{
		{"single secret writes bare hex", must(New(secretA)), must(New(secretA)), `^[0-9a-f]+$`, nil},
		{"one version writes an envelope", oldKeys, oldKeys, `^\$ba\$1\$[0-9a-f]+$`, nil},
		{"rotated writes the current version", rotated, rotated, `^\$ba\$2\$[0-9a-f]+$`, nil},
		{"rotated opens an older version", oldKeys, rotated, `^\$ba\$1\$`, nil},
		{"version gaps", versioned("", Version{3, secretB}, Version{1, secretA}), versioned("", Version{3, secretB}), `^\$ba\$3\$`, nil},
		{"legacy secret opens bare hex", must(New(secretA)), versioned(secretA, Version{2, secretB}), `^[0-9a-f]+$`, nil},
		{"bare hex without legacy secret", must(New(secretA)), versioned("", Version{2, secretB}), "", ErrNoLegacySecret},
		{"retired version", oldKeys, versioned("", Version{2, secretB}), "", ErrUnknownVersion},
		{"retired version is not tried with legacy", oldKeys, versioned(secretA, Version{2, secretB}), "", ErrUnknownVersion},
		{"another secret", must(New(secretA)), must(New(secretB)), "", ErrDecrypt},
		{"envelope read by a single secret", oldKeys, must(New(secretA)), "", ErrDecrypt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			sealed := tt.seal.Encrypt("hello world")
			if !regexp.MustCompile(tt.format).MatchString(sealed) {
				t.Errorf("Encrypt = %q, want a match of %s", sealed, tt.format)
			}
			got, err := tt.open.Decrypt(sealed)
			if !errors.Is(err, tt.wantError) || err == nil && got != "hello world" {
				t.Errorf("Decrypt = %q, %v; want error %v", got, err, tt.wantError)
			}
			if tt.seal.Encrypt("hello world") == sealed {
				t.Error("two encryptions are equal, the nonce is not random")
			}
			if !IsEncrypted(sealed) {
				t.Error("IsEncrypted = false")
			}
		})
	}
}

func TestDecryptDamaged(t *testing.T) {
	t.Parallel()
	keys := versioned(secretA, Version{1, secretA})
	sealed := keys.Encrypt("payload")
	flipped := []byte(sealed)
	flipped[len(flipped)-1] ^= 1
	for _, value := range []string{
		"", "$", "$ba$", "$ba$1", "$ba$1$", "$ba$1$zz", "$ba$1$abc", "$ba$-1$" + sealed[6:], "$ba$abc$" + sealed[6:],
		"$ba$+1$" + sealed[6:], "$ba$1x$" + sealed[6:], "$ba$99999999999999999999$" + sealed[6:],
		sealed[:len(sealed)-2], sealed + "00", string(flipped), strings.Repeat("00", 40), "plain text",
	} {
		if got, err := keys.Decrypt(value); err == nil {
			t.Errorf("Decrypt(%q) = %q, want an error", value, got)
		}
	}
}

func TestParseEnvelope(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		in         string
		version    int
		ciphertext string
		ok         bool
	}{
		{"bare hex", "abcdef1234567890", 0, "", false},
		{"valid", "$ba$2$abcdef1234567890", 2, "abcdef1234567890", true},
		{"negative version", "$ba$-1$abcdef", 0, "", false},
		{"non-integer version", "$ba$abc$abcdef", 0, "", false},
		{"empty version", "$ba$$abcdef", 0, "", false},
		{"no second separator", "$ba$2", 0, "", false},
		{"separator in ciphertext", "$ba$2$ab$cd", 2, "ab$cd", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			version, ciphertext, ok := parseEnvelope(tt.in)
			if ok != tt.ok || ok && (version != tt.version || ciphertext != tt.ciphertext) {
				t.Errorf("parseEnvelope(%q) = %d, %q, %t", tt.in, version, ciphertext, ok)
			}
		})
	}
}

func TestDerive(t *testing.T) {
	t.Parallel()
	purposes := []Purpose{PurposeOAuthStateCookie, PurposeOAuthProxyState, PurposeOAuthProxyPackage, PurposeOAuthProxyProfile, PurposeOAuthLinkSessionToken, PurposeOAuthAccessTokenSubject}
	single := must(New(secretA))
	oldKeys := versioned("", Version{1, secretA})
	rotated := versioned(secretA, Version{2, secretB}, Version{1, secretA})
	for i, purpose := range purposes {
		other := purposes[(i+1)%len(purposes)]
		t.Run(string(purpose), func(t *testing.T) {
			t.Parallel()
			opens := func(keys *Keyring, sealed string, want bool) {
				t.Helper()
				got, err := keys.Decrypt(sealed)
				if (err == nil) != want || want && got != "profile" {
					t.Errorf("Decrypt = %q, %v; want success %t", got, err, want)
				}
			}
			t.Run("only its own purpose", func(t *testing.T) {
				sealed := single.Derive(purpose).Encrypt("profile")
				opens(single.Derive(purpose), sealed, true)
				opens(single.Derive(other), sealed, false)
				opens(single, sealed, false)
			})
			t.Run("bare ciphertext with the legacy secret", func(t *testing.T) {
				sealed := single.Derive(purpose).Encrypt("profile")
				if strings.HasPrefix(sealed, "$ba$") {
					t.Error("a single secret must not write an envelope")
				}
				opens(rotated.Derive(purpose), sealed, true)
				opens(rotated.Derive(other), sealed, false)
			})
			t.Run("rotation", func(t *testing.T) {
				sealed := oldKeys.Derive(purpose).Encrypt("profile")
				if !strings.HasPrefix(sealed, "$ba$1$") {
					t.Errorf("Encrypt = %q, want version 1", sealed)
				}
				opens(rotated.Derive(purpose), sealed, true)
				opens(rotated.Derive(other), sealed, false)
				opens(rotated.Derive(purpose), single.Encrypt("profile"), false)
			})
		})
	}
}

func TestDeriveKeysOrder(t *testing.T) {
	t.Parallel()
	one := func(secret string) string { return string(must(New(secret)).DeriveKeys("salt", "info", 64)[0]) }
	keys := versioned("legacy", Version{2, secretB}, Version{1, secretA}).DeriveKeys("salt", "info", 64)
	if len(keys) != 3 || string(keys[0]) != one(secretB) || string(keys[1]) != one(secretA) || string(keys[2]) != one("legacy") {
		t.Error("keys are not ordered current, older, legacy")
	}
	if got := versioned(secretA, Version{2, secretB}, Version{1, secretA}).DeriveKeys("salt", "info", 64); len(got) != 2 {
		t.Errorf("a legacy secret equal to a version yields %d keys, want 2", len(got))
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()
	keys := versioned("", Version{2, secretB}, Version{1, secretA})
	message := []byte("message")
	if !keys.Verify(message, keys.Sign(message)) {
		t.Error("own signature rejected")
	}
	if keys.Verify([]byte("massage"), keys.Sign(message)) || keys.Verify(message, nil) || keys.Verify(message, keys.Sign(message)[:16]) {
		t.Error("wrong signature accepted")
	}
	if keys.Verify(message, must(New(secretA)).Sign(message)) {
		t.Error("signature of a retired secret accepted")
	}
}

// The parts of a message may end anywhere, also relative to the buffer they are
// copied through.
func TestSignParts(t *testing.T) {
	t.Parallel()
	k := testKeyring{Secret: secretA}.build(t)
	message := []byte(strings.Repeat("0123456789", 200))
	want := MAC([]byte(secretA), message)
	var wg sync.WaitGroup
	for _, at := range []int{0, 1, 511, 512, 513, 1024, len(message)} {
		wg.Go(func() {
			for range 50 {
				if got := k.SignParts(message[:at], nil, message[at:]); !bytes.Equal(got, want) {
					t.Errorf("split at %d: %x, want %x", at, got, want)
				}
				if !k.VerifyParts(want, message[:at], message[at:]) || !k.Verify(message, want) {
					t.Errorf("split at %d: a valid signature was rejected", at)
				}
				if k.VerifyParts(want, message[at:], message[:at], []byte("x")) || k.VerifyParts(want[:31], message) || k.VerifyParts(nil, message) {
					t.Errorf("split at %d: an invalid signature was accepted", at)
				}
			}
		})
	}
	wg.Wait()
	if got := k.SignParts(); !bytes.Equal(got, MAC([]byte(secretA), nil)) {
		t.Errorf("empty message: %x", got)
	}
}

func TestSecretsAreNotPrinted(t *testing.T) {
	t.Parallel()
	keys := versioned("legacy-secret", Version{2, secretB})
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		for _, value := range []any{keys, Version{2, secretB}, []Version{{2, secretB}}} {
			if out := fmt.Sprintf(format, value); strings.Contains(out, "secret-b") || strings.Contains(out, "legacy-secret") || strings.Contains(out, "0x73") {
				t.Errorf("%s of %T reveals the secret: %s", format, value, out)
			}
		}
	}
}

func FuzzDecrypt(f *testing.F) {
	keys := versioned(secretA, Version{2, secretB}, Version{1, secretA})
	f.Add("$ba$2$", "")
	f.Add("$ba$1$00", "a")
	f.Add("deadbeef", "text")
	f.Add(keys.Encrypt("x"), "x")
	f.Add(must(New(secretA)).Encrypt("x"), "")
	f.Fuzz(func(t *testing.T, value, text string) {
		if version, ciphertext, ok := parseEnvelope(value); ok {
			if again, same, ok := parseEnvelope(fmt.Sprintf("$ba$%d$%s", version, ciphertext)); !ok || again != version || same != ciphertext {
				t.Errorf("envelope of %q does not round-trip", value)
			}
		}
		if _, err := keys.Decrypt(value); err != nil && !errors.Is(err, ErrDecrypt) && !errors.Is(err, ErrUnknownVersion) {
			t.Errorf("Decrypt(%q) = %v", value, err)
		}
		if got, err := keys.Decrypt(keys.Encrypt(text)); err != nil || got != text {
			t.Errorf("%q does not round-trip: %q, %v", text, got, err)
		}
	})
}

// TestWriteVectors writes values for testdata/vectors.mjs to check:
//
//	WRITE_VECTORS=/tmp/go.json go test ./secret -run TestWriteVectors
//	node secret/testdata/vectors.mjs check /tmp/go.json
func TestWriteVectors(t *testing.T) {
	path := os.Getenv("WRITE_VECTORS")
	if path == "" {
		t.Skip("WRITE_VECTORS is not set")
	}
	v := readVectors(t)
	hasher := NewHasher(HasherOptions{})
	for i := range v.Passwords {
		v.Passwords[i].Hash = must(hasher.Hash(t.Context(), v.Passwords[i].Password))
	}
	for i, c := range v.Encrypted {
		v.Encrypted[i].Value = v.Keyrings[c.Keyring].build(t).Encrypt(c.Text)
	}
	for i, c := range v.Purposes {
		v.Purposes[i].Value = v.Keyrings[c.Keyring].build(t).Derive(c.Purpose).Encrypt(c.Text)
	}
	if err := os.WriteFile(path, must(json.Marshal(v)), 0o600); err != nil {
		t.Fatal(err)
	}
}
