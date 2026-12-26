// Package secret holds the cryptography behind server secrets: a [Keyring]
// that encrypts, signs and derives keys, password hashing, and random strings.
// All stored formats equal those of Better Auth, so both servers read each
// other's data.
package secret

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

// Errors returned by [Keyring.Decrypt].
var (
	// ErrDecrypt reports a ciphertext that is damaged or was made with another
	// secret.
	ErrDecrypt = errors.New("secret: cannot decrypt value")
	// ErrUnknownVersion reports an envelope whose secret is not configured.
	ErrUnknownVersion = errors.New("secret: unknown secret version")
	// ErrNoLegacySecret reports a value without an envelope while only
	// versioned secrets are configured.
	ErrNoLegacySecret = errors.New("secret: value has no version and no legacy secret is configured (set BETTER_AUTH_SECRET)")
)

// Version is one secret of a rotation. New data is protected with the first
// version of a list, older ones only decrypt.
type Version struct {
	Number int
	Value  string
}

// String hides the value.
func (v Version) String() string { return "secret.Version(" + strconv.Itoa(v.Number) + ")" }

// GoString hides the value.
func (v Version) GoString() string { return v.String() }

// Keyring protects data with the server secrets. It never reveals them, is
// immutable and safe for concurrent use.
//
// A keyring made from a single secret writes bare ciphertexts. One made from
// versions prefixes them with the version, so secrets can be rotated without
// losing stored data.
type Keyring struct {
	// keys are ordered by preference: current, older versions, legacy.
	keys      []key
	versioned bool
	// legacy opens values without an envelope; nil if none is configured.
	legacy *key
}

type key struct {
	version int
	secret  []byte
	aead    cipher.AEAD
	macs    *sync.Pool // of *macState
}

func newKey(version int, secret string) key {
	sum := sha256.Sum256([]byte(secret))
	aead, err := chacha20poly1305.NewX(sum[:])
	if err != nil {
		panic(err) // the key always has the right size
	}
	return key{version, []byte(secret), aead, newMACs([]byte(secret))}
}

// New returns the keyring of a single, unversioned secret.
func New(secret string) (*Keyring, error) {
	if secret == "" {
		return nil, errors.New("secret: the secret is empty")
	}
	return newSingle(secret), nil
}

func newSingle(secret string) *Keyring {
	k := &Keyring{keys: []key{newKey(0, secret)}}
	k.legacy = &k.keys[0]
	return k
}

// NewVersioned returns the keyring of a rotation. The first version is the
// current one. The legacy secret, if not empty, opens values stored before
// versions were introduced.
func NewVersioned(versions []Version, legacy string) (*Keyring, error) {
	if len(versions) == 0 {
		return nil, errors.New("secret: at least one version is required")
	}
	k := &Keyring{versioned: true}
	for i, v := range versions {
		switch {
		case v.Number < 0:
			return nil, fmt.Errorf("secret: invalid version %d: must be a non-negative integer", v.Number)
		case v.Value == "":
			return nil, fmt.Errorf("secret: version %d is empty", v.Number)
		}
		for _, earlier := range versions[:i] {
			if earlier.Number == v.Number {
				return nil, fmt.Errorf("secret: duplicate version %d", v.Number)
			}
		}
		k.keys = append(k.keys, newKey(v.Number, v.Value))
	}
	k.setLegacy(legacy)
	return k, nil
}

func (k *Keyring) setLegacy(secret string) {
	if secret == "" {
		return
	}
	legacy := newKey(-1, secret)
	k.legacy = &legacy
	for _, have := range k.keys {
		if string(have.secret) == secret {
			return
		}
	}
	k.keys = append(k.keys, legacy)
}

// String hides the secrets.
func (k *Keyring) String() string { return fmt.Sprintf("secret.Keyring(%d keys)", len(k.keys)) }

// GoString hides the secrets.
func (k *Keyring) GoString() string { return k.String() }

const envelopePrefix = "$ba$"

// Encrypt seals plaintext with the current secret using XChaCha20-Poly1305 and
// a random nonce.
func (k *Keyring) Encrypt(plaintext string) string {
	current := &k.keys[0]
	nonce := make([]byte, chacha20poly1305.NonceSizeX, chacha20poly1305.NonceSizeX+len(plaintext)+chacha20poly1305.Overhead)
	rand.Read(nonce)
	sealed := hex.EncodeToString(current.aead.Seal(nonce, nonce, []byte(plaintext), nil))
	if !k.versioned {
		return sealed
	}
	return envelopePrefix + strconv.Itoa(current.version) + "$" + sealed
}

// Decrypt opens a value sealed by [Keyring.Encrypt] with any configured secret.
func (k *Keyring) Decrypt(ciphertext string) (string, error) {
	if !k.versioned {
		return k.legacy.open(ciphertext)
	}
	version, sealed, ok := parseEnvelope(ciphertext)
	if !ok {
		if k.legacy == nil {
			return "", ErrNoLegacySecret
		}
		return k.legacy.open(ciphertext)
	}
	for i := range k.keys {
		if k.keys[i].version == version {
			return k.keys[i].open(sealed)
		}
	}
	return "", fmt.Errorf("%w %d (it may have been retired)", ErrUnknownVersion, version)
}

func (k *key) open(sealed string) (string, error) {
	raw, err := hex.DecodeString(sealed)
	if err != nil || len(raw) < chacha20poly1305.NonceSizeX {
		return "", ErrDecrypt
	}
	nonce, body := raw[:chacha20poly1305.NonceSizeX], raw[chacha20poly1305.NonceSizeX:]
	plaintext, err := k.aead.Open(body[:0], nonce, body, nil)
	if err != nil {
		return "", ErrDecrypt
	}
	return string(plaintext), nil
}

// parseEnvelope splits "$ba$<version>$<ciphertext>".
func parseEnvelope(s string) (version int, ciphertext string, ok bool) {
	s, ok = strings.CutPrefix(s, envelopePrefix)
	if !ok {
		return 0, "", false
	}
	digits, ciphertext, ok := strings.Cut(s, "$")
	if !ok {
		return 0, "", false
	}
	version, ok = parseVersion(digits)
	return version, ciphertext, ok
}

func parseVersion(s string) (int, bool) {
	// ParseUint alone would not bound the value to int.
	n, err := strconv.ParseUint(s, 10, strconv.IntSize-1)
	return int(n), err == nil
}

// IsEncrypted reports whether value looks like output of [Keyring.Encrypt]: an
// envelope, or hex of an even length. It helps to tell encrypted columns from
// values stored before encryption was enabled.
func IsEncrypted(value string) bool {
	if strings.HasPrefix(value, envelopePrefix) {
		return true
	}
	return value != "" && len(value)%2 == 0 && strings.Trim(value, "0123456789abcdefABCDEF") == ""
}

// Sign returns the HMAC-SHA256 of message under the current secret.
func (k *Keyring) Sign(message []byte) []byte { return k.SignParts(message) }

// SignParts is Sign for the message that the parts form together. Nothing marks
// where one ends, so the caller has to separate them if that matters.
func (k *Keyring) SignParts(parts ...[]byte) []byte {
	macs := k.keys[0].macs
	s := macs.Get().(*macState)
	sum := bytes.Clone(s.compute(parts))
	macs.Put(s)
	return sum
}

// Verify reports in constant time whether signature is the HMAC-SHA256 of
// message under the current secret. Older versions do not verify: rotating the
// secret invalidates signatures.
func (k *Keyring) Verify(message, signature []byte) bool { return k.VerifyParts(signature, message) }

// VerifyParts is Verify for a signature made with [Keyring.SignParts], whatever
// the message was split into.
func (k *Keyring) VerifyParts(signature []byte, parts ...[]byte) bool {
	macs := k.keys[0].macs
	s := macs.Get().(*macState)
	ok := hmac.Equal(s.compute(parts), signature)
	macs.Put(s)
	return ok
}

// Purpose names a use of derived secrets.
type Purpose string

// Purposes of OAuth ciphertexts.
const (
	PurposeOAuthStateCookie        Purpose = "oauth-state-cookie"
	PurposeOAuthProxyState         Purpose = "oauth-proxy-state"
	PurposeOAuthProxyPackage       Purpose = "oauth-proxy-package"
	PurposeOAuthProxyProfile       Purpose = "oauth-proxy-profile"
	PurposeOAuthLinkSessionToken   Purpose = "oauth-link-session-token"
	PurposeOAuthAccessTokenSubject Purpose = "oauth-access-token-subject"
)

// Derive returns a keyring for one purpose. Values it encrypts cannot be
// opened by k or by a keyring for another purpose. Versions are kept.
func (k *Keyring) Derive(purpose Purpose) *Keyring {
	derive := func(secret []byte) string {
		return hex.EncodeToString(deriveKey(secret, "better-auth:oauth-encryption:v1", "better-auth:"+string(purpose)+":v1", 32))
	}
	if !k.versioned {
		return newSingle(derive(k.keys[0].secret))
	}
	d := &Keyring{versioned: true}
	for _, have := range k.keys {
		if have.version >= 0 {
			d.keys = append(d.keys, newKey(have.version, derive(have.secret)))
		}
	}
	if k.legacy != nil {
		d.setLegacy(derive(k.legacy.secret))
	}
	return d
}

// DeriveKeys returns an HKDF-SHA256 key of size bytes for every secret, the
// current one first and the legacy one last. The size is at most 8160.
func (k *Keyring) DeriveKeys(salt, info string, size int) [][]byte {
	derived := make([][]byte, len(k.keys))
	for i, have := range k.keys {
		derived[i] = deriveKey(have.secret, salt, info, size)
	}
	return derived
}

func deriveKey(secret []byte, salt, info string, size int) []byte {
	out, err := hkdf.Key(sha256.New, secret, []byte(salt), info, size)
	if err != nil {
		panic("secret: " + err.Error()) // only an oversized key can fail
	}
	return out
}
