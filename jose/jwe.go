package jose

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json/v2"
	"strings"
	"time"
	"uuid"

	josecipher "github.com/go-jose/go-jose/v4/cipher"

	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Content encryption of all sealed tokens: AES-256-CBC with HMAC-SHA-512,
// under a key used directly.
const (
	directKey      = Algorithm("dir")
	contentCipher  = "A256CBC-HS512"
	contentKeySize = 64
	contentTagSize = 32
	sealedLeeway   = 15 * time.Second

	contentKeyInfo = "BetterAuth.js Generated Encryption Key"
)

// Sealer encrypts claims into JWTs that only the server can read, such as the
// "jwe" session cache and the account cookie. It is safe for concurrent use.
// Create it once: the keys are derived up front.
type Sealer struct {
	// keys belong to the secrets of the keyring, the current one first.
	keys []sealingKey
}

type sealingKey struct {
	aead   cipher.AEAD
	id     string
	header string // encoded
}

// NewSealer returns a Sealer for one purpose. The salt separates purposes: a
// token sealed under one salt cannot be opened under another.
func NewSealer(keys *secret.Keyring, salt string) *Sealer {
	s := &Sealer{}
	for _, derived := range keys.DeriveKeys(salt, contentKeyInfo, contentKeySize) {
		aead, err := josecipher.NewCBCHMAC(derived, aes.NewCipher)
		if err != nil {
			panic(err) // the key always has the right size
		}
		id, err := JWK{Type: "oct", K: encodeSegment(derived)}.Thumbprint()
		if err != nil {
			panic(err)
		}
		header, err := json.Marshal(Header{Algorithm: directKey, Encryption: contentCipher, KeyID: id})
		if err != nil {
			panic(err)
		}
		s.keys = append(s.keys, sealingKey{aead, id, encodeSegment(header)})
	}
	return s
}

// Seal encrypts claims with the current secret. It sets iat, exp and a random
// jti, replacing members of these names. The claims must encode as an object.
func (s *Sealer) Seal(claims any, ttl time.Duration) (string, error) {
	payload, err := withLifetime(claims, ttl, uuid.NewV4().String())
	if err != nil {
		return "", err
	}
	key := &s.keys[0]
	iv := make([]byte, key.aead.NonceSize())
	rand.Read(iv)
	sealed := key.aead.Seal(nil, iv, payload, []byte(key.header))
	body, tag := sealed[:len(sealed)-contentTagSize], sealed[len(sealed)-contentTagSize:]
	return key.header + ".." + encodeSegment(iv) + "." + encodeSegment(body) + "." + encodeSegment(tag), nil
}

// Open decrypts a token sealed with any secret of the keyring and checks its
// expiry with 15 seconds of tolerance.
func (s *Sealer) Open[T any](token string) (*Token[T], error) {
	header, payload, err := s.open(token)
	if err != nil {
		return nil, err
	}
	return decodeClaims[T](header, payload)
}

func (s *Sealer) open(token string) (Header, []byte, error) {
	var segments [5]string
	rest, ok := token, true
	for i := range segments {
		if !ok {
			return Header{}, nil, malformed("Invalid Compact JWE")
		}
		segments[i], rest, ok = strings.Cut(rest, ".")
	}
	if ok {
		return Header{}, nil, malformed("Invalid Compact JWE")
	}
	// Direct encryption has no encrypted key.
	if segments[1] != "" {
		return Header{}, nil, malformed("Encountered unexpected JWE Encrypted Key")
	}
	header, err := parseHeader(segments[0], "JWE Protected Header is invalid")
	if err != nil {
		return Header{}, nil, err
	}
	if header.Algorithm != directKey {
		return Header{}, nil, ErrAlgorithm
	}
	if header.Encryption != contentCipher {
		return Header{}, nil, &kindError{kind: ErrAlgorithm, text: `"enc" (Encryption Algorithm) Header Parameter value not allowed`}
	}
	// The rest of the token in one buffer: the vector, the ciphertext and its tag.
	raw := make([]byte, 0, segmentEncoding.DecodedLen(len(segments[2])+len(segments[3])+len(segments[4])))
	raw, err = appendSegment(raw, segments[2])
	if err != nil || len(raw) != aes.BlockSize {
		return Header{}, nil, malformed("Invalid Initialization Vector length")
	}
	raw, bodyErr := appendSegment(raw, segments[3])
	tag := len(raw)
	raw, tagErr := appendSegment(raw, segments[4])
	if bodyErr != nil || tagErr != nil || len(raw)-tag != contentTagSize {
		return Header{}, nil, malformed("Failed to base64url decode the ciphertext")
	}
	iv, sealed, protected := raw[:aes.BlockSize], raw[aes.BlockSize:], []byte(segments[0])

	for i := range s.keys {
		key := &s.keys[i]
		// Tokens without a kid predate key ids: any secret may fit.
		if header.KeyID != "" && header.KeyID != key.id {
			continue
		}
		payload, err := key.aead.Open(nil, iv, sealed, protected)
		if err != nil {
			continue
		}
		want := Expect{Leeway: sealedLeeway}
		return header, payload, want.check(header, payload)
	}
	return Header{}, nil, ErrDecrypt
}
