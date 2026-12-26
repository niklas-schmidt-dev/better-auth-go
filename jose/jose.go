// Package jose signs, verifies and encrypts JSON Web Tokens in the formats
// Better Auth uses.
//
// A [Key] is bound to exactly one algorithm when it is created, and [Verify]
// rejects a token whose header names another one. A token can therefore never
// choose how a key is used, and "none" does not exist.
//
//	key, err := jose.GenerateKey(jose.EdDSA)
//	token, err := jose.Sign(key, jose.Header{}, claims)
//	verified, err := jose.Verify[Claims](ctx, token, key, jose.Expect{
//		Issuers:   []string{"https://example.com"},
//		Audiences: []string{"api"},
//	})
//
// Error texts are those of the reference implementation, because some of them
// reach API responses.
package jose

import (
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"strings"
)

// Errors returned by this package, to be matched with errors.Is.
var (
	// ErrMalformed reports input that is not a well-formed token.
	ErrMalformed = errors.New("malformed token")
	// ErrAlgorithm reports an algorithm that is unknown, not allowed, or not
	// the one the key is bound to.
	ErrAlgorithm = errors.New(`"alg" (Algorithm) Header Parameter value not allowed`)
	// ErrSignature reports a signature that does not verify.
	ErrSignature = errors.New("signature verification failed")
	// ErrDecrypt reports an encrypted token that no secret opens.
	ErrDecrypt = errors.New("decryption operation failed")
	// ErrExpired reports a token past its expiry or its maximum age.
	ErrExpired = errors.New("token expired")
	// ErrInvalidClaim reports any other rejected claim. The error is a
	// [*ClaimError].
	ErrInvalidClaim = errors.New("invalid claim")
	// ErrNoKey reports that a key set holds no key for the token.
	ErrNoKey = errors.New("no applicable key found in the JSON Web Key Set")
	// ErrAmbiguousKey reports that several keys of a set fit the token.
	ErrAmbiguousKey = errors.New("multiple matching keys found in the JSON Web Key Set")
	// ErrKeySet reports a key set that could not be loaded or decoded. It says
	// nothing about the token: callers should treat it as an outage.
	ErrKeySet = errors.New("JSON Web Key Set unavailable")
	// ErrInvalidKey reports unusable key material.
	ErrInvalidKey = errors.New("invalid key")
)

// kindError carries its own text and matches one of the sentinels above.
type kindError struct {
	kind  error
	text  string
	cause error
}

func (e *kindError) Error() string        { return e.text }
func (e *kindError) Is(target error) bool { return target == e.kind }
func (e *kindError) Unwrap() error        { return e.cause }

func malformed(text string) error  { return &kindError{kind: ErrMalformed, text: text} }
func invalidKey(text string) error { return &kindError{kind: ErrInvalidKey, text: text} }

// Header is a JOSE protected header.
type Header struct {
	Algorithm   Algorithm `json:"alg,omitzero"`
	Encryption  string    `json:"enc,omitzero"`
	KeyID       string    `json:"kid,omitzero"`
	Type        string    `json:"typ,omitzero"`
	ContentType string    `json:"cty,omitzero"`
	// JWK is the embedded public key of a DPoP proof. Verify never uses it.
	JWK      *JWK     `json:"jwk,omitzero"`
	Critical []string `json:"crit,omitzero"`
}

// ParseHeader decodes the header of a compact token without verifying
// anything. Use it to select a key, never to trust the token.
func ParseHeader(token string) (Header, error) {
	segment, _, ok := strings.Cut(token, ".")
	if !ok {
		return Header{}, malformed("Invalid Compact JWS")
	}
	return parseHeader(segment, "JWS Protected Header is invalid")
}

func parseHeader(segment, failure string) (Header, error) {
	raw, err := decodeSegment(segment)
	if err != nil {
		return Header{}, malformed(failure)
	}
	var h Header
	if jsontext.Value(raw).Kind() != '{' || json.Unmarshal(raw, &h) != nil {
		return Header{}, malformed(failure)
	}
	if h.Critical != nil {
		// No extension is implemented, so every critical one is unknown.
		return Header{}, malformed(`"crit" (Critical) Header Parameter is not supported`)
	}
	return h, nil
}

var segmentEncoding = base64.RawURLEncoding.Strict()

func encodeSegment(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// decodeSegment accepts canonical unpadded base64url only, so every token has
// a single spelling.
func decodeSegment(s string) ([]byte, error) { return appendSegment(nil, s) }

func appendSegment(dst []byte, s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return dst, ErrMalformed
	}
	return segmentEncoding.AppendDecode(dst, []byte(s))
}
