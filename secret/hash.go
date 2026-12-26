package secret

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"sync"
)

// HashHex returns the SHA-256 of s in lowercase hex.
func HashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// HashBase64URL returns the SHA-256 of s in unpadded base64url, the form in
// which one-time tokens are stored.
func HashBase64URL(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// MAC returns the HMAC-SHA256 of message under key. Prefer [Keyring.Sign] for
// anything protected by the server secret.
func MAC(key, message []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(message)
	return h.Sum(nil)
}

// macState computes HMACs under one key. Making one hashes two blocks, so they are
// reused.
type macState struct {
	hash hash.Hash
	sum  [sha256.Size]byte
	// buf holds what is written next. The hash is behind an interface, so the
	// messages of callers would otherwise have to be on the heap.
	buf [512]byte
}

func newMACs(key []byte) *sync.Pool {
	return &sync.Pool{New: func() any { return &macState{hash: hmac.New(sha256.New, key)} }}
}

// compute returns the HMAC of the joined parts. It is valid until the next call.
func (s *macState) compute(parts [][]byte) []byte {
	s.hash.Reset()
	for _, p := range parts {
		for len(p) > 0 {
			n := copy(s.buf[:], p)
			s.hash.Write(s.buf[:n])
			p = p[n:]
		}
	}
	return s.hash.Sum(s.sum[:0])
}

// Equal compares two strings in time that depends on their lengths only.
func Equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
