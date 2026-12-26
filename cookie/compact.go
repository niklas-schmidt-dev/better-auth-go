package cookie

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"strconv"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// The compact format is base64url of
//
//	{"session":<payload>,"expiresAt":<ms>,"signature":"<mac>"}
//
// where the MAC covers the payload object with expiresAt as its last member.
const (
	compactPayload   = `{"session":`
	compactExpiry    = `,"expiresAt":`
	compactSignature = `,"signature":"`
)

// SealCompact encodes payload, a JSON object, as a signed and readable value
// that ends at expiresAt. It is the default form of the session cache.
func SealCompact(keys *secret.Keyring, payload any, expiresAt time.Time) (string, error) {
	raw, err := json.Marshal(payload, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	if len(raw) <= 2 || raw[0] != '{' {
		return "", errors.New("cookie: a compact payload must be a non-empty JSON object")
	}
	expiry := strconv.AppendInt([]byte(compactExpiry), expiresAt.UnixMilli(), 10)
	text := make([]byte, 0, len(compactPayload)+len(raw)+len(expiry)+len(compactSignature)+macLength+2)
	text = append(append(append(append(text, compactPayload...), raw...), expiry...), compactSignature...)
	text = base64.RawURLEncoding.AppendEncode(text, keys.SignParts(compactMessage(raw, expiry)...))
	return base64.RawURLEncoding.EncodeToString(append(text, `"}`...)), nil
}

// OpenCompact verifies a value made by [SealCompact] and decodes its payload
// into T. The caller decides what an elapsed expiresAt means.
func OpenCompact[T any](keys *secret.Keyring, value string) (payload *T, expiresAt time.Time, ok bool) {
	raw, expiresAt, ok := openCompact(keys, value)
	if !ok {
		return nil, time.Time{}, false
	}
	payload = new(T)
	if json.Unmarshal(raw, payload) != nil {
		return nil, time.Time{}, false
	}
	return payload, expiresAt, true
}

// openCompact verifies the bytes as they are instead of parsing and encoding
// them again, so what is decoded later is exactly what was signed.
func openCompact(keys *secret.Keyring, value string) (jsontext.Value, time.Time, bool) {
	text, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, time.Time{}, false
	}
	rest, isCompact := bytes.CutPrefix(text, []byte(compactPayload))
	rest, isClosed := bytes.CutSuffix(rest, []byte(`"}`))
	// The payload may contain the separators too, so search from the end: an
	// expiry and a MAC cannot contain them.
	at := bytes.LastIndex(rest, []byte(compactSignature))
	if !isCompact || !isClosed || at < 0 {
		return nil, time.Time{}, false
	}
	encoded := bytes.TrimRight(rest[at+len(compactSignature):], "=")
	rest = rest[:at]
	if at = bytes.LastIndex(rest, []byte(compactExpiry)); at < 0 || len(encoded) != macLength {
		return nil, time.Time{}, false
	}
	raw, expiry := rest[:at], rest[at:]
	var mac [sha256.Size]byte
	_, macErr := base64.RawURLEncoding.Decode(mac[:], encoded)
	ms, msErr := strconv.ParseInt(string(expiry[len(compactExpiry):]), 10, 64)
	if macErr != nil || msErr != nil || len(raw) <= 2 || raw[len(raw)-1] != '}' || !keys.VerifyParts(mac[:], compactMessage(raw, expiry)...) {
		return nil, time.Time{}, false
	}
	return raw, time.UnixMilli(ms), true
}

const macLength = 43 // of 32 bytes in unpadded base64

// compactMessage returns the parts of the signed text: the members of an object,
// the expiry as another one, and the end of the object.
func compactMessage(object, expiry []byte) [][]byte {
	last := len(object) - 1
	return [][]byte{object[:last], expiry, object[last:]}
}
