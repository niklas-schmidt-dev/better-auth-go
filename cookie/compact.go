package cookie

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"strconv"
	"strings"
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
	expiry := strconv.FormatInt(expiresAt.UnixMilli(), 10)
	mac := base64.RawURLEncoding.EncodeToString(keys.Sign(compactMessage(raw, expiry)))
	return base64.RawURLEncoding.EncodeToString([]byte(compactPayload + string(raw) + compactExpiry + expiry + compactSignature + mac + `"}`)), nil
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
	encoded := strings.TrimRight(string(rest[at+len(compactSignature):]), "=")
	rest = rest[:at]
	if at = bytes.LastIndex(rest, []byte(compactExpiry)); at < 0 {
		return nil, time.Time{}, false
	}
	raw, expiry := rest[:at], string(rest[at+len(compactExpiry):])
	mac, macErr := base64.RawURLEncoding.DecodeString(encoded)
	ms, msErr := strconv.ParseInt(expiry, 10, 64)
	if macErr != nil || msErr != nil || len(raw) <= 2 || raw[len(raw)-1] != '}' || !keys.Verify(compactMessage(raw, expiry), mac) {
		return nil, time.Time{}, false
	}
	return raw, time.UnixMilli(ms), true
}

func compactMessage(object []byte, expiry string) []byte {
	message := make([]byte, 0, len(object)+len(compactExpiry)+len(expiry)+1)
	message = append(message, object[:len(object)-1]...)
	message = append(message, compactExpiry...)
	message = append(message, expiry...)
	return append(message, '}')
}
