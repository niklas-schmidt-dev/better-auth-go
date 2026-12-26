package oauth

import (
	"encoding/base64"
	"errors"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// EncodeBasicCredentials returns the Authorization header value for a client
// id and secret. Both are form-encoded first (RFC 6749 section 2.3.1).
func EncodeBasicCredentials(clientID, clientSecret string) string {
	credentials := netx.EscapeForm(clientID) + ":" + netx.EscapeForm(clientSecret)
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
}

// DecodeBasicCredentials is the inverse of [EncodeBasicCredentials]. The scheme
// is matched without regard to case. Malformed percent escapes are kept as they
// are; such credentials simply match no client.
func DecodeBasicCredentials(authorization string) (clientID, clientSecret string, err error) {
	const scheme = "Basic "
	if len(authorization) < len(scheme) || !strings.EqualFold(authorization[:len(scheme)], scheme) {
		return "", "", errors.New("oauth: authorization header is not a Basic credential")
	}
	encoded := strings.Trim(authorization[len(scheme):], " ")
	alphabet := base64.RawStdEncoding
	if strings.ContainsAny(encoded, "-_") {
		alphabet = base64.RawURLEncoding
	}
	payload, err := alphabet.DecodeString(strings.TrimRight(encoded, "="))
	if err != nil {
		return "", "", errors.New("oauth: Basic credential is not valid base64")
	}
	id, secret, ok := strings.Cut(string(payload), ":")
	if !ok {
		return "", "", errors.New("oauth: Basic credential is missing the client id/secret separator")
	}
	if id == "" || secret == "" {
		return "", "", errors.New("oauth: Basic credential client id and secret must both be non-empty")
	}
	return netx.UnescapeForm(id), netx.UnescapeForm(secret), nil
}
