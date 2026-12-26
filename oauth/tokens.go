package oauth

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ParseTokens maps a decoded token endpoint response. Members of an unexpected
// type are treated as absent; Raw keeps them. Lifetimes count from now.
func ParseTokens(raw map[string]any) *Tokens {
	str := func(name string) string { s, _ := raw[name].(string); return s }
	now := time.Now()
	return &Tokens{
		TokenType:             str("token_type"),
		AccessToken:           str("access_token"),
		RefreshToken:          str("refresh_token"),
		IDToken:               str("id_token"),
		AccessTokenExpiresAt:  expiry(now, raw["expires_in"]),
		RefreshTokenExpiresAt: expiry(now, raw["refresh_token_expires_in"]),
		Scopes:                ParseScope(raw["scope"]),
		Raw:                   raw,
	}
}

// expiry accepts seconds as a number or, as some providers send it, a string.
func expiry(now time.Time, v any) time.Time {
	var seconds float64
	switch v := v.(type) {
	case float64:
		seconds = v
	case string:
		seconds, _ = strconv.ParseFloat(strings.TrimSpace(v), 64)
	}
	if seconds == 0 || math.IsNaN(seconds) || math.Abs(seconds) > math.MaxInt64/1e9 {
		return time.Time{}
	}
	return now.Add(time.Duration(seconds * float64(time.Second)))
}

// ExpiresInDefault sets AccessTokenExpiresAt to d from now when the provider
// did not report an expiry. Without one the token is never refreshed.
func (t *Tokens) ExpiresInDefault(d time.Duration) {
	if t.AccessTokenExpiresAt.IsZero() && d > 0 {
		t.AccessTokenExpiresAt = time.Now().Add(d)
	}
}

// ParseScope reads the scope member of a token response. RFC 6749 makes it a
// space-delimited string, but some providers send an array. The result is empty
// and not nil for anything else.
func ParseScope(v any) []string {
	scopes := []string{}
	switch v := v.(type) {
	case string:
		return append(scopes, strings.Fields(v)...)
	case []any:
		for _, s := range v {
			if s, ok := s.(string); ok && strings.TrimSpace(s) != "" {
				scopes = append(scopes, strings.TrimSpace(s))
			}
		}
	}
	return scopes
}

// MergeScopes returns the union of the comma-separated scopes stored on an
// account and newly granted ones, in stored order.
func MergeScopes(stored string, granted []string) string {
	var merged []string
	for _, scope := range slices.Concat(strings.Split(stored, ","), granted) {
		if scope = strings.TrimSpace(scope); scope != "" && !slices.Contains(merged, scope) {
			merged = append(merged, scope)
		}
	}
	return strings.Join(merged, ",")
}

// ParseBool reads a boolean claim that some providers send as the string "true"
// or "false". ok is false for every other value.
func ParseBool(v any) (value, ok bool) {
	switch v {
	case true, "true":
		return true, true
	case false, "false":
		return false, true
	}
	return false, false
}
