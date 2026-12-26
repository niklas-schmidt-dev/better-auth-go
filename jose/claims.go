package jose

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"math"
	"slices"
	"strings"
	"time"
)

// Claims are the registered claims. Embed them in a claims struct:
//
//	type AccessClaims struct {
//		jose.Claims
//		Scope string `json:"scope,omitzero"`
//	}
type Claims struct {
	Issuer    string      `json:"iss,omitzero"`
	Subject   string      `json:"sub,omitzero"`
	Audience  Audience    `json:"aud,omitzero"`
	ExpiresAt NumericDate `json:"exp,omitzero"`
	NotBefore NumericDate `json:"nbf,omitzero"`
	IssuedAt  NumericDate `json:"iat,omitzero"`
	ID        string      `json:"jti,omitzero"`
}

// Audience is the aud claim: a JSON string or an array of strings. One value
// encodes as a string.
type Audience []string

// MarshalJSONTo implements json.MarshalerTo.
func (a Audience) MarshalJSONTo(enc *jsontext.Encoder) error {
	if len(a) == 1 {
		return enc.WriteToken(jsontext.String(a[0]))
	}
	return json.MarshalEncode(enc, []string(a))
}

// UnmarshalJSONFrom implements json.UnmarshalerFrom.
func (a *Audience) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() == '"' {
		var s string
		if err := json.UnmarshalDecode(dec, &s); err != nil {
			return err
		}
		*a = Audience{s}
		return nil
	}
	return json.UnmarshalDecode(dec, (*[]string)(a))
}

// NumericDate is a time encoded as seconds since the Unix epoch.
type NumericDate struct{ time.Time }

// At returns t as a NumericDate, truncated to seconds.
func At(t time.Time) NumericDate { return NumericDate{t.Truncate(time.Second)} }

// MarshalJSONTo implements json.MarshalerTo.
func (d NumericDate) MarshalJSONTo(enc *jsontext.Encoder) error {
	return enc.WriteToken(jsontext.Int(d.Unix()))
}

// UnmarshalJSONFrom implements json.UnmarshalerFrom. Fractions are accepted,
// null is the zero time.
func (d *NumericDate) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		*d = NumericDate{}
		return dec.SkipValue()
	}
	var seconds float64
	if err := json.UnmarshalDecode(dec, &seconds); err != nil {
		return err
	}
	whole, fraction := math.Modf(seconds)
	if math.Abs(whole) > 1<<53 {
		return malformed("numeric date out of range")
	}
	d.Time = time.Unix(int64(whole), int64(fraction*1e9)).UTC()
	return nil
}

// Expect lists what a token has to satisfy besides its signature. Expiry and
// not-before are always checked when the token carries them. The zero value
// adds no further checks.
type Expect struct {
	// Algorithms is the allowlist for the alg header. Set it whenever the keys
	// come from a remote party.
	Algorithms []Algorithm
	// Issuers accepts a token whose iss is one of the values.
	Issuers []string
	// Audiences accepts a token whose aud contains one of the values. An empty
	// string never matches, so a missing client ID cannot disable the check.
	Audiences []string
	Subject   string
	// Type is compared with the typ header, ignoring case and an omitted
	// "application/" prefix.
	Type string
	// Required names claims that must be present.
	Required []string
	// MaxAge bounds the time since iat and requires that claim.
	MaxAge time.Duration
	// Leeway is the tolerated clock skew.
	Leeway time.Duration
	// AllowExpired skips the exp check, for tokens that only identify a past
	// session, such as id_token_hint.
	AllowExpired bool
}

// ClaimError describes a rejected claim. It matches [ErrInvalidClaim], or
// [ErrExpired] when the token is merely too old.
type ClaimError struct {
	Claim string
	// Missing is true when the claim is required but absent.
	Missing bool

	expired bool
	text    string
}

func (e *ClaimError) Error() string { return e.text }

// Is implements the errors.Is contract.
func (e *ClaimError) Is(target error) bool {
	return e.expired && target == ErrExpired || !e.expired && target == ErrInvalidClaim
}

func mismatch(claim, text string) error { return &ClaimError{Claim: claim, text: text} }

// check validates the registered claims of a decoded claims set. The order of
// the checks decides which error a token with several defects reports.
func (want *Expect) check(h Header, payload []byte) error {
	var claims map[string]jsontext.Value
	if err := json.Unmarshal(payload, &claims); err != nil || claims == nil {
		return malformed("JWT Claims Set must be a top-level JSON object")
	}
	if want.Type != "" && (h.Type == "" || mediaType(h.Type) != mediaType(want.Type)) {
		return mismatch("typ", `unexpected "typ" JWT header value`)
	}

	var required []string
	if want.Issuers != nil {
		required = append(required, "iss")
	}
	if want.Subject != "" {
		required = append(required, "sub")
	}
	if want.Audiences != nil {
		required = append(required, "aud")
	}
	if want.MaxAge > 0 {
		required = append(required, "iat")
	}
	for _, name := range slices.Backward(want.Required) {
		required = append(required, name)
	}
	for _, name := range required {
		if _, ok := claims[name]; !ok {
			return &ClaimError{Claim: name, Missing: true, text: `missing required "` + name + `" claim`}
		}
	}

	if want.Issuers != nil && !matches(claims["iss"], want.Issuers) {
		return unexpected("iss")
	}
	if want.Subject != "" && !matches(claims["sub"], []string{want.Subject}) {
		return unexpected("sub")
	}
	if want.Audiences != nil {
		var audience Audience
		if json.Unmarshal(claims["aud"], &audience) != nil ||
			!slices.ContainsFunc(audience, func(a string) bool { return a != "" && slices.Contains(want.Audiences, a) }) {
			return unexpected("aud")
		}
	}

	now := float64(time.Now().Unix())
	leeway := want.Leeway.Seconds()
	iat, hasIat, err := numericClaim(claims, "iat")
	if err != nil {
		return err
	}
	if nbf, ok, err := numericClaim(claims, "nbf"); err != nil {
		return err
	} else if ok && nbf > now+leeway {
		return mismatch("nbf", `"nbf" claim timestamp check failed`)
	}
	if exp, ok, err := numericClaim(claims, "exp"); err != nil {
		return err
	} else if ok && exp <= now-leeway && !want.AllowExpired {
		return &ClaimError{Claim: "exp", expired: true, text: `"exp" claim timestamp check failed`}
	}
	if want.MaxAge > 0 && hasIat {
		age := now - iat
		if age-leeway > want.MaxAge.Seconds() {
			return &ClaimError{Claim: "iat", expired: true, text: `"iat" claim timestamp check failed (too far in the past)`}
		}
		if age < -leeway {
			return mismatch("iat", `"iat" claim timestamp check failed (it should be in the past)`)
		}
	}
	return nil
}

func unexpected(claim string) error {
	return mismatch(claim, `unexpected "`+claim+`" claim value`)
}

func matches(raw jsontext.Value, accepted []string) bool {
	var s string
	return raw.Kind() == '"' && json.Unmarshal(raw, &s) == nil && s != "" && slices.Contains(accepted, s)
}

func numericClaim(claims map[string]jsontext.Value, name string) (value float64, ok bool, err error) {
	raw, ok := claims[name]
	if !ok {
		return 0, false, nil
	}
	if raw.Kind() != '0' || json.Unmarshal(raw, &value) != nil {
		return 0, false, mismatch(name, `"`+name+`" claim must be a number`)
	}
	return value, true, nil
}

func mediaType(typ string) string {
	typ = strings.ToLower(typ)
	if strings.Contains(typ, "/") {
		return typ
	}
	return "application/" + typ
}
