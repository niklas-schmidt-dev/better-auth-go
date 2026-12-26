// Package jsonx is the one place that decides how JSON is written and read.
//
// Written JSON equals what JSON.stringify produces for the same data:
//
//   - time.Time is UTC with exactly three fractional digits and a Z.
//   - float64 is formatted like a JavaScript number; NaN and infinities are
//     null and negative zero is 0.
//   - <, >, & and U+2028 are not escaped. Invalid UTF-8 becomes U+FFFD.
//   - A nil slice is [] and a nil map is {}. Lists in API responses are never
//     null; a nullable list is a pointer or an [opt.Value].
//   - Map members are sorted by name. Go maps have no order to preserve; use
//     an [Object] where the order of members matters.
//
// JSON read into an any follows JSON.parse: every number is a float64, the last
// of several members with one name wins, and numbers beyond the float64 range
// are infinite.
package jsonx

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"math"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

var marshalOptions = json.JoinOptions(
	json.Deterministic(true),
	jsontext.AllowInvalidUTF8(true),
	json.WithMarshalers(json.JoinMarshalers(
		json.MarshalToFunc(marshalTime),
		json.MarshalToFunc(marshalNumber),
	)),
)

func marshalTime(enc *jsontext.Encoder, t time.Time) error {
	buf := make([]byte, 0, 32)
	buf = append(buf, '"')
	buf = js.AppendTime(buf, t)
	return enc.WriteValue(append(buf, '"'))
}

func marshalNumber(enc *jsontext.Encoder, f float64) error {
	switch {
	case f == 0:
		return enc.WriteToken(jsontext.Int(0))
	case math.IsNaN(f) || math.IsInf(f, 0):
		return enc.WriteToken(jsontext.Null)
	}
	return enc.WriteToken(jsontext.Float(f))
}

var unmarshalOptions = json.JoinOptions(
	jsontext.AllowDuplicateNames(true),
	jsontext.AllowInvalidUTF8(true),
	json.WithUnmarshalers(json.UnmarshalFromFunc(unmarshalAny)),
)

func unmarshalAny(dec *jsontext.Decoder, v *any) error {
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	*v, err = Decode(raw)
	return err
}

// Marshal returns v as JSON.
func Marshal(v any) ([]byte, error) { return json.Marshal(v, marshalOptions) }

// MarshalWrite writes v as JSON to w, without a trailing newline.
func MarshalWrite(w io.Writer, v any) error { return json.MarshalWrite(w, v, marshalOptions) }

// Unmarshal stores JSON in the value v points to. Unknown members are ignored
// and member names are case-sensitive.
func Unmarshal(data []byte, v any) error {
	if p, ok := v.(*any); ok && p != nil {
		tree, err := Decode(data)
		if err == nil {
			*p = tree
		}
		return err
	}
	return json.Unmarshal(data, v, unmarshalOptions)
}

// UnmarshalStrict is [Unmarshal] for data that must not have members without a
// field in v.
func UnmarshalStrict(data []byte, v any) error {
	return json.Unmarshal(data, v, unmarshalOptions, json.RejectUnknownMembers(true))
}

// UnmarshalRead is Unmarshal for all remaining input of r.
func UnmarshalRead(r io.Reader, v any) error {
	if _, ok := v.(*any); ok {
		data, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		return Unmarshal(data, v)
	}
	return json.UnmarshalRead(r, v, unmarshalOptions)
}
