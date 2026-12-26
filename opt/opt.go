// Package opt provides an optional JSON value that keeps "absent", "null" and
// "set" apart, which PATCH-style inputs need.
package opt

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
)

// Value is absent, null or holds a T. The zero Value is absent. Tag struct
// fields with `omitzero` to leave absent values out of JSON.
type Value[T any] struct {
	value T
	state state
}

type state uint8

const (
	absent state = iota
	null
	set
)

// Of returns a set Value.
func Of[T any](v T) Value[T] { return Value[T]{value: v, state: set} }

// Null returns a Value that encodes as JSON null.
func Null[T any]() Value[T] { return Value[T]{state: null} }

// FromPtr returns null for a nil pointer and the pointed-to value otherwise.
func FromPtr[T any](p *T) Value[T] {
	if p == nil {
		return Null[T]()
	}
	return Of(*p)
}

// Get returns the value and whether one is set.
func (o Value[T]) Get() (T, bool) { return o.value, o.state == set }

// Or returns the value, or def when it is absent or null.
func (o Value[T]) Or(def T) T {
	if o.state == set {
		return o.value
	}
	return def
}

// Ptr returns a pointer to a copy of the value, or nil.
func (o Value[T]) Ptr() *T {
	if o.state != set {
		return nil
	}
	v := o.value
	return &v
}

// Present reports whether the key was given at all, including as null.
func (o Value[T]) Present() bool { return o.state != absent }

// IsNull reports whether the key was given as null.
func (o Value[T]) IsNull() bool { return o.state == null }

// Any returns the value, or nil when it is absent or null.
func (o Value[T]) Any() any {
	if o.state != set {
		return nil
	}
	return o.value
}

// Alloc marks the value as set and returns a pointer to it, a *T, for a decoder
// that works by reflection.
func (o *Value[T]) Alloc() any {
	o.state = set
	return &o.value
}

// SetNull makes the value null.
func (o *Value[T]) SetNull() { *o = Null[T]() }

// IsZero reports whether the value is absent. It makes `omitzero` work.
func (o Value[T]) IsZero() bool { return o.state == absent }

// MarshalJSONTo implements json.MarshalerTo.
func (o Value[T]) MarshalJSONTo(enc *jsontext.Encoder) error {
	if o.state != set {
		return enc.WriteToken(jsontext.Null)
	}
	return json.MarshalEncode(enc, o.value)
}

// UnmarshalJSONFrom implements json.UnmarshalerFrom.
func (o *Value[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		*o = Null[T]()
		return err
	}
	var v T
	if err := json.UnmarshalDecode(dec, &v); err != nil {
		return err
	}
	*o = Of(v)
	return nil
}
