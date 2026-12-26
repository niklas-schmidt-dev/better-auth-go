package jsonx

import (
	"cmp"
	"encoding/json/jsontext"
	"fmt"
	"iter"
	"math"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Object is a JSON object whose members are in JavaScript's order: names that
// are array indexes first, ascending, then the others as they were added. The
// zero Object is empty and ready to use.
type Object struct {
	members []member
	indexes int            // leading members named like an array index
	lookup  map[string]int // position by name, for objects beyond scanLimit
	// unsorted says that a large object has array indexes behind other members.
	// To put each in its place at once would take quadratic time.
	unsorted bool
}

type member struct {
	name  string
	value any
}

// scanLimit is the size up to which a linear search beats a map.
const scanLimit = 16

func (o *Object) find(name string) int {
	if len(o.members) <= scanLimit {
		return slices.IndexFunc(o.members, func(m member) bool { return m.name == name })
	}
	if o.lookup == nil {
		o.reindex()
	}
	if i, ok := o.lookup[name]; ok {
		return i
	}
	return -1
}

func (o *Object) reindex() {
	o.lookup = make(map[string]int, len(o.members)*2)
	for i, m := range o.members {
		o.lookup[m.name] = i
	}
}

// Len returns the number of members.
func (o *Object) Len() int { return len(o.members) }

// Get returns the member with the name and whether it exists.
func (o *Object) Get(name string) (any, bool) {
	if i := o.find(name); i >= 0 {
		return o.members[i].value, true
	}
	return nil, false
}

// Set stores a member. An existing member keeps its position.
func (o *Object) Set(name string, value any) {
	if i := o.find(name); i >= 0 {
		o.members[i].value = value
		return
	}
	index, isIndex := arrayIndex(name)
	switch {
	case !isIndex || o.unsorted:
	case o.indexes == len(o.members) && o.above(index) == o.indexes:
		o.indexes++
	case len(o.members) <= scanLimit:
		o.members = slices.Insert(o.members, o.above(index), member{name, value})
		o.indexes++
		o.lookup = nil
		return
	default:
		o.unsorted = true
	}
	if o.lookup != nil {
		o.lookup[name] = len(o.members)
	}
	o.members = append(o.members, member{name, value})
}

// above returns the position of the first array index greater than index.
func (o *Object) above(index uint64) int {
	at, _ := slices.BinarySearchFunc(o.members[:o.indexes], index, func(m member, index uint64) int {
		other, _ := arrayIndex(m.name)
		if other < index {
			return -1
		}
		return 1
	})
	return at
}

// sort moves the array indexes of an unsorted object to the front.
func (o *Object) sort() {
	if !o.unsorted {
		return
	}
	type indexed struct {
		index uint64
		member
	}
	var front []indexed
	var rest []member
	for _, m := range o.members {
		if index, ok := arrayIndex(m.name); ok {
			front = append(front, indexed{index, m})
		} else {
			rest = append(rest, m)
		}
	}
	slices.SortFunc(front, func(a, b indexed) int { return cmp.Compare(a.index, b.index) })
	members := make([]member, 0, len(o.members))
	for _, m := range front {
		members = append(members, m.member)
	}
	o.members, o.indexes, o.lookup, o.unsorted = append(members, rest...), len(front), nil, false
}

// Delete removes a member if it exists.
func (o *Object) Delete(name string) {
	o.sort()
	i := o.find(name)
	if i < 0 {
		return
	}
	o.members = slices.Delete(o.members, i, i+1)
	if i < o.indexes {
		o.indexes--
	}
	o.lookup = nil
}

// Clone returns a copy that shares the member values.
func (o *Object) Clone() *Object {
	o.sort()
	return &Object{members: slices.Clone(o.members), indexes: o.indexes}
}

// All iterates over the members in order.
func (o *Object) All() iter.Seq2[string, any] {
	return func(yield func(string, any) bool) {
		o.sort()
		for _, m := range o.members {
			if !yield(m.name, m.value) {
				return
			}
		}
	}
}

// arrayIndex reports whether name is the canonical form of an integer below
// 2^32-1, which JavaScript objects order before all other names.
func arrayIndex(name string) (uint64, bool) {
	if name == "" || len(name) > 10 || name[0] == '0' && name != "0" {
		return 0, false
	}
	for i := range len(name) {
		if name[i] < '0' || name[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(name, 10, 64)
	return n, err == nil && n < math.MaxUint32
}

// MarshalJSONTo implements json.MarshalerTo.
func (o *Object) MarshalJSONTo(enc *jsontext.Encoder) error {
	if o == nil {
		return enc.WriteToken(jsontext.Null)
	}
	text, err := Stringify(o)
	if err != nil {
		return err
	}
	return enc.WriteValue(text)
}

// UnmarshalJSONFrom implements json.UnmarshalerFrom.
func (o *Object) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	v, err := Parse(raw)
	if err != nil {
		return err
	}
	obj, ok := v.(*Object)
	if !ok {
		return fmt.Errorf("jsonx: cannot read JSON %s into an Object", raw.Kind())
	}
	*o = *obj
	return nil
}

// Stringify is JSON.stringify for the values [Parse] returns. Any other Go
// value is encoded like [Marshal] and then put into JavaScript's member order.
func Stringify(v any) ([]byte, error) { return appendValue(nil, v) }

// Normalize is JSON.stringify(JSON.parse(text)). Text to be signed, that a
// JavaScript peer verifies by parsing and serializing it again, must be in this
// form.
func Normalize(text []byte) ([]byte, error) {
	v, err := Parse(text)
	if err != nil {
		return nil, err
	}
	return appendValue(make([]byte, 0, len(text)), v)
}

func appendValue(dst []byte, v any) ([]byte, error) {
	var err error
	switch v := v.(type) {
	case nil:
		return append(dst, "null"...), nil
	case bool:
		return strconv.AppendBool(dst, v), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return append(dst, "null"...), nil
		}
		return js.AppendNumber(dst, v), nil
	case string:
		return appendString(dst, v), nil
	case time.Time:
		dst = append(dst, '"')
		return append(js.AppendTime(dst, v), '"'), nil
	case []any:
		dst = append(dst, '[')
		for i, e := range v {
			if i > 0 {
				dst = append(dst, ',')
			}
			if dst, err = appendValue(dst, e); err != nil {
				return nil, err
			}
		}
		return append(dst, ']'), nil
	case *Object:
		if v == nil {
			return append(dst, "null"...), nil
		}
		v.sort()
		dst = append(dst, '{')
		for i, m := range v.members {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = append(appendString(dst, m.name), ':')
			if dst, err = appendValue(dst, m.value); err != nil {
				return nil, err
			}
		}
		return append(dst, '}'), nil
	}
	text, err := Marshal(v)
	if err != nil {
		return nil, err
	}
	tree, err := Parse(text)
	if err != nil {
		return nil, err
	}
	return appendValue(dst, tree)
}

const hexDigits = "0123456789abcdef"

func appendString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c >= 0x20 && c < utf8.RuneSelf && c != '"' && c != '\\' {
			i++
			continue
		}
		if c >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			if r != utf8.RuneError || size > 1 {
				i += size
				continue
			}
			dst = append(dst, s[start:i]...)
			if c == 0xed && i+2 < len(s) && s[i+1] >= 0xa0 && s[i+1] <= 0xbf && s[i+2]&0xc0 == 0x80 {
				dst = append(dst, '\\', 'u', 'd', hexDigits[s[i+1]>>2&0xf], hexDigits[(s[i+1]&3)<<2|s[i+2]>>4&3], hexDigits[s[i+2]&0xf])
				i += 3
			} else {
				dst = append(dst, "\ufffd"...)
				i++
			}
			start = i
			continue
		}
		dst = append(dst, s[start:i]...)
		switch c {
		case '"', '\\':
			dst = append(dst, '\\', c)
		case '\b':
			dst = append(dst, '\\', 'b')
		case '\f':
			dst = append(dst, '\\', 'f')
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\r':
			dst = append(dst, '\\', 'r')
		case '\t':
			dst = append(dst, '\\', 't')
		default:
			dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
		}
		i++
		start = i
	}
	return append(append(dst, s[start:]...), '"')
}
