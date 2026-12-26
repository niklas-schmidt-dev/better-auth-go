package mongodb

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"math"
	"time"
	"uuid"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// encode returns the stored form of a value.
func (c *config) encode(col *db.Column, v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	ok := false
	switch col.Kind {
	case db.KindJSON:
		text, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("mongodb: column %s: %w", col.Physical(), err)
		}
		return string(text), nil
	case db.KindString:
		var s string
		if s, ok = v.(string); ok && col.IsID() {
			return c.id(s), nil
		}
	case db.KindInt:
		var n int64
		if n, ok = v.(int64); ok {
			return number(n), nil
		}
	case db.KindTime:
		var t time.Time
		if t, ok = v.(time.Time); ok {
			return bson.NewDateTimeFromTime(t), nil
		}
	case db.KindStrings:
		var list []string
		if list, ok = v.([]string); ok {
			out := make(bson.A, len(list))
			for i, s := range list {
				if out[i] = s; col.IsID() {
					out[i] = c.id(s)
				}
			}
			return out, nil
		}
	case db.KindInts:
		var list []int64
		if list, ok = v.([]int64); ok {
			out := make(bson.A, len(list))
			for i, n := range list {
				out[i] = number(n)
			}
			return out, nil
		}
	case db.KindFloat:
		_, ok = v.(float64)
	case db.KindBool:
		_, ok = v.(bool)
	}
	if !ok {
		return nil, fmt.Errorf("mongodb: column %s cannot hold a %T", col.Physical(), v)
	}
	return v, nil
}

// id returns the stored form of an id: the native type of the id strategy, or
// the string itself if it does not have that form. Ids from a function of the
// application always stay strings.
func (c *config) id(s string) any {
	switch {
	case c.ids.Custom():
	case c.ids.UUID():
		if len(s) != 36 && len(s) != 32 {
			break
		}
		if u, err := uuid.Parse(s); err == nil {
			return bson.Binary{Subtype: bson.TypeBinaryUUID, Data: u[:]}
		}
	default:
		if oid, err := bson.ObjectIDFromHex(s); err == nil {
			return oid
		}
	}
	return s
}

// newID generates the id of a document that comes without one.
func (c *config) newID() any {
	if c.ids.UUID() {
		u := uuid.NewV4()
		return bson.Binary{Subtype: bson.TypeBinaryUUID, Data: u[:]}
	}
	return bson.NewObjectID()
}

const maxSafeInteger = 1<<53 - 1

// number returns an integer in the type JavaScript stores it in. A 64-bit
// integer would reach a JavaScript application as another type if its client
// is configured to keep them.
func number(n int64) any {
	switch {
	case n >= math.MinInt32 && n <= math.MaxInt32:
		return int32(n)
	case n >= -maxSafeInteger && n <= maxSafeInteger:
		return float64(n)
	}
	return n
}

// decode writes a stored value to a destination of db.Rows. The type of a
// missing value is zero.
func decode(col *db.Column, v bson.RawValue, dest any) error {
	null := v.Type == 0 || v.Type == bson.TypeNull || v.Type == bson.TypeUndefined
	fail := func() error {
		return fmt.Errorf("mongodb: column %s: cannot read a stored %s into %T", col.Physical(), v.Type, dest)
	}
	switch col.Kind {
	case db.KindJSON:
		return decodeJSON(col, v, null, dest)
	case db.KindStrings:
		return decodeList(v, null, dest, text, fail)
	case db.KindInts:
		return decodeList(v, null, dest, integer, fail)
	}
	if null {
		switch d := dest.(type) {
		case **string:
			*d = nil
		case **int64:
			*d = nil
		case **float64:
			*d = nil
		case **bool:
			*d = nil
		case **time.Time:
			*d = nil
		default:
			return fmt.Errorf("mongodb: column %s: unexpected null", col.Physical())
		}
		return nil
	}
	ok := false
	switch col.Kind {
	case db.KindString:
		ok = store(dest, v, text)
	case db.KindInt:
		ok = store(dest, v, integer)
	case db.KindFloat:
		ok = store(dest, v, bson.RawValue.AsFloat64OK)
	case db.KindBool:
		ok = store(dest, v, bson.RawValue.BooleanOK)
	case db.KindTime:
		ok = store(dest, v, func(v bson.RawValue) (time.Time, bool) {
			ms, ok := v.DateTimeOK()
			return time.UnixMilli(ms).UTC(), ok
		})
	}
	if !ok {
		return fail()
	}
	return nil
}

func store[T any](dest any, v bson.RawValue, read func(bson.RawValue) (T, bool)) bool {
	x, ok := read(v)
	if !ok {
		return false
	}
	switch d := dest.(type) {
	case *T:
		*d = x
	case **T:
		*d = &x
	default:
		return false
	}
	return true
}

func decodeList[T any](v bson.RawValue, null bool, dest any, read func(bson.RawValue) (T, bool), fail func() error) error {
	d, ok := dest.(*[]T)
	if !ok {
		return fail()
	}
	if null {
		*d = nil
		return nil
	}
	array, ok := v.ArrayOK()
	if !ok {
		return fail()
	}
	values, err := array.Values()
	if err != nil {
		return fail()
	}
	out := make([]T, len(values))
	for i, item := range values {
		if out[i], ok = read(item); !ok {
			return fail()
		}
	}
	*d = out
	return nil
}

func text(v bson.RawValue) (string, bool) {
	switch v.Type {
	case bson.TypeObjectID:
		return v.ObjectID().Hex(), true
	case bson.TypeBinary:
		subtype, data := v.Binary()
		if subtype != bson.TypeBinaryUUID || len(data) != 16 {
			return "", false
		}
		return uuid.UUID(data).String(), true
	}
	return v.StringValueOK()
}

func integer(v bson.RawValue) (int64, bool) {
	if v.Type == bson.TypeDouble {
		f := v.Double()
		return int64(f), f == math.Trunc(f) && math.Abs(f) < 1<<63
	}
	return v.AsInt64OK()
}

func decodeJSON(col *db.Column, v bson.RawValue, null bool, dest any) error {
	var doc []byte
	switch {
	case null:
	case v.Type == bson.TypeString:
		// JavaScript stores a null in a JSON column as text.
		if s := v.StringValue(); s != "null" {
			doc = []byte(s)
		}
	default:
		// Other applications may store the document itself.
		x, err := plain(v)
		if err == nil {
			doc, err = json.Marshal(x)
		}
		if err != nil {
			return fmt.Errorf("mongodb: column %s: %w", col.Physical(), err)
		}
	}
	switch d := dest.(type) {
	case *jsontext.Value:
		*d = bytes.Clone(doc)
		return nil
	case *any:
		*d = nil
	default:
		// Unmarshal merges into structs and maps, so clear them first.
		if err := json.Unmarshal([]byte("null"), dest); err != nil {
			return fmt.Errorf("mongodb: column %s: %w", col.Physical(), err)
		}
	}
	if doc == nil {
		return nil
	}
	if err := json.Unmarshal(doc, dest); err != nil {
		// The message of the decoder may quote the stored value.
		return fmt.Errorf("mongodb: column %s: stored value is not valid JSON for %T", col.Physical(), dest)
	}
	return nil
}

// plain returns a BSON value the way JavaScript encodes it as JSON.
func plain(v bson.RawValue) (any, error) {
	switch v.Type {
	case bson.TypeEmbeddedDocument:
		elements, err := v.Document().Elements()
		if err != nil {
			return nil, err
		}
		out := make(map[string]any, len(elements))
		for _, e := range elements {
			if out[e.Key()], err = plain(e.Value()); err != nil {
				return nil, err
			}
		}
		return out, nil
	case bson.TypeArray:
		values, err := v.Array().Values()
		if err != nil {
			return nil, err
		}
		out := make([]any, len(values))
		for i, item := range values {
			if out[i], err = plain(item); err != nil {
				return nil, err
			}
		}
		return out, nil
	case bson.TypeNull, bson.TypeUndefined:
		return nil, nil
	case bson.TypeBoolean:
		return v.Boolean(), nil
	case bson.TypeInt32, bson.TypeInt64:
		return v.AsInt64(), nil
	case bson.TypeDouble:
		return v.Double(), nil
	case bson.TypeDateTime:
		return time.UnixMilli(v.DateTime()).UTC().Format("2006-01-02T15:04:05.000Z"), nil
	case bson.TypeBinary:
		if s, ok := text(v); ok {
			return s, nil
		}
		_, data := v.Binary()
		return base64.StdEncoding.EncodeToString(data), nil
	}
	if s, ok := text(v); ok {
		return s, nil
	}
	return nil, fmt.Errorf("cannot read a stored %s as JSON", v.Type)
}
