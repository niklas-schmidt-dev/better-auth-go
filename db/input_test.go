package db_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func TestParseInput(t *testing.T) {
	t.Parallel()
	errShort := errors.New("Too short")
	columns := []*db.Column{
		{Name: "nickname", Kind: db.KindString, Nullable: true},
		{Name: "locale", Kind: db.KindString, Default: func() any { return "en" }},
		{Name: "role", Kind: db.KindString, ReadOnly: true, Default: func() any { return "user" }},
		{Name: "banned", Kind: db.KindBool, ReadOnly: true, Nullable: true},
		{Name: "age", Kind: db.KindInt, Nullable: true},
		{Name: "birthday", Kind: db.KindTime, Nullable: true},
		{Name: "tier", Kind: db.KindString, Nullable: true, Enum: []string{"free", "pro"}},
		{Name: "handle", Kind: db.KindString, Nullable: true, Validate: func(v any) (any, error) {
			if len(v.(string)) < 3 {
				return nil, errShort
			}
			return strings.ToLower(v.(string)), nil
		}},
		{Name: "legacy", Kind: db.KindString, Optional: true},
		{Name: "meta", Kind: db.KindString, Nullable: true, Encode: func(v any) (any, error) { return "encoded", nil }},
		{Name: "teamId", Kind: db.KindInt, Nullable: true, Ref: &db.Reference{Table: "team", Column: "id"}},
	}
	required := []*db.Column{{Name: "company", Kind: db.KindString}}
	type in = map[string]any
	for _, tt := range []struct {
		name    string
		columns []*db.Column
		create  bool
		in      in
		want    db.Values
		err     error
		text    string
	}{
		{name: "defaults on create", columns: columns, create: true, in: in{}, want: db.Values{"locale": "en", "role": "user"}},
		{name: "nil input", columns: columns, create: true, want: db.Values{"locale": "en", "role": "user"}},
		{name: "no defaults on update", columns: columns, in: in{}, want: db.Values{}},
		{name: "values", columns: columns, in: in{"nickname": "Nick", "age": 30.0, "birthday": "2000-01-02T00:00:00.000Z", "tier": "pro", "handle": "ABC"},
			want: db.Values{"nickname": "Nick", "age": int64(30), "birthday": time.Date(2000, 1, 2, 0, 0, 0, 0, time.UTC), "tier": "pro", "handle": "abc"}},
		{name: "null clears", columns: columns, in: in{"nickname": nil, "handle": nil}, want: db.Values{"nickname": nil, "handle": nil}},
		{name: "unknown input is dropped", columns: columns, in: in{"id": "x", "isAdmin": true}, want: db.Values{}},
		{name: "null takes the default", columns: columns, create: true, in: in{"locale": nil}, want: db.Values{"locale": "en", "role": "user"}},
		{name: "Encode is left to the Conn", columns: columns, in: in{"meta": in{"a": 1.0}}, want: db.Values{"meta": in{"a": 1.0}}},
		{name: "ids stay strings", columns: columns, in: in{"teamId": "12"}, want: db.Values{"teamId": "12"}},

		{name: "read-only takes its default on create", columns: columns, create: true, in: in{"role": "admin"}, want: db.Values{"locale": "en", "role": "user"}},
		{name: "read-only on update", columns: columns, in: in{"role": "admin"}, err: db.ErrFieldNotAllowed, text: "role is not allowed to be set"},
		{name: "read-only without a default", columns: columns, create: true, in: in{"banned": true}, err: db.ErrFieldNotAllowed, text: "banned is not allowed to be set"},
		{name: "read-only zero values are ignored", columns: columns, in: in{"role": "", "banned": false}, want: db.Values{}},

		{name: "missing", columns: required, create: true, in: in{}, err: db.ErrMissingField, text: "company is required"},
		{name: "null for required", columns: required, create: true, in: in{"company": nil}, err: db.ErrMissingField, text: "company is required"},
		{name: "missing on update", columns: required, in: in{}, want: db.Values{}},
		{name: "null for required on update", columns: required, in: in{"company": nil}, err: db.ErrMissingField},

		{name: "wrong type", columns: columns, in: in{"nickname": 5.0}, err: db.ErrInvalidValue, text: "invalid value: expected string, received number"},
		{name: "object for a string", columns: columns, in: in{"nickname": in{}}, err: db.ErrInvalidValue},
		{name: "outside the enum", columns: columns, in: in{"tier": "gold"}, err: db.ErrInvalidValue},
		{name: "validator", columns: columns, in: in{"handle": "ab"}, err: errShort, text: "Too short"},
	} {
		parse := db.ParseUpdate
		if tt.create {
			parse = db.ParseCreate
		}
		got, err := parse(tt.columns, tt.in)
		if tt.err == nil {
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("%s: %#v, %v, want %#v", tt.name, got, err, tt.want)
			}
			continue
		}
		ie, ok := errors.AsType[*db.InputError](err)
		if !ok || !errors.Is(err, tt.err) || ie.Field == "" || tt.text != "" && err.Error() != tt.text {
			t.Errorf("%s: %v, want %v", tt.name, err, tt.err)
		}
	}
}

func TestColumnFilters(t *testing.T) {
	t.Parallel()
	columns := []*db.Column{
		{Name: "a", Kind: db.KindString, Hidden: true, Default: func() any { return "x" }},
		{Name: "b", Kind: db.KindString, ReadOnly: true},
	}
	in := db.Values{"a": "1", "b": "2", "c": "3"}
	if got := db.Visible(columns, in); !reflect.DeepEqual(got, db.Values{"b": "2", "c": "3"}) {
		t.Errorf("Visible = %v", got)
	}
	if got := db.Writable(columns, in); !reflect.DeepEqual(got, map[string]any{"a": "1", "c": "3"}) {
		t.Errorf("Writable = %v", got)
	}
	if got := db.Defaults(columns); !reflect.DeepEqual(got, db.Values{"a": "x"}) {
		t.Errorf("Defaults = %v", got)
	}
	if len(in) != 3 || db.Visible(columns, nil) != nil {
		t.Error("the input was changed")
	}
}
