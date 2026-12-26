package scim

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

func detailOf(err error) string {
	e, ok := errors.AsType[*Error](err)
	if !ok {
		return ""
	}
	return string(e.Type) + ": " + e.Detail
}

func TestParseFilter(t *testing.T) {
	t.Parallel()
	const ada = "ada@example.com"
	valid := []struct {
		name string
		r    *resource
		src  string
		want []condition
	}{
		{"blank", users, " \t", nil},
		{"id", users, `ID eq "x"`, []condition{{"id", "x"}}},
		{"userName", users, `USERNAME Eq "ada@example.com"`, []condition{{"username", ada}}},
		{"externalId", users, `externalid eq "X"`, []condition{{"externalid", "X"}}},
		{"emails", users, `emails.VALUE eq "x"`, []condition{{"emails.value", "x"}}},
		{"work email", users, `emails[type eq "work"].value eq "x"`, []condition{{"emails[work].value", "x"}}},
		{"blanks in brackets", users, `emails[  type   eq  "Work" ].value  eq  "x"`, []condition{{"emails[work].value", "x"}}},
		{"qualified", users, UserSchema + `:userName eq "x"`, []condition{{"username", "x"}}},
		{"group name", groups, `displayName eq "R&D"`, []condition{{"displayname", "R&D"}}},
		{"group id", groups, `id eq "x"`, []condition{{"id", "x"}}},
		{"group external id", groups, GroupSchema + `:externalId eq "x"`, []condition{{"externalid", "x"}}},
		{"escapes", users, `userName eq "a\"b\\c\u00e9"`, []condition{{"username", `a"b\cé`}}},
		{"operator in the value", users, `userName eq "x eq \"y\""`, []condition{{"username", `x eq "y"`}}},
		{"and in the value", users, `userName eq "a and b" and id eq "c AND d"`, []condition{{"username", "a and b"}, {"id", "c AND d"}}},
		{"brackets in the value", users, `userName eq "a]b["`, []condition{{"username", "a]b["}}},
		{"conjunction", users, `userName eq "a" AND externalId eq "b" and id eq "c"`, []condition{{"username", "a"}, {"externalid", "b"}, {"id", "c"}}},
		{"ten", users, strings.Repeat(`id eq "x" and `, 9) + `id eq "x"`, slices.Repeat([]condition{{"id", "x"}}, 10)},
	}
	for _, c := range valid {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := c.r.parseFilter(c.src)
			if err != nil || !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %v, %v, want %v", got, err, c.want)
			}
		})
	}

	const form = `filter must use the form attribute eq "value"`
	const quotes = "filter contains malformed quotes or brackets"
	invalid := []struct {
		name string
		r    *resource
		src  string
		want string
	}{
		{"no operator", users, `userName`, form},
		{"presence", users, `userName pr`, form},
		{"no blank after the operator", users, `userName eq"x"`, form},
		{"open quote", users, `userName eq "x`, quotes},
		{"open bracket", users, `emails[type eq "work" eq "x"`, quotes},
		{"closed bracket", users, `emails] eq "x"`, quotes},
		{"only and", users, `userName eq "x" and `, "filter contains an invalid conjunction"},
		{"and twice", users, `id eq "x" and and id eq "x"`, "filter contains an invalid conjunction"},
		{"eleven", users, strings.Repeat(`id eq "x" and `, 10) + `id eq "x"`, "filter supports at most 10 equality expressions"},
		{"other operator", users, `userName co "x"`, "filter operator co is not supported"},
		{"or", users, `userName eq "x" or userName eq "y"`, "filter equality value must be a valid quoted JSON string"},
		{"not", users, `not (userName eq "x")`, "filter attribute not (userName is not supported for User"},
		{"unknown attribute", users, `title eq "x"`, "filter attribute title is not supported for User"},
		{"other resource", groups, `userName eq "x"`, "filter attribute userName is not supported for Group"},
		{"other selector", users, `emails[type eq "home"].value eq "x"`, `filter attribute emails[type eq "home"].value is not supported for User`},
		{"blank before the bracket", users, `emails [type eq "work"].value eq "x"`, `filter attribute emails [type eq "work"].value is not supported for User`},
		{"unquoted", users, `userName eq x`, "filter equality value must be a valid quoted JSON string"},
		{"number", users, `userName eq 5`, "filter equality value must be a quoted string"},
		{"second is wrong", users, `userName eq "x" and title eq "x"`, "filter attribute title is not supported for User"},
	}
	for _, c := range invalid {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got, err := c.r.parseFilter(c.src); detailOf(err) != "invalidFilter: "+c.want {
				t.Errorf("got %v, %v, want %s", got, err, c.want)
			}
		})
	}
}

func TestParsePath(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		src, want string
		spaced    bool
	}{
		{"userName", "userName", false},
		{"name.givenName", "name.givenName", false},
		{"manager.$ref", "manager.$ref", false},
		{`emails[type eq "work"]`, `emails[type eq "work"]`, false},
		{`emails [ type  eq "work" ] . value`, `emails[type eq "work"].value`, true},
		{`roles[primary eq true].value`, `roles[primary eq true].value`, false},
		{`a[b eq "].c"].d`, `a[b eq "].c"].d`, false},
	} {
		p := parsePath(c.src)
		if p.malformed || p.String() != c.want || p.spaced != c.spaced {
			t.Errorf("%s: got %s, %+v", c.src, p.String(), p)
		}
	}
	for _, src := range []string{
		"", ".", "a.", ".a", "a.b.c", "a b", "a .b", "1a", "a[", "a]", "a[]", "a[b]", `a[b eq "c"`, `a[b eq "c"]d`, `a[b eq "c"].`, `a[b eq "c"].d.e`,
		`a[b eq "c"][d eq "e"]`, `[b eq "c"]`, `a[b[c eq "d"] eq "e"]`, UserSchema,
	} {
		if p := parsePath(src); !p.malformed {
			t.Errorf("%q was accepted: %+v", src, p)
		}
	}
}

// FuzzFilter checks that the parser survives any input, that a filter it accepts
// means the same in its shortest form, and that values keep their text.
func FuzzFilter(f *testing.F) {
	for _, s := range []string{
		`userName eq "a"`, `emails[type eq "work"].value eq "a" and id eq "b"`, `a eq "\"" AND b eq "]["`, `x[y eq "z"].w`, "\u00a0eq\u00a0", `userName eq "\ud800"`, "a eq 1e999",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		parts, ok := splitConjunction(src)
		if !ok {
			return
		}
		for _, r := range resources {
			if conditions, err := r.parseFilter(src); err == nil && js.TrimSpace(src) != "" && len(conditions) != len(parts) {
				t.Fatalf("%d conditions for %d parts", len(conditions), len(parts))
			}
		}
		for _, part := range parts {
			c, ok := parseComparison(part)
			if !ok {
				continue
			}
			if c.path.source == "" || c.operator == "" || c.value.source == "" {
				t.Fatalf("empty part in %+v", c)
			}
			again, ok := parseComparison(c.String())
			if !ok || again.String() != c.String() || !reflect.DeepEqual(again.value, c.value) || again.operator != c.operator {
				t.Fatalf("%q became %q", part, again)
			}
		}
	})
}

func FuzzPath(f *testing.F) {
	for _, s := range []string{`emails[type eq "work"].value`, `a [ b eq true ] . c`, "name.givenName", `a[b eq "\"]"]`, "enterprise.manager.value", EnterpriseSchema + ":manager.value"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		p := parsePath(src)
		if p.malformed {
			return
		}
		again := parsePath(p.String())
		if again.malformed || again.spaced || again.String() != p.String() || again.name != p.name || again.attribute != p.attribute {
			t.Fatalf("%q became %+v", src, again)
		}
		if !isName(p.name) || p.attribute != "" && !isName(p.attribute) {
			t.Fatalf("%q has the names %q and %q", src, p.name, p.attribute)
		}
		_, _ = resolveUserPath(src)
		_ = userNullRule(src)
		_, _ = selectedMember(src)
	})
}

// FuzzPatch applies arbitrary operations to a User. Whatever they are, the result
// is a valid User or an error for the directory, and applying nothing to the
// result changes nothing.
func FuzzPatch(f *testing.F) {
	for _, s := range []string{
		`[{"op":"replace","path":"active","value":false}]`,
		`[{"op":"add","value":{"name":{"givenName":null,"familyName":"x"},"emails":[{"value":"a@b.co","type":"x"}]}}]`,
		`[{"op":"remove","path":"emails[type eq \"work\"].value"},{"op":"add","path":"manager","value":[{"value":"m"}]}]`,
		`[{"op":"replace","path":"phoneNumbers[primary eq true]","value":{"value":"1","primary":null}}]`,
		`[{"op":"add","path":"enterprise","value":{"manager":{"$ref":null}}},{"op":"remove","path":"roles.value"}]`,
		`[{"op":"replace","path":"roles[type eq \"x\"].primary","value":true},{"op":"add","path":"roles","value":{"value":"r","type":"x"}}]`,
	} {
		f.Add(s, true)
		f.Add(s, false)
	}
	yes := true
	minimal := newRecord(&UserBody{Schemas: []string{UserSchema}, UserName: "ada@example.com"})
	full := newRecord(&UserBody{
		Schemas: []string{UserSchema, EnterpriseSchema}, UserName: "ada@example.com", ExternalID: "x",
		Name: Name{GivenName: "Ada"}, Emails: []Email{{Value: "ada@example.com", Type: "work"}, {Value: "a@home.example", Type: "home"}},
		Profile:    Profile{Title: "t", PhoneNumbers: []PhoneNumber{{Value: "1", Primary: &yes}}, Roles: []Role{{Value: "r"}}},
		Enterprise: &Enterprise{Department: "d", Manager: &Manager{Value: "m"}},
	})
	f.Fuzz(func(t *testing.T, src string, withValues bool) {
		base := minimal
		if withValues {
			base = full
		}
		before, err := jsonx.Marshal(&base.attributes)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := jsonx.Parse([]byte(src))
		items, ok := tree.([]any)
		if err != nil || !ok {
			return
		}
		var steps []operation
		for _, item := range items {
			doc, ok := item.(*jsonx.Object)
			if !ok {
				return
			}
			op, _ := doc.Get("op")
			path, _ := doc.Get("path")
			o := operation{op: Replace, value: js.Undefined{}}
			if s, _ := op.(string); s == string(Add) || s == string(Remove) {
				o.op = Op(s)
			}
			if s, ok := path.(string); ok {
				o.path = js.TrimSpace(s)
			}
			if v, ok := doc.Get("value"); ok {
				o.value = v
			}
			steps = append(steps, o)
		}
		after, err := applyToUser(base, steps)
		if now, _ := jsonx.Marshal(&base.attributes); string(now) != string(before) {
			t.Fatalf("the stored User has changed to %s", now)
		}
		if err != nil {
			if detailOf(err) == "" {
				t.Fatalf("internal error: %v", err)
			}
			return
		}
		row := UserRow{ConnectionID: "c"}
		if err := after.write(&row); err != nil {
			t.Fatal(err)
		}
		stored, err := row.record()
		if err != nil {
			t.Fatalf("%s: %v", *row.Attributes, err)
		}
		again, err := applyToUser(stored, nil)
		if err != nil || again.changes(stored) {
			t.Fatalf("not stable: %+v and %+v, %v", stored, again, err)
		}
	})
}
