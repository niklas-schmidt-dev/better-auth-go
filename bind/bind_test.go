package bind_test

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

func TestBadTags(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		compile func() error
		want    string
	}{
		"no tag": {compile[struct{ Name string }], "no json, query or path tag"},
		"two sources": {compile[struct {
			V string `json:"v" path:"v"`
		}], "more than one"},
		"unknown constraint": {compile[struct {
			V string `json:"v" check:"mail"`
		}], `unknown constraint "mail"`},
		"empty constraint": {compile[struct {
			V string `json:"v" check:"min=1,"`
		}], "empty constraint"},
		"wrong type": {compile[struct {
			V int `json:"v" check:"email"`
		}], `"email" does not apply`},
		"missing value": {compile[struct {
			V string `json:"v" check:"min"`
		}], "needs a value"},
		"unexpected value": {compile[struct {
			V string `json:"v" check:"email=1"`
		}], "takes no value"},
		"bad bound": {compile[struct {
			V string `json:"v" check:"min=x"`
		}], "invalid bound"},
		"negative length": {compile[struct {
			V string `json:"v" check:"min=-1"`
		}], "invalid bound"},
		"bad pattern": {compile[struct {
			V string `json:"v" check:"regex=("`
		}], "missing closing"},
		"unterminated quote": {compile[struct {
			V string `json:"v" check:"regex='a"`
		}], "unterminated quote"},
		"bad number in oneof": {compile[struct {
			V int `json:"v" check:"oneof=1 x"`
		}], "invalid syntax"},
		"late oneof": {compile[struct {
			V int `json:"v" check:"int,oneof=1 2"`
		}], "must come first"},
		"coerce after oneof": {compile[struct {
			V string `json:"v" check:"oneof=a b,coerce"`
		}], "must come before"},
		"late oneof of bool": {compile[struct {
			V bool `json:"v" check:"coerce,oneof=true"`
		}], "must come first"},
		"unknown type": {compile[struct {
			V any `json:"v" check:"type=strin"`
		}], "unknown type"},
		"each on a string": {compile[struct {
			V string `json:"v" each:"min=1"`
		}], "each tag needs"},
		"bad each": {compile[struct {
			V []string `json:"v" each:"foo"`
		}], `unknown constraint "foo"`},
		"required default": {compile[struct {
			V string `json:"v" check:"required" default:"x"`
		}], "excludes"},
		"default of a bool": {compile[struct {
			V bool `json:"v" default:"true"`
		}], "use *bool"},
		"invalid default": {compile[struct {
			V string `json:"v" check:"email" default:"x"`
		}], "Invalid email address"},
		"default not JSON": {compile[struct {
			V int `json:"v" default:"x"`
		}], `default "x"`},
		"shared default": {compile[struct {
			V any `json:"v" default:"{}"`
		}], "share"},
		"channel": {compile[struct {
			V chan int `json:"v"`
		}], "unsupported type"},
		"bytes": {compile[struct {
			V []byte `json:"v"`
		}], "bytes need"},
		"map key": {compile[struct {
			V map[int]string `json:"v"`
		}], "unsupported map key"},
		"interface": {compile[struct {
			V fmt.Stringer `json:"v"`
		}], "unsupported type"},
		"double pointer": {compile[struct {
			V **string `json:"v"`
		}], "pointer to a pointer"},
		"unexported": {compile[struct {
			v string `query:"v"`
		}], "unexported"},
		"json string option": {compile[struct {
			V int `json:"v,string"`
		}], "not supported"},
		"embedded scalar": {compile[struct {
			V int `json:",embed"`
		}], "needs a struct or map"},
		"two embedded maps": {compile[struct {
			A map[string]any `json:",embed"`
			B map[string]any `json:",embed"`
		}], "second map"},
		"duplicate name": {compile[struct {
			A string `query:"v"`
			B string `query:"v"`
		}], "second field"},
		"unknown struct option": {compile[struct {
			_ struct{} `check:"stric"`
		}], "unknown struct option"},
		"strict with other members": {compile[struct {
			_ struct{}       `check:"strict"`
			A map[string]any `json:",embed"`
		}], "strict excludes"},
		"alternative without pointer": {compile[struct {
			_ struct{} `check:"union"`
			A string
		}], "exported pointer"},
		"choice without alternatives": {compile[struct {
			_ struct{} `check:"xor"`
		}], "without alternatives"},
		"nested query": {compile[struct {
			V struct {
				Q string `query:"q"`
			} `json:"v"`
		}], "outermost"},
		"nested optional": {compile[struct {
			V struct {
				_ struct{} `check:"optional"`
			} `json:"v"`
		}], "outermost"},
		"hidden Validate": {compile[struct {
			notBlankStruct
			otherRule
		}], "its Validate method is hidden"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := c.compile(); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("For = %v, want an error with %q", err, c.want)
			}
		})
	}
	t.Run("MustFor", func(t *testing.T) {
		t.Parallel()
		defer func() {
			if recover() == nil {
				t.Error("MustFor accepted a bad tag")
			}
		}()
		bind.MustFor[struct {
			V chan int `json:"v"`
		}]()
	})
}

func compile[T any]() error {
	_, err := bind.For[T]()
	return err
}

type notBlankStruct struct {
	A string `json:"a"`
}

func (notBlankStruct) Validate() error { return nil }

type otherRule struct {
	B string `json:"b"`
}

func (otherRule) Validate() error { return nil }

type requestInput struct {
	ID    string   `path:"id" check:"min=2"`
	Limit *int     `query:"limit" check:"coerce,int,nonnegative"`
	Fresh *bool    `query:"fresh" check:"coerce"`
	Sort  *string  `query:"sort" check:"oneof=asc desc"`
	Tags  []string `query:"tag" check:"optional,single"`
	Name  string   `json:"name"`
	//lint:ignore U1000 the decoder must skip it
	internal func()
}

func (in *requestInput) Validate() error {
	if in.Name == "admin" && in.Limit != nil {
		return bind.Invalid("admin has no limit", "name")
	}
	return nil
}

func TestSources(t *testing.T) {
	t.Parallel()
	p := bind.MustFor[requestInput]()
	query := func(raw string) map[string]any {
		v, err := url.ParseQuery(raw)
		if err != nil {
			t.Fatal(err)
		}
		return bind.Query(v)
	}
	body := map[string]any{"name": "n"}
	in, err := p.Decode(bind.Source{Body: body, Query: query("limit=10&fresh=false&tag=a&tag=b&unknown=1"), Path: map[string]string{"id": "42"}})
	if err != nil {
		t.Fatal(err)
	}
	// Boolean("false") is true, as in the original.
	if in.ID != "42" || *in.Limit != 10 || !*in.Fresh || in.Sort != nil || !reflect.DeepEqual(in.Tags, []string{"a", "b"}) || in.Name != "n" {
		t.Errorf("decoded %+v", in)
	}
	for _, c := range []struct {
		name string
		src  bind.Source
		want string
	}{
		{"body first", bind.Source{Body: map[string]any{}, Query: query("limit=x")}, "[body.name] Invalid input: expected string, received undefined"},
		{"no body", bind.Source{}, "[body] Invalid input: expected object, received undefined"},
		{"null body", bind.Source{HasBody: true}, "[body] Invalid input: expected object, received null"},
		{"then query", bind.Source{Body: body, Query: query("limit=x&sort=up")}, `[query.limit] Invalid input: expected number, received NaN; [query.sort] Invalid option: expected one of "asc"|"desc"`},
		{"repeated parameter", bind.Source{Body: body, Query: query("sort=asc&sort=desc")}, `[query.sort] Invalid option: expected one of "asc"|"desc"`},
		{"then path", bind.Source{Body: body, Path: map[string]string{"id": "4"}}, "[params.id] Too small: expected string to have >=2 characters"},
		{"no path", bind.Source{Body: body}, "[params.id] Invalid input: expected string, received undefined"},
		{"rule over all", bind.Source{Body: map[string]any{"name": "admin"}, Query: query("limit=1"), Path: map[string]string{"id": "42"}}, "[body.name] admin has no limit"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in, err := p.Decode(c.src)
			if in != nil || err == nil || err.Error() != c.want {
				t.Errorf("Decode = %+v, %v; want %s", in, err, c.want)
			}
		})
	}
	if got := bind.Form(url.Values{"a": {"1", "2"}, "b": {""}, "c": nil}); !reflect.DeepEqual(got, map[string]any{"a": "2", "b": ""}) {
		t.Errorf("Form = %v", got)
	}
	if got := bind.Query(url.Values{"a": {"1", "2"}, "b": {""}, "c": nil}); !reflect.DeepEqual(got, map[string]any{"a": []any{"1", "2"}, "b": ""}) {
		t.Errorf("Query = %v", got)
	}
	if bind.Query(nil) != nil {
		t.Error("Query(nil) is not nil")
	}
	none := bind.MustFor[struct{}]()
	if _, err := none.Decode(bind.Source{Body: "anything"}); err != nil || none.ReadsBody() || none.JSONSchema() != nil || none.Parameters() != nil {
		t.Errorf("a struct without fields reads input: %v", err)
	}
}

// maxAge accepts a number or a numeric string.
type maxAge int

func (m *maxAge) UnmarshalValue(v any) error {
	f, ok := v.(float64)
	if s, isText := v.(string); isText {
		_, err := fmt.Sscanf(s, "%g", &f)
		ok = err == nil
	}
	if !ok || f < 0 || f != math.Trunc(f) {
		return errors.New("max_age must be a non-negative integer")
	}
	*m = maxAge(f)
	return nil
}

func (maxAge) JSONSchema() *bind.Schema { return &bind.Schema{Type: bind.Types{"number"}} }

// first unwraps a list with one element and leaves the rest to a plan.
type first struct{ member }

type member struct {
	Kid string  `json:"kid" check:"trim,min=2"`
	N   float64 `json:"n"`
}

var memberPlan = bind.MustFor[member]()

func (f *first) UnmarshalValue(v any) error {
	if list, ok := v.([]any); ok && len(list) == 1 {
		v = list[0]
	}
	m, err := memberPlan.DecodeValue(v)
	if err == nil {
		f.member = *m
	}
	return err
}

func TestOwnTypes(t *testing.T) {
	t.Parallel()
	type input struct {
		MaxAge *maxAge          `json:"max_age"`
		Typed  *maxAge          `json:"typed" check:"type=string"`
		Keys   []first          `json:"keys" check:"optional"`
		ByName map[string]first `json:"by_name" check:"optional"`
		Text   *[]notBlank      `json:"text"`
	}
	p := bind.MustFor[input]()
	in, err := p.DecodeValue(map[string]any{"max_age": "30", "keys": []any{[]any{map[string]any{"kid": " ab ", "n": 1.0}}}, "by_name": map[string]any{"x": map[string]any{"kid": "cd", "n": 2.0}}})
	if err != nil {
		t.Fatal(err)
	}
	if *in.MaxAge != 30 || in.Keys[0].Kid != "ab" || in.ByName["x"].N != 2 {
		t.Errorf("decoded %+v", in)
	}
	_, err = p.Decode(bind.Source{Body: map[string]any{
		"max_age": -1.0, "typed": 5.0, "keys": []any{map[string]any{"kid": " a ", "n": 1.0}, map[string]any{"n": "x"}}, "text": []any{"ok", " "},
	}})
	want := "[body.max_age] max_age must be a non-negative integer; [body.typed] Invalid input: expected string, received number; " +
		"[body.keys.0.kid] Too small: expected string to have >=2 characters; " +
		"[body.keys.1.kid] Invalid input: expected string, received undefined; [body.keys.1.n] Invalid input: expected number, received string; " +
		"[body.text.1] v cannot be blank"
	if err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
	type required struct {
		V maxAge `json:"v"`
	}
	if _, err := bind.MustFor[required]().DecodeValue(map[string]any{}); err == nil || err.Error() != "[v] Invalid input: expected nonoptional, received undefined" {
		t.Errorf("missing value: %v", err)
	}
	schema := p.JSONSchema()
	if got := schema.Properties.Get("max_age"); got == nil || got.Type[0] != "number" {
		t.Errorf("schema of max_age = %+v", got)
	}
}

func TestIssues(t *testing.T) {
	t.Parallel()
	type input struct {
		Kind string `json:"kind" check:"oneof=a b"`
		Keys []struct {
			N string `json:"n"`
		} `json:"keys"`
		Odd map[string]string `json:"odd"`
	}
	_, err := bind.MustFor[input]().Decode(bind.Source{Body: map[string]any{"kind": "c", "keys": []any{map[string]any{}}, "odd": map[string]any{"a-b": 1.0}}})
	e, ok := errors.AsType[*bind.Error](err)
	if !ok || e.In != "body" || len(e.Issues) != 3 {
		t.Fatalf("error = %#v", err)
	}
	kind, n, odd := e.Issues[0], e.Issues[1], e.Issues[2]
	if kind.Code != bind.CodeInvalidValue || !reflect.DeepEqual(kind.Values, []any{"a", "b"}) || kind.Missing() || kind.Path.Field() != "kind" {
		t.Errorf("kind: %+v", kind)
	}
	if !n.Missing() || n.Expected != "string" || n.Path.String() != "keys.0.n" || n.Path.Expr() != "keys[0].n" || n.Path.Field() != "keys" {
		t.Errorf("n: %+v", n)
	}
	if odd.Received != "number" || odd.Path.Expr() != `odd["a-b"]` {
		t.Errorf("odd: %+v %s", odd, odd.Path.Expr())
	}
	if (bind.Path{}).Field() != "" || (bind.Path{1}).Field() != "" {
		t.Error("Field of a path without a name")
	}
}

// Values that Go code put into the body are treated like decoded JSON.
func TestGoValues(t *testing.T) {
	t.Parallel()
	type role string
	type input struct {
		N     float64        `json:"n"`
		I     int            `json:"i"`
		Role  string         `json:"role"`
		List  []string       `json:"list"`
		Map   map[string]int `json:"map"`
		Any   any            `json:"any"`
		At    time.Time      `json:"at"`
		Name  *string        `json:"name"`
		Raw   jsontext.Value `json:"raw"`
		Inner struct {
			A string `json:"a"`
		} `json:"inner"`
	}
	now, name := time.Now(), "x"
	in, err := bind.MustFor[input]().DecodeValue(map[string]any{
		"n": 3, "i": uint8(4), "role": role("admin"), "list": []role{"a"}, "map": map[role]int64{"k": 5}, "any": []int{1}, "at": now, "name": &name,
		"raw": map[string]any{"b": 1.0, "a": nil}, "inner": struct {
			A string `json:"a"`
		}{"y"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if in.N != 3 || in.I != 4 || in.Role != "admin" || in.List[0] != "a" || in.Map["k"] != 5 || !in.At.Equal(now) || *in.Name != "x" || in.Inner.A != "y" {
		t.Errorf("decoded %+v", in)
	}
	if !reflect.DeepEqual(in.Any, []any{1.0}) || string(in.Raw) != `{"a":null,"b":1}` {
		t.Errorf("any = %#v, raw = %s", in.Any, in.Raw)
	}
	for _, v := range []any{make(chan int), map[int]int{1: 1}, opt.Value[string]{}, (*string)(nil)} {
		if _, err := bind.MustFor[object[string]]().DecodeValue(map[string]any{"v": v}); err == nil {
			t.Errorf("%T was read as a string", v)
		}
	}
}

func TestIssueLimit(t *testing.T) {
	t.Parallel()
	list := make([]any, 5000)
	_, err := bind.MustFor[object[[]string]]().DecodeValue(map[string]any{"v": list})
	e, ok := errors.AsType[*bind.Error](err)
	if !ok || len(e.Issues) != 1000 {
		t.Fatalf("%d issues", len(e.Issues))
	}
	// The limit does not make a later choice look valid.
	type input struct {
		V []string `json:"v"`
		W []string `json:"w" check:"single"`
	}
	if in, err := bind.MustFor[input]().DecodeValue(map[string]any{"v": list, "w": 1.0}); err == nil {
		t.Errorf("decoded %+v", in)
	}
}

type BodyWithRule struct {
	Name string `json:"name" check:"nonempty"`
	Nick string `json:"nick" check:"optional"`
}

func (b *BodyWithRule) Validate() error {
	if b.Nick == "" {
		return bind.Invalid("nick is missing", "nick")
	}
	return nil
}

// The input is decoded before anybody asks who sent it, so a body full of unknown
// members must not take more than linear time.
func TestManyUnknownMembers(t *testing.T) {
	t.Parallel()
	type input struct {
		_ struct{} `check:"strict"`
	}
	body := map[string]any{}
	for i := range 150_000 {
		body[strconv.Itoa(i)] = nil
	}
	start := time.Now()
	_, err := bind.MustFor[input]().Decode(bind.Source{Body: body, HasBody: true})
	if err == nil || !strings.HasPrefix(err.Error(), `[body] Unrecognized keys: "0", "1", "10", `) {
		t.Errorf("%.80v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("%d members took %v", len(body), took)
	}
}

// The rule of an embedded body runs with its other checks, also if the input reads
// more than the body.
func TestEmbeddedBodyRule(t *testing.T) {
	t.Parallel()
	type input struct {
		BodyWithRule
		Page int `query:"page" check:"coerce,int"`
	}
	p := bind.MustFor[input]()
	for _, c := range []struct{ name, page, want string }{
		{"", "1", "[body.name] Too small: expected string to have >=1 characters; [body.nick] nick is missing"},
		{"n", "x", "[body.nick] nick is missing"},
	} {
		_, err := p.Decode(bind.Source{Body: map[string]any{"name": c.name}, Query: map[string]any{"page": c.page}})
		if err == nil || err.Error() != c.want {
			t.Errorf("%q: %v, want %s", c.name, err, c.want)
		}
	}
	if _, err := p.Decode(bind.Source{Body: map[string]any{"name": 1.0}}); err == nil || strings.Contains(err.Error(), "nick") {
		t.Errorf("wrong type: %v", err)
	}
	if _, err := p.Decode(bind.Source{Body: map[string]any{"name": "n", "nick": "x"}, Query: map[string]any{"page": "2"}}); err != nil {
		t.Error(err)
	}
}

func TestUnwrap(t *testing.T) {
	t.Parallel()
	type input struct {
		Name *string `json:"name" check:"unwrap,trim,nonempty,max=3"`
		Age  int     `json:"age" check:"optional,unwrap,min=1"`
	}
	p := bind.MustFor[input]()
	in, err := p.DecodeValue(map[string]any{"name": []any{" ab "}, "age": []any{3.0}})
	if err != nil || *in.Name != "ab" || in.Age != 3 {
		t.Fatalf("%+v, %v", in, err)
	}
	for _, c := range []struct {
		name any
		want string
	}{
		{"abcd", "[name] Too big: expected string to have <=3 characters"},
		{[]any{"a", "b"}, "[name] Invalid input: expected string, received array"},
		{[]any{}, "[name] Invalid input: expected string, received array"},
		{[]any{1.0}, "[name] Invalid input: expected string, received number"},
	} {
		if _, err := p.DecodeValue(map[string]any{"name": c.name}); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%v: %v, want %s", c.name, err, c.want)
		}
	}
	if s := p.JSONSchema().Properties.Get("name"); len(s.Type) != 1 || s.Type[0] != "string" {
		t.Errorf("schema %+v", s)
	}
}

func TestExtraMembers(t *testing.T) {
	t.Parallel()
	type named map[string]any
	type base struct {
		A string `json:"a"`
	}
	type input struct {
		base
		roleRef
		Extra named `json:",embed"`
		Query struct {
			B string `json:"b"`
		} `json:",embed"`
	}
	in, err := bind.MustFor[input]().DecodeValue(map[string]any{"a": "1", "b": "2", "roleName": "r", "x": nil, "y": 3.0, "__proto__": map[string]any{"admin": true}})
	if err != nil {
		t.Fatal(err)
	}
	if in.A != "1" || in.Query.B != "2" || in.roleRef.Name.RoleName != "r" || in.roleRef.ID != nil || !reflect.DeepEqual(in.Extra, named{"x": nil, "y": 3.0}) {
		t.Errorf("decoded %+v", in)
	}
	if in, err := bind.MustFor[input]().DecodeValue(map[string]any{"a": "1", "b": "2", "roleName": "r", "__proto__": 1.0}); err != nil || in.Extra != nil {
		t.Errorf("only a prototype decodes to %v, %v", in, err)
	}
	type query struct {
		ClientID string         `query:"client_id"`
		Extra    map[string]any `query:",embed"`
	}
	q, err := bind.MustFor[query]().Decode(bind.Source{Query: map[string]any{"client_id": "c", "custom": "v"}})
	if err != nil || q.ClientID != "c" || q.Extra["custom"] != "v" {
		t.Errorf("query = %+v, %v", q, err)
	}
}

func TestDefaultsAreNotShared(t *testing.T) {
	t.Parallel()
	type input struct {
		Scopes []string          `json:"scopes" default:"[\"openid\"]"`
		Labels map[string]string `json:"labels" default:"{\"a\":\"b\"}"`
		Limit  int               `json:"limit" default:"100"`
		Note   opt.Value[string] `json:"note" default:"null"`
		Image  opt.Value[int]    `json:"image" default:"null"`
	}
	p := bind.MustFor[input]()
	one, err := p.DecodeValue(map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	one.Scopes[0], one.Labels["a"] = "changed", "changed"
	two, err := p.DecodeValue(map[string]any{})
	if err != nil || two.Scopes[0] != "openid" || two.Labels["a"] != "b" || two.Limit != 100 {
		t.Errorf("decoded %+v, %v", two, err)
	}
	if v, _ := two.Note.Get(); v != "null" || !two.Image.IsNull() {
		t.Errorf("note = %q, image is null = %v", v, two.Image.IsNull())
	}
}

type tree struct {
	Name     string  `json:"name" check:"nonempty"`
	Children *[]tree `json:"children"`
	Parent   *tree   `json:"parent"`
}

func TestRecursiveType(t *testing.T) {
	t.Parallel()
	p := bind.MustFor[tree]()
	leaf := map[string]any{"name": ""}
	_, err := p.Decode(bind.Source{Body: map[string]any{"name": "a", "children": []any{map[string]any{"name": "b", "parent": leaf}}}})
	if want := "[body.children.0.parent.name] Too small: expected string to have >=1 characters"; err == nil || err.Error() != want {
		t.Errorf("err = %v, want %s", err, want)
	}
	if got := p.JSONSchema().Properties.Get("parent").Type; !reflect.DeepEqual(got, bind.Types{"object"}) {
		t.Errorf("schema of parent = %v", got)
	}
	if got := bind.SchemaOf(reflect.TypeFor[tree]()).Properties.Get("parent").Type; !reflect.DeepEqual(got, bind.Types{"object", "null"}) {
		t.Errorf("output schema of parent = %v", got)
	}
}

func TestEncode(t *testing.T) {
	t.Parallel()
	limit, sort, name := 5, "asc", "n"
	t.Run("request", func(t *testing.T) {
		t.Parallel()
		p := bind.MustFor[requestInput]()
		in := &requestInput{ID: "42", Limit: &limit, Sort: &sort, Tags: []string{"a"}, Name: "x"}
		src, err := p.Encode(in)
		if err != nil {
			t.Fatal(err)
		}
		if want := map[string]any{"limit": 5.0, "sort": "asc", "tag": []any{"a"}}; !reflect.DeepEqual(src.Query, want) {
			t.Errorf("query = %#v", src.Query)
		}
		out, err := p.Decode(src)
		if err != nil || !reflect.DeepEqual(out, in) {
			t.Errorf("round trip = %+v, %v", out, err)
		}
	})
	t.Run("body", func(t *testing.T) {
		t.Parallel()
		type inner struct {
			At time.Time `json:"at"`
		}
		type input struct {
			signUpInput
			Null   opt.Value[string] `json:"null"`
			Absent opt.Value[string] `json:"absent"`
			Set    opt.Value[int]    `json:"set"`
			Inner  *inner            `json:"inner"`
			Age    maxAge            `json:"age"`
			Skip   string            `json:"skip" check:"optional"`
		}
		p := bind.MustFor[input]()
		in := &input{Null: opt.Null[string](), Set: opt.Of(0), Inner: &inner{time.Now().UTC()}, Age: 3}
		in.Name, in.Email, in.Password, in.Image, in.Extra = "n", "a@b.co", "p", &name, map[string]any{"role": "x"}
		src, err := p.Encode(in)
		if err != nil {
			t.Fatal(err)
		}
		body := src.Body.(map[string]any)
		if _, ok := body["absent"]; ok || body["role"] != "x" || body["null"] != nil || body["age"] != 3.0 {
			t.Errorf("body = %v", body)
		}
		if _, ok := body["skip"]; ok {
			t.Errorf("a zero optional field was encoded: %v", body)
		}
		out, err := p.Decode(src)
		if err != nil || !reflect.DeepEqual(out, in) {
			t.Errorf("round trip = %+v, %v\nwant %+v", out, err, in)
		}
	})
	t.Run("invalid values fail in Decode", func(t *testing.T) {
		t.Parallel()
		p := bind.MustFor[signUpInput]()
		src, err := p.Encode(&signUpInput{Name: "n", Email: "nope", Password: "p"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Decode(src); err == nil || err.Error() != "[body.email] Invalid email address" {
			t.Errorf("err = %v", err)
		}
	})
}

func TestSchemaOf(t *testing.T) {
	t.Parallel()
	type user struct {
		ID        string         `json:"id" doc:"The id"`
		Image     *string        `json:"image"`
		Age       *int           `json:"age,omitzero"`
		CreatedAt time.Time      `json:"createdAt"`
		Roles     []string       `json:"roles"`
		Meta      map[string]any `json:"meta"`
		Hidden    string         `json:"-"`
		Extra     map[string]any `json:",embed"`
		//lint:ignore U1000 the schema must skip it
		private int
	}
	type output struct {
		Token opt.Value[string] `json:"token,omitzero"`
		User  user              `json:"user"`
		Count int               `json:"count"`
		OK    bool
		Raw   jsontext.Value `json:"raw"`
	}
	text, err := jsonx.Marshal(bind.SchemaOf(reflect.TypeFor[*output]().Elem()))
	want := `{"type":"object","properties":{"token":{"type":["string","null"]},` +
		`"user":{"type":"object","properties":{"id":{"type":"string","description":"The id"},"image":{"type":["string","null"]},"age":{"type":"number"},` +
		`"createdAt":{"type":"string","format":"date-time"},"roles":{"type":"array","items":{"type":"string"}},"meta":{"type":"object","additionalProperties":{}}},` +
		`"required":["id","image","createdAt","roles","meta"]},"count":{"type":"number"},"OK":{"type":"boolean"},"raw":{}},"required":["user","count","OK","raw"]}`
	if err != nil || string(text) != want {
		t.Errorf("schema = %s, %v\nwant     %s", text, err, want)
	}
}

func TestConcurrentUse(t *testing.T) {
	t.Parallel()
	p := bind.MustFor[signUpInput]()
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for range 200 {
				_, err := p.Decode(bind.Source{Body: map[string]any{"name": "n", "email": fmt.Sprintf("u%d@example.com", i), "password": "p", "x": 1.0}})
				if err != nil {
					t.Error(err)
				}
				if _, err := p.Decode(bind.Source{Body: map[string]any{"name": 1.0}}); err == nil {
					t.Error("invalid input accepted")
				}
			}
		})
	}
	wg.Wait()
}

func FuzzDecode(f *testing.F) {
	g := loadGolden(f)
	for _, schema := range g.Schemas {
		for i, c := range schema.Cases {
			if i%7 == 5 {
				text, err := jsonx.Marshal(c[0])
				if err != nil {
					f.Fatal(err)
				}
				f.Add(text)
			}
		}
	}
	targets := goldenTargets(f)
	targets["tree"] = plan[tree](f)
	targets["query"] = plan[requestInput](f)
	f.Fuzz(func(t *testing.T, data []byte) {
		input, err := jsonx.Decode(data)
		if err != nil {
			return
		}
		query, _ := input.(map[string]any)
		for name, target := range targets {
			src := bind.Source{Body: input, HasBody: true, Query: query}
			v, err := target.decode(src)
			if err != nil {
				if e, ok := errors.AsType[*bind.Error](err); !ok || len(e.Issues) == 0 || e.Error() == "" {
					t.Fatalf("%s: %s: error %#v", name, data, err)
				}
				continue
			}
			// What was accepted once is accepted again, with the same result.
			encoded, err := target.encode(v)
			if err != nil {
				t.Fatalf("%s: %s: Encode: %v", name, data, err)
			}
			if name == "stringTrimLast" || name == "record" || name == "signUp" || name == "record_intersection" || name == "loose" {
				continue // trimming after a length check, or values with exotic numbers
			}
			again, err := target.decode(encoded)
			if err != nil || !reflect.DeepEqual(again, v) {
				t.Fatalf("%s: %s: %+v becomes %+v, %v", name, data, v, again, err)
			}
		}
	})
}

func BenchmarkDecode(b *testing.B) {
	type input struct {
		Email       string  `json:"email" check:"email"`
		Password    string  `json:"password"`
		CallbackURL *string `json:"callbackURL"`
		RememberMe  *bool   `json:"rememberMe"`
	}
	text := []byte(`{"email":"user@example.com","password":"correct horse battery staple","callbackURL":"/dashboard","rememberMe":true}`)
	tree, err := jsonx.Decode(text)
	if err != nil {
		b.Fatal(err)
	}
	p := bind.MustFor[input]()
	b.Run("tree", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := p.Decode(bind.Source{Body: tree}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("text", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			tree, err := jsonx.Decode(text)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := p.Decode(bind.Source{Body: tree}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("json.Unmarshal", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			var in input
			if err := json.Unmarshal(text, &in); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func ExampleFor() {
	type input struct {
		Email string            `json:"email" check:"email"`
		Image opt.Value[string] `json:"image" check:"url"`
		Role  []string          `json:"role" check:"single" each:"oneof=admin member"`
		Limit *int              `query:"limit" check:"coerce,int,min=1"`
	}
	p, err := bind.For[input]()
	if err != nil {
		panic(err)
	}
	in, err := p.Decode(bind.Source{
		Body:  map[string]any{"email": "user@example.com", "image": nil, "role": "admin"},
		Query: map[string]any{"limit": "10"},
	})
	fmt.Println(in.Email, in.Image.IsNull(), in.Role, *in.Limit, err)
	_, err = p.Decode(bind.Source{Body: map[string]any{"email": "user", "role": []any{"admin", "root"}}})
	fmt.Println(err)
	// Output:
	// user@example.com true [admin] 10 <nil>
	// [body.email] Invalid email address; [body.role] Invalid input
}

func TestRecordOption(t *testing.T) {
	t.Parallel()
	type input struct {
		_     struct{}       `check:"record"`
		Name  *string        `json:"name" check:"coerce"`
		Extra map[string]any `json:",embed"`
	}
	plan := bind.MustFor[input]()
	for received, body := range map[string]any{"array": []any{}, "string": "x", "null": nil} {
		_, err := plan.Decode(bind.Source{Body: body, HasBody: true})
		if want := "[body] Invalid input: expected record, received " + received; err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %s", received, err, want)
		}
	}
	if _, err := plan.Decode(bind.Source{}); err == nil || err.Error() != "[body] Invalid input: expected record, received undefined" {
		t.Errorf("no body: %v", err)
	}
	in, err := plan.Decode(bind.Source{Body: map[string]any{"name": 5.0, "x": nil}})
	if err != nil || *in.Name != "5" || !reflect.DeepEqual(in.Extra, map[string]any{"x": nil}) {
		t.Errorf("decoded %+v, %v", in, err)
	}
}

func TestQueryChoice(t *testing.T) {
	t.Parallel()
	type selection struct {
		_    struct{} `check:"union"`
		ByID *struct {
			_  struct{} `check:"strict"`
			ID string   `json:"id"`
		}
		Current *struct {
			_       struct{} `check:"strict"`
			Current bool     `json:"current" check:"oneof=true"`
		}
	}
	type input struct {
		selection `query:",embed"`
	}
	plan := bind.MustFor[input]()
	if plan.ReadsBody() || plan.JSONSchema() != nil {
		t.Error("the choice was taken from the body")
	}
	if p := plan.Parameters(); len(p) != 2 || p[0].Name != "id" || p[1].Name != "current" || !p[0].Choice {
		t.Errorf("parameters %+v", p)
	}
	in, err := plan.Decode(bind.Source{Query: map[string]any{"id": "x"}})
	if err != nil || in.ByID == nil || in.ByID.ID != "x" || in.Current != nil {
		t.Errorf("decoded %+v, %v", in, err)
	}
	src, err := plan.Encode(in)
	if err != nil || !reflect.DeepEqual(src.Query, map[string]any{"id": "x"}) {
		t.Errorf("encoded %+v, %v", src, err)
	}
	for query, want := range map[string]map[string]any{
		`[query] Invalid input`:             {"current": "true"},
		`[query] Unrecognized key: "extra"`: {"id": "x", "extra": "1"},
	} {
		if _, err := plan.Decode(bind.Source{Query: want}); err == nil || err.Error() != query {
			t.Errorf("%v: %v, want %s", want, err, query)
		}
	}
	if _, err := plan.Decode(bind.Source{}); err == nil || err.Error() != "[query] Invalid input" {
		t.Errorf("no query: %v", err)
	}
}

func TestTypeMessage(t *testing.T) {
	t.Parallel()
	type input struct {
		Provider string `json:"provider" msg.type:"Invalid input"`
	}
	plan := bind.MustFor[input]()
	for _, body := range []map[string]any{{}, {"provider": 1.0}, {"provider": nil}} {
		if _, err := plan.Decode(bind.Source{Body: body}); err == nil || err.Error() != "[body.provider] Invalid input" {
			t.Errorf("%v: %v", body, err)
		}
	}
}

func TestOptional(t *testing.T) {
	t.Parallel()
	type input struct {
		Password string `json:"password"`
		Name     string `json:"name"`
	}
	plan := bind.MustFor[input](bind.Optional("password"))
	in, err := plan.Decode(bind.Source{Body: map[string]any{"name": "Ada"}})
	if err != nil || *in != (input{Name: "Ada"}) {
		t.Errorf("Decode = %+v, %v", in, err)
	}
	if _, err := plan.Decode(bind.Source{Body: map[string]any{"password": nil, "name": "Ada"}}); err == nil {
		t.Error("null was accepted")
	}
	src, err := plan.Encode(&input{Name: "Ada"})
	if err != nil || !reflect.DeepEqual(src.Body, map[string]any{"name": "Ada"}) {
		t.Errorf("Encode = %+v, %v", src.Body, err)
	}
	if got := plan.JSONSchema().Required; !reflect.DeepEqual(got, []string{"name"}) {
		t.Errorf("required members are %v", got)
	}
	if _, err := bind.MustFor[input]().Decode(bind.Source{Body: map[string]any{"name": "Ada"}}); err == nil {
		t.Error("the option leaked into another plan")
	}
	if _, err := bind.For[input](bind.Optional("nickname")); err == nil {
		t.Error("an unknown member was accepted")
	}
}

func TestBodyOrQuery(t *testing.T) {
	t.Parallel()
	type input struct {
		_     struct{}       `check:"optional"`
		State *string        `json:"state" query:"state"`
		Token string         `json:"token" query:"t" check:"optional,max=3"`
		Count opt.Value[int] `json:"count" query:"count" check:"coerce"`
	}
	plan := bind.MustFor[input]()
	str := func(s string) *string { return &s }
	for name, tt := range map[string]struct {
		body  any
		query map[string]any
		want  input
		err   string
	}{
		"nothing":             {},
		"query":               {query: map[string]any{"state": "q", "t": "q", "count": "2"}, want: input{State: str("q"), Token: "q", Count: opt.Of(2)}},
		"body":                {body: map[string]any{"state": "b", "token": "b", "count": 1.0}, want: input{State: str("b"), Token: "b", Count: opt.Of(1)}},
		"both":                {body: map[string]any{"state": "b", "token": "b"}, query: map[string]any{"state": "q", "t": "q", "count": "2"}, want: input{State: str("b"), Token: "b", Count: opt.Of(2)}},
		"empty in the body":   {body: map[string]any{"state": "", "token": ""}, query: map[string]any{"state": "q", "t": "q"}, want: input{State: str(""), Token: "q"}},
		"invalid body":        {body: map[string]any{"token": "long"}, query: map[string]any{"t": "long"}, err: "[body.token] Too big: expected string to have <=3 characters"},
		"invalid query":       {query: map[string]any{"t": "long"}, err: "[query.t] Too big: expected string to have <=3 characters"},
		"invalid, but unused": {body: map[string]any{"state": "b"}, query: map[string]any{"state": []any{"a", "b"}}, err: "[query.state] Invalid input: expected string, received array"},
	} {
		got, err := plan.Decode(bind.Source{Body: tt.body, Query: tt.query})
		if tt.err != "" {
			if err == nil || err.Error() != tt.err {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(*got, tt.want) {
			t.Errorf("%s: %+v, %v", name, got, err)
			continue
		}
		src, err := plan.Encode(got)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if again, err := plan.Decode(src); err != nil || !reflect.DeepEqual(again, got) {
			t.Errorf("%s: %+v became %+v, %v", name, got, again, err)
		}
	}
	if p := plan.Parameters(); len(p) != 3 {
		t.Errorf("%d parameters", len(p))
	}
	for name, err := range map[string]error{
		"required": second(bind.For[struct {
			A string `json:"a" query:"a"`
		}]()),
		"default": second(bind.For[struct {
			A string `json:"a" query:"a" default:"x"`
		}]()),
		"with path": second(bind.For[struct {
			A *string `json:"a" query:"a" path:"a"`
		}]()),
		"with an option": second(bind.For[struct {
			A map[string]any `json:",embed" query:",embed"`
		}]()),
	} {
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func second[T any](_ T, err error) error { return err }

func TestNumber(t *testing.T) {
	t.Parallel()
	type input struct {
		Limit bind.Number `query:"limit" check:"type=string|number,optional"`
	}
	plan := bind.MustFor[input]()
	for v, want := range map[any]bind.Number{"20": 20, 20.0: 20, " 7 ": 7, "x": 0, "": 0, "1e99": 0, "-3": -3, "2.9": 2} {
		in, err := plan.Decode(bind.Source{Query: map[string]any{"limit": v}})
		if err != nil || in.Limit != want {
			t.Errorf("%#v: %+v, %v", v, in, err)
		}
	}
	if in, err := plan.Decode(bind.Source{}); err != nil || in.Limit != 0 {
		t.Errorf("missing: %+v, %v", in, err)
	}
	if _, err := plan.Decode(bind.Source{Query: map[string]any{"limit": []any{"1", "2"}}}); err == nil {
		t.Error("a list is a number")
	}
	src, err := plan.Encode(&input{Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if again, err := plan.Decode(src); err != nil || again.Limit != 5 {
		t.Errorf("round trip: %+v, %v", again, err)
	}
}
