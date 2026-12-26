package jsonx

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"math"
	"math/rand/v2"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

func vectors(t testing.TB) [][2]*string {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v [][2]*string
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The vectors hold what JSON.stringify(JSON.parse(text)) returns in Node.
func TestNormalize(t *testing.T) {
	t.Parallel()
	for _, v := range vectors(t) {
		text, want := *v[0], v[1]
		got, err := Normalize([]byte(text))
		_, decodeErr := Decode([]byte(strings.TrimPrefix(text, "\ufeff")))
		switch {
		case want == nil:
			if _, ok := errors.AsType[*SyntaxError](err); !ok {
				t.Errorf("Normalize(%q) = %q, %v; want a syntax error", text, got, err)
			}
			if decodeErr == nil && text != "\ufeff1" {
				t.Errorf("Decode(%q) succeeded", text)
			}
		case err != nil || string(got) != *want:
			t.Errorf("Normalize(%q) = %q, %v; want %q", text, got, err, *want)
		case decodeErr != nil:
			t.Errorf("Decode(%q): %v", text, decodeErr)
		default:
			if again, err := Normalize(got); err != nil || !bytes.Equal(again, got) {
				t.Errorf("Normalize is not stable for %q: %q, %v", got, again, err)
			}
		}
	}
}

func TestMarshal(t *testing.T) {
	t.Parallel()
	type embedded struct {
		Name  string         `json:"name"`
		Extra map[string]any `json:",embed"`
	}
	for _, c := range []struct {
		name string
		in   any
		want string
	}{
		{"time", time.Date(2024, 2, 3, 4, 5, 6, 7_999_999, time.FixedZone("", -3600)), `"2024-02-03T05:05:06.007Z"`},
		{"whole second", new(time.Unix(0, 0)), `"1970-01-01T00:00:00.000Z"`},
		{"nil time", (*time.Time)(nil), `null`},
		{"html and separators", "<a href=\"x\">&\u2028", "\"<a href=\\\"x\\\">&\u2028\""},
		{"control characters", "\x00\x1f\b\f\n\r\t\x7f", `"\u0000\u001f\b\f\n\r\t` + "\x7f\""},
		{"invalid UTF-8", "a\xffb", "\"a\ufffdb\""},
		{"map order", map[string]int{"b": 1, "a": 2, "10": 3, "9": 4}, `{"10":3,"9":4,"a":2,"b":1}`},
		{"nil slice and map", struct {
			A []string          `json:"a"`
			B map[string]string `json:"b"`
			C *[]string         `json:"c"`
		}{}, `{"a":[],"b":{},"c":null}`},
		{"numbers", []any{1.0, 1e21, 1e-7, 0.1, math.Copysign(0, -1), math.NaN(), math.Inf(1), int64(math.MaxInt64)}, `[1,1e+21,1e-7,0.1,0,null,null,9223372036854775807]`},
		{"extra members", embedded{"x", map[string]any{"z": time.Unix(1, 0), "y": nil}}, `{"name":"x","y":null,"z":"1970-01-01T00:00:01.000Z"}`},
		{"optional", struct {
			A opt.Value[time.Time] `json:"a,omitzero"`
			B opt.Value[string]    `json:"b,omitzero"`
			C opt.Value[string]    `json:"c,omitzero"`
		}{A: opt.Of(time.Unix(0, 0)), B: opt.Null[string]()}, `{"a":"1970-01-01T00:00:00.000Z","b":null}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(c.in)
			if err != nil || string(got) != c.want {
				t.Errorf("Marshal = %s, %v; want %s", got, err, c.want)
			}
			var buf bytes.Buffer
			if err := MarshalWrite(&buf, c.in); err != nil || buf.String() != c.want {
				t.Errorf("MarshalWrite = %s, %v; want %s", &buf, err, c.want)
			}
		})
	}
}

func TestUnmarshalAny(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]any{
		`{"a":{"x":1},"a":{"y":2}}`:  map[string]any{"a": map[string]any{"y": 2.0}},
		`[1e999,-1e999,"\ud800",{}]`: []any{math.Inf(1), math.Inf(-1), "\ufffd", map[string]any{}},
		"\ufeff[]":                   []any{},
		"9007199254740993":           9007199254740992.0,
		"null":                       nil,
	} {
		got := any("before")
		if err := Unmarshal([]byte(in), &got); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("Unmarshal(%s) = %#v, %v; want %#v", in, got, err, want)
		}
		if err := UnmarshalRead(strings.NewReader(in), &got); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("UnmarshalRead(%s) = %#v, %v; want %#v", in, got, err, want)
		}
	}
	var typed struct {
		At    time.Time      `json:"at"`
		Any   map[string]any `json:"any"`
		Order *Object        `json:"order"`
	}
	err := Unmarshal([]byte(`{"at":"2024-01-02T03:04:05.678Z","any":{"n":1e999},"order":{"b":1,"a":2,"1":3},"unknown":1}`), &typed)
	if err != nil {
		t.Fatal(err)
	}
	if !typed.At.Equal(time.Date(2024, 1, 2, 3, 4, 5, 678e6, time.UTC)) || typed.Any["n"] != math.Inf(1) {
		t.Errorf("typed = %+v", typed)
	}
	if text, err := Marshal(typed.Order); err != nil || string(text) != `{"1":3,"b":1,"a":2}` {
		t.Errorf("ordered = %s, %v", text, err)
	}
	if err := Unmarshal([]byte(`[]`), new(Object)); err == nil {
		t.Error("an array was read into an Object")
	}
}

func TestDepthLimit(t *testing.T) {
	t.Parallel()
	deep := strings.Repeat("[", maxDepth) + strings.Repeat("]", maxDepth)
	if _, err := Decode([]byte(deep)); err != nil {
		t.Errorf("depth %d: %v", maxDepth, err)
	}
	if _, err := Decode([]byte(strings.Repeat("[", 1<<20))); err == nil {
		t.Error("unbounded nesting accepted")
	}
}

// What one request may bring in, other responses have to be able to carry.
func TestDeepValueCanBeWritten(t *testing.T) {
	t.Parallel()
	v, err := Decode([]byte(strings.Repeat("[", maxDepth) + strings.Repeat("]", maxDepth)))
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		v = map[string]any{"wrapped": []any{v}}
	}
	if _, err := Marshal(v); err != nil {
		t.Error(err)
	}
}

func TestObject(t *testing.T) {
	t.Parallel()
	var o Object
	for i := range 50 {
		o.Set("k"+strconv.Itoa(i), i)
		o.Set(strconv.Itoa(50-i), i)
	}
	o.Set("k3", "changed")
	o.Delete("k4")
	o.Delete("7")
	o.Delete("absent")
	copied := o.Clone()
	copied.Set("only", "copy")
	if v, ok := o.Get("k3"); !ok || v != "changed" {
		t.Errorf("k3 = %v, %v", v, ok)
	}
	if _, ok := o.Get("k4"); ok || o.Len() != 98 || copied.Len() != 99 {
		t.Errorf("after Delete: ok = %v, len = %d, copy = %d", ok, o.Len(), copied.Len())
	}
	var names []string
	for name := range o.All() {
		names = append(names, name)
	}
	if got := strings.Join(names[:8], " ") + " … " + strings.Join(names[48:53], " "); got != "1 2 3 4 5 6 8 9 … 50 k0 k1 k2 k3" {
		t.Errorf("order = %s", got)
	}
	for range o.All() {
		break
	}
}

// TestObjectOrder compares objects of every size around the limit of the linear
// search with the order JavaScript has.
func TestObjectOrder(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewPCG(1, 2))
	for size := range 60 {
		var o Object
		var indexes []int
		var others []string
		want := map[string]int{}
		for i := range size {
			n := random.IntN(40)
			name := strconv.Itoa(n)
			_, known := want[name]
			if random.IntN(2) == 0 {
				name = "k" + name
				if _, known = want[name]; !known {
					others = append(others, name)
				}
			} else if !known {
				indexes = append(indexes, n)
			}
			o.Set(name, i)
			want[name] = i
			if random.IntN(20) == 0 {
				for range o.All() { // reading in between changes nothing
				}
			}
		}
		slices.Sort(indexes)
		var names, got []string
		for _, n := range indexes {
			names = append(names, strconv.Itoa(n))
		}
		names = append(names, others...)
		for name, v := range want {
			if stored, ok := o.Get(name); !ok || stored != v {
				t.Fatalf("size %d: %s is %v, want %d", size, name, stored, v)
			}
		}
		for name, v := range o.All() {
			if got = append(got, name); v != want[name] {
				t.Fatalf("size %d: %s is %v, want %d", size, name, v, want[name])
			}
		}
		if !slices.Equal(got, names) || o.Len() != len(names) {
			t.Fatalf("size %d: order is %v, want %v", size, got, names)
		}
	}
}

// TestManyMembers covers hostile objects, for which each order of the names once
// took time in proportion to the square of their number.
func TestManyMembers(t *testing.T) {
	t.Parallel()
	const n = 200_000
	for name, member := range map[string]func(i int) string{
		"ascending":  strconv.Itoa,
		"descending": func(i int) string { return strconv.Itoa(n - i) },
		"mixed": func(i int) string {
			if i%2 == 0 {
				return "k" + strconv.Itoa(i)
			}
			return strconv.Itoa(n - i)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			text := []byte{'{'}
			for i := range n {
				text = append(strconv.AppendQuote(text, member(i)), ":0,"...)
			}
			text[len(text)-1] = '}'
			begin := time.Now()
			v, err := Parse(text)
			if err != nil {
				t.Fatal(err)
			}
			if o := v.(*Object); o.Len() != n || time.Since(begin) > 20*time.Second {
				t.Errorf("%d members after %s", o.Len(), time.Since(begin))
			}
		})
	}
}

// A signature over compact cookies covers the session members followed by
// expiresAt, serialized the way the JavaScript side serializes them.
func TestSignedPayload(t *testing.T) {
	t.Parallel()
	text := `{"session":{"2":"b","1":"a","user":{"n":1.0,"s":"\u00e9\ud800"}},"expiresAt":1700000000000,"signature":"x"}`
	v, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	session, _ := v.(*Object).Get("session")
	signed := session.(*Object).Clone()
	expires, _ := v.(*Object).Get("expiresAt")
	signed.Set("expiresAt", expires)
	got, err := Stringify(signed)
	if want := `{"1":"a","2":"b","user":{"n":1,"s":"é\ud800"},"expiresAt":1700000000000}`; err != nil || string(got) != want {
		t.Errorf("signed text = %s, %v; want %s", got, err, want)
	}
	// A Go struct ends up in the same form.
	got, err = Stringify([]any{map[string]any{"10": 1, "9": time.Unix(0, 0)}, (*Object)(nil), time.Unix(0, 0), math.NaN()})
	if want := `[{"9":"1970-01-01T00:00:00.000Z","10":1},null,"1970-01-01T00:00:00.000Z",null]`; err != nil || string(got) != want {
		t.Errorf("Stringify = %s, %v; want %s", got, err, want)
	}
	if _, err := Stringify(make(chan int)); err == nil {
		t.Error("a channel was serialized")
	}
}

func FuzzDecode(f *testing.F) {
	for _, v := range vectors(f)[:80] {
		f.Add([]byte(*v[0]))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := Decode(data)
		if err != nil {
			return
		}
		if _, err := Marshal(v); err != nil {
			t.Fatalf("Marshal(Decode(%q)): %v", data, err)
		}
		if len(data) >= 3 && string(data[:3]) == "\ufeff" {
			return
		}
		text, err := Normalize(data)
		if err != nil {
			t.Fatalf("Normalize(%q): %v", data, err)
		}
		if again, err := Normalize(text); err != nil || !bytes.Equal(again, text) {
			t.Fatalf("Normalize is not stable for %q: %q then %q, %v", data, text, again, err)
		}
	})
}

func BenchmarkDecode(b *testing.B) {
	data := []byte(`{"email":"user@example.com","password":"correct horse battery staple","rememberMe":true,"callbackURL":"/dashboard","tags":["a","b"],"n":12.5}`)
	b.Run("jsonx", func(b *testing.B) {
		for b.Loop() {
			if _, err := Decode(data); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("json", func(b *testing.B) {
		for b.Loop() {
			var v any
			if err := json.Unmarshal(data, &v); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkMarshal(b *testing.B) {
	type user struct {
		ID        string    `json:"id"`
		Email     string    `json:"email"`
		Verified  bool      `json:"emailVerified"`
		Image     *string   `json:"image"`
		CreatedAt time.Time `json:"createdAt"`
	}
	v := user{ID: "u1", Email: "user@example.com", CreatedAt: time.Now()}
	for b.Loop() {
		if _, err := Marshal(&v); err != nil {
			b.Fatal(err)
		}
	}
}
