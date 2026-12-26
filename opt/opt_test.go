package opt_test

import (
	"encoding/json/v2"
	"fmt"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

type patch struct {
	Name  opt.Value[string]   `json:"name,omitzero"`
	Count opt.Value[int]      `json:"count,omitzero"`
	Tags  opt.Value[[]string] `json:"tags,omitzero"`
}

func TestJSON(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		text string
		want patch
	}{
		{`{}`, patch{}},
		{`{"name":null}`, patch{Name: opt.Null[string]()}},
		{`{"name":""}`, patch{Name: opt.Of("")}},
		{`{"name":"a","count":0,"tags":["x"]}`, patch{Name: opt.Of("a"), Count: opt.Of(0), Tags: opt.Of([]string{"x"})}},
	} {
		var got patch
		if err := json.Unmarshal([]byte(c.text), &got); err != nil {
			t.Fatalf("Unmarshal(%s): %v", c.text, err)
		}
		if fmt.Sprintf("%#v", got) != fmt.Sprintf("%#v", c.want) {
			t.Errorf("Unmarshal(%s) = %#v, want %#v", c.text, got, c.want)
		}
		text, err := json.Marshal(got)
		if err != nil || string(text) != c.text {
			t.Errorf("Marshal = %s, %v; want %s", text, err, c.text)
		}
	}
	got := patch{Name: opt.Of("kept")}
	if err := json.Unmarshal([]byte(`{"name":1}`), &got); err == nil {
		t.Error("a number was read into a string")
	}
	if text, err := json.Marshal(opt.Value[string]{}); err != nil || string(text) != "null" {
		t.Errorf("absent without omitzero = %s, %v", text, err)
	}
}

func TestAccessors(t *testing.T) {
	t.Parallel()
	s := "v"
	for _, c := range []struct {
		name          string
		value         opt.Value[string]
		present, null bool
		any           any
	}{
		{"absent", opt.Value[string]{}, false, false, nil},
		{"null", opt.Null[string](), true, true, nil},
		{"set", opt.Of("v"), true, false, "v"},
		{"nil pointer", opt.FromPtr[string](nil), true, true, nil},
		{"pointer", opt.FromPtr(&s), true, false, "v"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v, ok := c.value.Get()
			if ok != (c.any != nil) || ok && v != "v" {
				t.Errorf("Get = %q, %v", v, ok)
			}
			if c.value.Present() != c.present || c.value.IsNull() != c.null || c.value.IsZero() == c.present {
				t.Errorf("Present = %v, IsNull = %v, IsZero = %v", c.value.Present(), c.value.IsNull(), c.value.IsZero())
			}
			if got := c.value.Any(); got != c.any {
				t.Errorf("Any = %v, want %v", got, c.any)
			}
			if got := c.value.Or("default"); ok && got != "v" || !ok && got != "default" {
				t.Errorf("Or = %q", got)
			}
			if p := c.value.Ptr(); (p != nil) != ok || ok && *p != "v" {
				t.Errorf("Ptr = %v", p)
			}
		})
	}
}

func TestReflectionHooks(t *testing.T) {
	t.Parallel()
	var v opt.Value[int]
	*v.Alloc().(*int) = 7
	if got, ok := v.Get(); !ok || got != 7 {
		t.Errorf("after Alloc: %d, %v", got, ok)
	}
	v.SetNull()
	if _, ok := v.Get(); ok || !v.IsNull() {
		t.Error("SetNull left a value")
	}
}

func ExampleValue() {
	var in struct {
		Image opt.Value[string] `json:"image,omitzero"`
		Name  opt.Value[string] `json:"name,omitzero"`
	}
	_ = json.Unmarshal([]byte(`{"image":null}`), &in)
	fmt.Println("remove the image:", in.Image.IsNull())
	fmt.Println("touch the name:", in.Name.Present())
	// Output:
	// remove the image: true
	// touch the name: false
}
