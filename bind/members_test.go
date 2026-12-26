package bind_test

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

func TestMembers(t *testing.T) {
	t.Parallel()
	type data struct {
		Name  *string        `json:"name" check:"nonempty"`
		Extra map[string]any `json:",embed"`
	}
	type input struct {
		Slug  string         `json:"slug"`
		Data  data           `json:"data" check:"optional"`
		Extra map[string]any `json:",embed"`
	}
	text, number, date, anything := reflect.TypeFor[string](), reflect.TypeFor[float64](), reflect.TypeFor[time.Time](), reflect.TypeFor[any]()
	plan := bind.MustFor[input](
		bind.Members("", bind.Member{Name: "region", Type: text}, bind.Member{Name: "seats", Type: number, Nullable: true}, bind.Member{Name: "slug", Type: number}),
		bind.Members("data", bind.Member{Name: "region", Type: text, Optional: true}, bind.Member{Name: "since", Type: date, Nullable: true}, bind.Member{Name: "raw", Type: anything, Optional: true}),
	)
	for _, tt := range []struct {
		body, want string // want is the error or the extra members
	}{
		{`{"slug":"a","region":"eu","unknown":1}`, `map[region:eu] map[]`},
		{`{"slug":"a","region":"eu","seats":null,"data":{"region":"us","unknown":1,"raw":[1]}}`, `map[region:eu seats:<nil>] map[raw:[1] region:us]`},
		{`{"slug":1,"seats":"x"}`, `[body.slug] Invalid input: expected string, received number; [body.region] Invalid input: expected string, received undefined; [body.seats] Invalid input: expected number, received string`},
		{`{"slug":"a","region":null,"data":{"region":null,"since":"2026-01-01"}}`, `[body.data.region] Invalid input: expected string, received null; [body.data.since] Invalid input: expected date, received string; [body.region] Invalid input: expected string, received null`},
	} {
		body, err := jsonx.Decode([]byte(tt.body))
		if err != nil {
			t.Fatal(err)
		}
		in, err := plan.Decode(bind.Source{Body: body})
		got := ""
		if err != nil {
			got = err.Error()
		} else {
			got = fmt.Sprintf("%v %v", in.Extra, in.Data.Extra)
		}
		if got != tt.want {
			t.Errorf("%s\n got %s\nwant %s", tt.body, got, tt.want)
		}
	}
	src, err := plan.Encode(&input{Slug: "a", Extra: map[string]any{"region": "eu"}, Data: data{Extra: map[string]any{"since": time.Unix(0, 0)}}})
	if err != nil {
		t.Fatal(err)
	}
	if in, err := plan.Decode(src); err != nil || in.Extra["region"] != "eu" || in.Data.Extra["since"] != time.Unix(0, 0) {
		t.Errorf("a call from Go: %+v, %v", in, err)
	}
	schema := plan.JSONSchema()
	if !reflect.DeepEqual(schema.Required, []string{"slug", "region"}) || !reflect.DeepEqual(schema.Properties.Get("seats").Type, bind.Types{"number", "null"}) {
		t.Errorf("schema: %+v", schema)
	}
	if _, err := bind.For[input](bind.Members("slug")); err == nil {
		t.Error("members of a string were accepted")
	}
}

func TestSchemaOfRecord(t *testing.T) {
	t.Parallel()
	type input struct {
		_      struct{}       `check:"record"`
		Fields map[string]any `json:",embed"`
	}
	got, err := jsonx.Marshal(bind.MustFor[input]().JSONSchema())
	if want := `{"type":"object","propertyNames":{"type":"string"},"additionalProperties":{}}`; err != nil || string(got) != want {
		t.Errorf("%s, %v", got, err)
	}
}
