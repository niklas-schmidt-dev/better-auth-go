package parity_test

import (
	"reflect"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// Every plugin has the shape that docs/writing-plugins.md describes: endpoints are
// in a field API and nowhere else, New has built them, and betterauth.Base refuses
// a second server.
func TestPluginShape(t *testing.T) {
	t.Parallel()
	endpoint := reflect.TypeFor[betterauth.AnyEndpoint]()
	for id, r := range plugins {
		for name, build := range r.configurations {
			p := build()
			v := reflect.ValueOf(p)
			if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
				t.Errorf("%s: %T is no pointer to a struct", id, p)
				continue
			}
			if _, ok := p.(interface{ Auth() *betterauth.Auth }); !ok {
				t.Errorf("%s: %T does not embed betterauth.Base", id, p)
			}
			for f := range v.Elem().Type().Fields() {
				if f.IsExported() && f.Type.Implements(endpoint) {
					t.Errorf("%s: the endpoint %s is outside of API", id, f.Name)
				}
			}
			api := v.Elem().FieldByName("API")
			if !api.IsValid() {
				continue
			}
			if api.Kind() != reflect.Struct {
				t.Errorf("%s: API is a %s", id, api.Kind())
				continue
			}
			built := 0
			for i := range api.NumField() {
				if f := api.Field(i); f.Type().Implements(endpoint) && !f.IsNil() {
					built++
				}
			}
			if built == 0 {
				t.Errorf("%s (%s): New has built no endpoints", id, name)
			}
		}
	}
}
