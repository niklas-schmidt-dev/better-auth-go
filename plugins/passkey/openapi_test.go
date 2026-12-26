package passkey_test

import (
	"reflect"
	"slices"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/openapi"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/passkey"
)

func TestOpenAPI(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, passkey.Config{}, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, openapi.New(openapi.Config{})) })
	doc := srv.Client().Get(t, "/open-api/generate-schema").Want(t, 200).Decode[object](t)
	at := func(v any, names ...string) any {
		for _, name := range names {
			m, _ := v.(object)
			v = m[name]
		}
		return v
	}
	parameters := map[string]object{}
	list, _ := at(doc, "paths", "/passkey/generate-register-options", "get", "parameters").([]any)
	for _, p := range list {
		parameters[p.(object)["name"].(string)] = p.(object)
	}
	for _, name := range []string{"authenticatorAttachment", "name", "context"} {
		if p := parameters[name]; p["in"] != "query" || p["required"] == true {
			t.Errorf("parameter %s: %v", name, p)
		}
	}
	if enum := at(parameters["authenticatorAttachment"], "schema", "enum"); !reflect.DeepEqual(enum, []any{"platform", "cross-platform"}) {
		t.Errorf("attachments %v", enum)
	}
	registration := at(doc, "paths", "/passkey/verify-registration", "post")
	required, _ := at(registration, "requestBody", "content", "application/json", "schema", "required").([]any)
	if !slices.Contains(required, any("response")) {
		t.Errorf("required %v", required)
	}
	ref := func(name string) object { return object{"$ref": "#/components/schemas/" + name} }
	want := object{"type": "object", "allOf": []any{
		ref("Passkey"), object{"type": "object", "properties": object{"session": ref("Session"), "user": ref("User")}},
	}}
	if result := at(registration, "responses", "200", "content", "application/json", "schema"); !reflect.DeepEqual(result, want) {
		t.Errorf("result %v", result)
	}
}
