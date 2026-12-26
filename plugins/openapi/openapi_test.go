package openapi_test

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/anonymous"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/openapi"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

type object = map[string]any

func serve(t *testing.T, c openapi.Config, configure ...func(*betterauth.Config)) *betterauthtest.Instance {
	t.Helper()
	configure = append([]func(*betterauth.Config){func(cfg *betterauth.Config) { cfg.Plugins = append(cfg.Plugins, openapi.New(c)) }}, configure...)
	return betterauthtest.Options{DisableTestUser: true}.New(t, configure...)
}

func with(plugins ...betterauth.Plugin) func(*betterauth.Config) {
	return func(c *betterauth.Config) { c.Plugins = append(c.Plugins, plugins...) }
}

// document is a decoded document.
type document struct {
	t    *testing.T
	root object
}

func documentOf(t *testing.T, configure ...func(*betterauth.Config)) document {
	t.Helper()
	return document{t, serve(t, openapi.Config{}, configure...).Client().Get(t, "/open-api/generate-schema").Want(t, 200).Decode[object](t)}
}

// at walks down the members, or fails the test.
func (d document) at(names ...string) any {
	d.t.Helper()
	v := any(d.root)
	for _, name := range names {
		m, _ := v.(object)
		if v = m[name]; v == nil {
			d.t.Fatalf("no %s", strings.Join(names, " > "))
		}
	}
	return v
}

func (d document) model(name string) (properties object, required []any) {
	d.t.Helper()
	m := d.at("components", "schemas", name).(object)
	return m["properties"].(object), m["required"].([]any)
}

func (d document) body(path string) object {
	d.t.Helper()
	return d.at("paths", path, "post", "requestBody", "content", "application/json", "schema").(object)
}

func parse(t *testing.T, text string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (d document) equal(got any, want string) {
	d.t.Helper()
	if !reflect.DeepEqual(got, parse(d.t, want)) {
		b, _ := jsonx.Marshal(got)
		d.t.Errorf("got  %s\nwant %s", b, want)
	}
}

func TestDocument(t *testing.T) {
	t.Parallel()
	d := documentOf(t)
	if d.at("openapi") != "3.1.1" || d.at("info", "title") != "Better Auth" {
		t.Errorf("%v %v", d.at("openapi"), d.at("info"))
	}
	d.equal(d.at("servers"), `[{"url":"http://localhost:3000/api/auth"}]`)
	paths := d.at("paths").(object)
	for _, path := range []string{"/sign-in/email", "/sign-up/email", "/get-session", "/callback/{id}", "/reset-password/{token}", "/update-user"} {
		if paths[path] == nil {
			t.Errorf("%s is missing", path)
		}
	}
	for _, path := range []string{"/open-api/generate-schema", "/reference", "/set-password"} {
		if paths[path] != nil {
			t.Errorf("%s is not hidden", path)
		}
	}

	ids := map[string]bool{}
	for path, item := range paths {
		for method, op := range item.(object) {
			op := op.(object)
			id, _ := op["operationId"].(string)
			if id != "" && ids[id] {
				t.Errorf("%s %s: id %s is used twice", method, path, id)
			}
			ids[id] = true
			if (op["requestBody"] != nil) != (method != "get" && method != "delete") {
				t.Errorf("%s %s: request body %v", method, path, op["requestBody"])
			}
			for _, status := range []string{"400", "401", "403", "404", "429", "500"} {
				if op["responses"].(object)[status] == nil {
					t.Errorf("%s %s: no response %s", method, path, status)
				}
			}
			checkContent(t, method+" "+path, op)
		}
	}
	if d.at("paths", "/get-session", "get", "operationId") != "getSession" || d.at("paths", "/get-session", "post", "operationId") != "getSessionPost" {
		t.Error("ids of an endpoint with two methods")
	}
	d.equal(d.at("paths", "/get-session", "post", "responses", "200", "content", "application/json", "schema", "type"), `["object","null"]`)
	for _, method := range []string{"get", "post"} {
		d.equal(d.at("paths", "/callback/{id}", method, "parameters"), `[
			{"name":"code","in":"query","schema":{"type":"string"}},{"name":"error","in":"query","schema":{"type":"string"}},
			{"name":"device_id","in":"query","schema":{"type":"string"}},{"name":"error_description","in":"query","schema":{"type":"string"}},
			{"name":"state","in":"query","schema":{"type":"string"}},{"name":"user","in":"query","schema":{"type":"string"}},
			{"name":"iss","in":"query","schema":{"type":"string"}},{"name":"id","in":"path","required":true,"schema":{"type":"string"}}]`)
	}

	social := d.at("paths", "/sign-in/social", "post", "responses", "200", "content", "application/json", "schema").(object)
	d.equal(social["required"], `["redirect"]`)
	for _, name := range []string{"token", "user", "url", "redirect"} {
		if social["properties"].(object)[name] == nil {
			t.Errorf("the result of social sign-in has no %s", name)
		}
	}
	token := d.body("/sign-in/social")["properties"].(object)["idToken"].(object)
	d.equal(token["type"], `"object"`)
	d.equal(token["required"], `["token"]`)
	for _, name := range []string{"token", "accessToken", "refreshToken"} {
		if v := token["properties"].(object)[name].(object); v["type"] != "string" || v["nullable"] != nil {
			t.Errorf("%s: %v", name, v)
		}
	}
	if slices.Contains(d.body("/sign-in/social")["required"].([]any), "idToken") {
		t.Error("idToken is required")
	}
	for _, path := range []string{"/sign-in/email", "/sign-up/email"} {
		if v := d.body(path)["properties"].(object)["rememberMe"].(object); v["type"] != "boolean" || v["default"] != nil {
			t.Errorf("%s: rememberMe %v", path, v)
		}
	}
}

// checkContent makes sure that media type objects have no members of other
// objects.
func checkContent(t *testing.T, where string, v any) {
	switch v := v.(type) {
	case object:
		if media, ok := v["content"].(object); ok {
			for name, m := range media {
				for member := range m.(object) {
					if !slices.Contains([]string{"schema", "example", "examples", "encoding"}, member) {
						t.Errorf("%s: %s has the member %s", where, name, member)
					}
				}
			}
		}
		for _, member := range v {
			checkContent(t, where, member)
		}
	case []any:
		for _, item := range v {
			checkContent(t, where, item)
		}
	}
}

func TestModels(t *testing.T) {
	t.Parallel()
	d := documentOf(t, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{
			{Name: "role", Kind: db.KindString, Default: func() any { return "user" }, DefaultConst: true},
			{Name: "preferences", Kind: db.KindString, Nullable: true},
			{Name: "tags", Kind: db.KindStrings, Nullable: true},
			{Name: "scores", Kind: db.KindInts},
			{Name: "nickname", Kind: db.KindString},
			{Name: "note", Kind: db.KindString, Optional: true},
			{Name: "metadata", Kind: db.KindJSON, Nullable: true},
			{Name: "plan", Kind: db.KindString, Nullable: true, Enum: []string{"free", "pro"}},
			{Name: "secret", Kind: db.KindString, Hidden: true, Optional: true},
			{Name: "since", Kind: db.KindTime, Nullable: true, ReadOnly: true},
			{Name: "seen", Kind: db.KindTime, Default: func() any { return time.Now() }},
		}
	})
	user, required := d.model("User")
	for name, want := range map[string]string{
		"id": `{"type":"string","readOnly":true}`, "emailVerified": `{"type":"boolean","default":false,"readOnly":true}`,
		"role": `{"type":"string","default":"user"}`, "preferences": `{"type":"string"}`, "tags": `{"type":"array","items":{"type":"string"}}`,
		"scores": `{"type":"array","items":{"type":"number"}}`, "plan": `{"type":"string","enum":["free","pro"]}`, "metadata": `{}`,
		"since": `{"type":"string","format":"date-time","readOnly":true}`, "createdAt": `{"type":"string","format":"date-time"}`,
		"updatedAt": `{"type":"string","format":"date-time"}`, "seen": `{"type":"string","format":"date-time"}`,
	} {
		d.equal(user[name], want)
	}
	for name, want := range map[string]bool{"id": true, "emailVerified": true, "role": true, "scores": true, "preferences": false, "tags": false, "secret": false} {
		if slices.Contains(required, any(name)) != want {
			t.Errorf("%s: required is not %t", name, want)
		}
	}
	session, required := d.model("Session")
	d.equal(session["id"], `{"type":"string","readOnly":true}`)
	d.equal(session["createdAt"], `{"type":"string","format":"date-time"}`)
	if !slices.Contains(required, any("id")) {
		t.Error("the id of a session is not required")
	}

	// Sign-up and update-user take values for these columns.
	for _, path := range []string{"/sign-up/email", "/update-user"} {
		body := d.body(path)
		properties := body["properties"].(object)
		for name, want := range map[string]string{
			"role": `{"type":"string","default":"user"}`, "preferences": `{"type":"string"}`, "metadata": `{}`, "scores": `{"type":"array","items":{"type":"number"}}`,
			"plan": `{"type":"string","enum":["free","pro"]}`, "secret": `{"type":"string"}`,
		} {
			d.equal(properties[name], want)
		}
		if properties["since"] != nil {
			t.Errorf("%s: a read-only column is input", path)
		}
		required, _ := body["required"].([]any)
		for name, want := range map[string]bool{"nickname": path == "/sign-up/email", "role": false, "preferences": false, "note": false, "email": path == "/sign-up/email"} {
			if slices.Contains(required, any(name)) != want {
				t.Errorf("%s: %s: required is not %t", path, name, want)
			}
		}
	}
}

func TestSecondaryStorage(t *testing.T) {
	t.Parallel()
	d := documentOf(t, func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() })
	d.model("Session") // which responses refer to
	if d.at("components", "schemas").(object)["Verification"] != nil {
		t.Error("a table that does not exist")
	}
}

func TestDisabledPaths(t *testing.T) {
	t.Parallel()
	d := documentOf(t, func(c *betterauth.Config) { c.DisabledPaths = []string{"/ok", "/callback/{id}"} })
	for _, path := range []string{"/ok", "/callback/{id}"} {
		if d.at("paths").(object)[path] != nil {
			t.Errorf("%s is not left out", path)
		}
	}
}

func TestPlugins(t *testing.T) {
	t.Parallel()
	d := documentOf(t, with(
		username.New(username.Config{}), anonymous.New(anonymous.Config{}),
		emailotp.New(emailotp.Config{Send: func(context.Context, emailotp.Mail) error { return nil }}),
		phonenumber.New(phonenumber.Config{Send: func(context.Context, phonenumber.Message) error { return nil }}),
	))
	for _, path := range []string{"/sign-up/email", "/update-user"} {
		properties := d.body(path)["properties"].(object)
		d.equal(properties["username"], `{"type":"string"}`)
		d.equal(properties["displayUsername"], `{"type":"string"}`)
	}
	d.equal(d.body("/sign-up/email")["required"], `["name","email","password"]`)
	for _, path := range []string{
		"/email-otp/send-verification-otp", "/email-otp/check-verification-otp", "/email-otp/verify-email", "/sign-in/email-otp",
		"/email-otp/request-password-reset", "/forget-password/email-otp", "/email-otp/reset-password", "/email-otp/request-email-change",
		"/email-otp/change-email", "/phone-number/send-otp", "/sign-in/phone-number", "/phone-number/request-password-reset", "/phone-number/reset-password",
	} {
		if d.body(path)["type"] != "object" {
			t.Errorf("%s: %v", path, d.body(path))
		}
	}
	otp := d.body("/sign-in/email-otp")
	d.equal(otp["required"], `["email","otp"]`)
	d.equal(otp["additionalProperties"], `{}`)
	d.equal(d.body("/phone-number/verify")["required"], `["phoneNumber","code"]`)
	d.equal(d.at("paths", "/sign-in/anonymous", "post", "tags"), `["Anonymous"]`)
	d.equal(d.at("paths", "/sign-in/email-otp", "post", "tags"), `["Email-otp"]`)
	d.equal(d.at("paths", "/delete-anonymous-user", "post", "responses", "400", "content", "application/json", "schema", "required"), `["message"]`)
}

// shop is a plugin that Better Auth does not have.
type shop struct{ endpoints []betterauth.AnyEndpoint }

func (*shop) ID() string { return "shop" }
func (s *shop) Register(reg *betterauth.Registry) error {
	reg.Endpoint(s.endpoints...)
	return nil
}

type itemInput struct {
	ID     string `path:"id"`
	Direct string `query:"direct" check:"min=3"`
	Maybe  string `query:"maybe" check:"min=4,optional"`
	Filled string `query:"filled" check:"min=5" default:"abcde"`
	Bound  string `query:"bound" check:"min=6,max=12"`
}

type item struct {
	Name  string  `json:"name" doc:"The name of the item"`
	Price float64 `json:"price"`
	Note  *string `json:"note"`
}

type optionalInput struct {
	_        struct{} `check:"optional"`
	Remember bool     `json:"remember" check:"optional"`
}

type roleInput struct {
	OrganizationID string `json:"organizationId" check:"optional"`
	RoleRef
}

type RoleRef struct {
	_    struct{} `check:"union"`
	Name *struct {
		RoleName string `json:"roleName"`
	}
	ID *struct {
		RoleID string `json:"roleId"`
	}
}

type fieldsInput struct {
	Known  string          `json:"knownField"`
	Fields map[string]bool `json:",embed" check:"record"`
}

func endpoint[In, Out any](name, method, path string, doc betterauth.Doc) betterauth.AnyEndpoint {
	return betterauth.NewEndpoint(betterauth.Spec{Name: name, Methods: []string{method}, Path: path, Doc: doc}, func(context.Context, *betterauth.Request, *In) (out Out, err error) { return out, nil })
}

func TestOwnEndpoints(t *testing.T) {
	t.Parallel()
	d := documentOf(t, with(&shop{[]betterauth.AnyEndpoint{
		endpoint[itemInput, []item]("getItem", http.MethodGet, "/shop/{id}/item", betterauth.Doc{Description: "Get an item", Errors: map[int]string{404: "No such item", 410: "Sold out"}}),
		endpoint[optionalInput, betterauth.None]("touch", http.MethodPost, "/shop/touch", betterauth.Doc{OperationID: "touchItem"}),
		endpoint[roleInput, betterauth.SuccessResult]("chooseRole", http.MethodPatch, "/shop/role", betterauth.Doc{}),
		endpoint[fieldsInput, betterauth.SuccessResult]("updateFields", http.MethodPut, "/shop/fields", betterauth.Doc{}),
		endpoint[betterauth.None, betterauth.SuccessResult]("secretDoor", http.MethodPost, "/shop/secret", betterauth.Doc{Hidden: true}),
		// The same name as an endpoint of the organization plugin.
		endpoint[betterauth.None, betterauth.SuccessResult]("createTeam", http.MethodPost, "/shop/team", betterauth.Doc{}),
	}}))
	op := func(path, method string) object { return d.at("paths", path, method).(object) }

	get := op("/shop/{id}/item", "get")
	d.equal(get["tags"], `["Shop"]`)
	d.equal(get["operationId"], `"getItem"`)
	d.equal(get["description"], `"Get an item"`)
	d.equal(get["parameters"], `[
		{"name":"direct","in":"query","schema":{"type":"string","minLength":3}}, {"name":"maybe","in":"query","schema":{"type":"string","minLength":4}},
		{"name":"filled","in":"query","schema":{"type":"string","minLength":5}}, {"name":"bound","in":"query","schema":{"type":"string","minLength":6,"maxLength":12}},
		{"name":"id","in":"path","required":true,"schema":{"type":"string"}}]`)
	d.equal(d.at("paths", "/shop/{id}/item", "get", "responses", "200"), `{"description":"Success","content":{"application/json":{"schema":{"type":"array","items":{
		"type":"object","properties":{"name":{"type":"string","description":"The name of the item"},"price":{"type":"number"},"note":{"type":["string","null"]}},"required":["name","price","note"]}}}}}`)
	d.equal(d.at("paths", "/shop/{id}/item", "get", "responses", "410", "description"), `"Sold out"`)
	d.equal(d.at("paths", "/shop/{id}/item", "get", "responses", "404", "description"), `"No such item"`)
	d.equal(d.at("paths", "/shop/{id}/item", "get", "responses", "429", "description"), `"Too Many Requests. You have exceeded the rate limit. Try again later."`)

	touch := op("/shop/touch", "post")
	d.equal(touch["operationId"], `"touchItem"`)
	d.equal(touch["requestBody"], `{"required":false,"content":{"application/json":{"schema":{"type":"object","properties":{"remember":{"type":"boolean"}}}}}}`)
	d.equal(d.at("paths", "/shop/touch", "post", "responses", "200"), `{"description":"Success"}`)

	d.equal(op("/shop/role", "patch")["requestBody"], `{"required":true,"content":{"application/json":{"schema":{"allOf":[
		{"type":"object","properties":{"organizationId":{"type":"string"}}},
		{"anyOf":[{"type":"object","properties":{"roleName":{"type":"string"}},"required":["roleName"]},{"type":"object","properties":{"roleId":{"type":"string"}},"required":["roleId"]}]}]}}}}`)
	d.equal(op("/shop/fields", "put")["requestBody"], `{"required":true,"content":{"application/json":{"schema":{
		"type":"object","properties":{"knownField":{"type":"string"}},"required":["knownField"],"propertyNames":{"type":"string"},"additionalProperties":{"type":"boolean"}}}}}`)
	if d.at("paths").(object)["/shop/secret"] != nil {
		t.Error("a hidden endpoint is in the document")
	}
	d.equal(op("/shop/team", "post")["responses"].(object)["200"], `{"description":"Success","content":{"application/json":{"schema":{"type":"object","properties":{"success":{"type":"boolean"}},"required":["success"]}}}}`)
	if op("/shop/team", "post")["requestBody"] != nil {
		t.Error("a body the endpoint does not take")
	}
}

func TestReference(t *testing.T) {
	t.Parallel()
	srv := serve(t, openapi.Config{Theme: openapi.ThemeMoon, Nonce: `a"b`}, with(&shop{[]betterauth.AnyEndpoint{
		endpoint[betterauth.None, betterauth.SuccessResult]("tricky", http.MethodPost, "/tricky", betterauth.Doc{Description: "</script><script>alert(1)</script>"}),
	}}))
	r := srv.Client().Open(t, "/reference").Want(t, 200)
	html := string(r.Body)
	if r.Header.Get("Content-Type") != "text/html" || !strings.Contains(html, `theme: "moon"`) || strings.Count(html, `nonce="a&#34;b"`) != 2 || !strings.Contains(html, "cdn.jsdelivr.net/npm/@scalar/api-reference") {
		t.Errorf("%v %s", r.Header, html[:min(2000, len(html))])
	}
	if strings.Contains(html, "alert(1)</script>") {
		t.Error("a description can end the script")
	}
	_, data, _ := strings.Cut(html, `type="application/json">`)
	data, _, _ = strings.Cut(data, "</script>")
	want := srv.Client().Get(t, "/open-api/generate-schema").Want(t, 200).Decode[object](t)
	if got := parse(t, data); !reflect.DeepEqual(got, any(want)) {
		t.Error("the page shows another document")
	}

	srv = serve(t, openapi.Config{Path: "/docs"})
	srv.Client().Open(t, "/docs").Want(t, 200)
	srv.Client().Open(t, "/reference").Want(t, 404)
	srv = serve(t, openapi.Config{DisableReference: true})
	srv.Client().Open(t, "/reference").Want(t, 404)
	srv.Client().Get(t, "/open-api/generate-schema").Want(t, 200)
}

func TestDocumentFromGo(t *testing.T) {
	t.Parallel()
	p := openapi.New(openapi.Config{})
	betterauthtest.New(t, with(p))
	d, err := p.Document("https://api.example.com/auth")
	if err != nil || d.Servers[0].URL != "https://api.example.com/auth" || d.Paths["/ok"]["get"] == nil {
		t.Errorf("%+v, %v", d, err)
	}
	if other, err := p.API.GenerateSchema.Call(t.Context(), betterauth.None{}); err != nil || other.Servers[0].URL != betterauthtest.BaseURL+"/api/auth" {
		t.Errorf("%+v, %v", other, err)
	}
}
