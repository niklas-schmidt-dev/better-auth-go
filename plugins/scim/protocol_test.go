package scim_test

import (
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/openapi"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

func TestDiscovery(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	public := f.as("")
	get := func(t *testing.T, path string) object {
		res := public.send(t, "GET", path, nil).Want(t, 200)
		if got := res.Header.Get("Content-Type"); got != "application/scim+json" {
			t.Errorf("Content-Type is %q", got)
		}
		return res.Decode[object](t)
	}

	t.Run("config", func(t *testing.T) {
		t.Parallel()
		got := get(t, "/ServiceProviderConfig")
		want := object{
			"schemas": list{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
			"patch":   object{"supported": true},
			"bulk":    object{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
			"filter":  object{"supported": true, "maxResults": 100}, "changePassword": object{"supported": false},
			"sort": object{"supported": false}, "etag": object{"supported": false},
			"authenticationSchemes": list{object{
				"name": "OAuth Bearer Token", "description": "Authentication using a bearer token in the Authorization header.",
				"specUri": "https://www.rfc-editor.org/info/rfc6750", "type": "oauthbearertoken", "primary": true,
			}},
			"meta": object{"resourceType": "ServiceProviderConfig", "location": f.BaseURL + "/scim/v2/ServiceProviderConfig"},
		}
		if !equal(got, want) {
			t.Errorf("got  %v\nwant %v", got, want)
		}
	})
	t.Run("lists", func(t *testing.T) {
		t.Parallel()
		ids := func(path string) (ids []string) {
			got := get(t, path)
			resources := got["Resources"].(list)
			for _, r := range resources {
				ids = append(ids, r.(object)["id"].(string))
				if location := r.(object)["meta"].(object)["location"].(string); !strings.HasPrefix(location, f.BaseURL+"/scim/v2"+path+"/") {
					t.Errorf("location %s", location)
				}
			}
			if n := float64(len(resources)); got["totalResults"] != n || got["itemsPerPage"] != n || got["startIndex"] != 1.0 ||
				!equal(got["schemas"], list{"urn:ietf:params:scim:api:messages:2.0:ListResponse"}) {
				t.Errorf("%s: %v", path, got)
			}
			return ids
		}
		if got := ids("/Schemas"); !slices.Equal(got, []string{scim.UserSchema, scim.EnterpriseSchema, scim.GroupSchema}) {
			t.Errorf("schemas %v", got)
		}
		if got := ids("/ResourceTypes"); !slices.Equal(got, []string{"User", "Group"}) {
			t.Errorf("resource types %v", got)
		}
		user := get(t, "/ResourceTypes/User")
		if !equal(user["schemaExtensions"], list{object{"schema": scim.EnterpriseSchema, "required": false}}) || user["endpoint"] != "/Users" {
			t.Errorf("User is %v", user)
		}
		if _, ok := get(t, "/ResourceTypes/Group")["schemaExtensions"]; ok {
			t.Error("Group has extensions")
		}
	})
	t.Run("unknown", func(t *testing.T) {
		t.Parallel()
		wantError(t, public.send(t, "GET", "/Schemas/urn:nope", nil), 404, "", "Schema not found")
		wantError(t, public.send(t, "GET", "/ResourceTypes/Nope", nil), 404, "", "Resource type not found")
	})

	// attributes returns "name type required mutability" of a schema by path.
	attributes := func(t *testing.T, schema string) map[string]string {
		out := map[string]string{}
		var walk func(prefix string, v any)
		walk = func(prefix string, v any) {
			items, _ := v.(list)
			for _, item := range items {
				a := item.(object)
				path := prefix + a["name"].(string)
				out[path] = a["type"].(string) + " " + a["mutability"].(string)
				if a["required"] == true {
					out[path] += " required"
				}
				if a["multiValued"] == true {
					out[path] += " list"
				}
				walk(path+".", a["subAttributes"])
			}
		}
		walk("", get(t, "/Schemas/"+schema)["attributes"])
		return out
	}
	t.Run("user schema", func(t *testing.T) {
		t.Parallel()
		got := attributes(t, scim.UserSchema)
		for path, want := range map[string]string{
			"userName": "string readWrite required", "active": "boolean readWrite", "name": "complex readWrite", "name.givenName": "string readWrite",
			"emails": "complex readWrite list", "emails.value": "string readWrite required", "emails.primary": "boolean readWrite", "roles.display": "string readWrite",
			"addresses.streetAddress": "string readWrite", "timezone": "string readWrite", "entitlements.type": "string readWrite",
		} {
			if got[path] != want {
				t.Errorf("%s is %q, want %q", path, got[path], want)
			}
		}
		for _, absent := range []string{"password", "groups", "nickName", "photos", "ims", "x509Certificates", "profileUrl", "externalId", "id"} {
			if a, ok := got[absent]; ok {
				t.Errorf("%s is advertised as %s", absent, a)
			}
		}
	})
	t.Run("enterprise schema", func(t *testing.T) {
		t.Parallel()
		got := attributes(t, scim.EnterpriseSchema)
		if len(got) != 9 || got["manager.displayName"] != "string readOnly" || got["manager.$ref"] != "reference readWrite" || got["department"] != "string readWrite" {
			t.Errorf("got %v", got)
		}
	})
	t.Run("group schema", func(t *testing.T) {
		t.Parallel()
		got := attributes(t, scim.GroupSchema)
		if got["displayName"] != "string readWrite required" || got["members.value"] != "string immutable required" || got["members.display"] != "string readOnly" {
			t.Errorf("got %v", got)
		}
	})
	// Whatever discovery advertises as writable can be stored and searched for.
	t.Run("one contract", func(t *testing.T) {
		t.Parallel()
		values := map[string]any{"string": "x", "boolean": true, "reference": "../x"}
		for _, schema := range []string{scim.UserSchema, scim.EnterpriseSchema} {
			for path, kind := range attributes(t, schema) {
				name, _, nested := strings.Cut(path, ".")
				if nested || strings.HasPrefix(kind, "complex") || name == "userName" || name == "active" {
					continue
				}
				body, key := person("contract-"+name+"@example.com", object{"schemas": list{scim.UserSchema, scim.EnterpriseSchema}}), name
				if schema == scim.EnterpriseSchema {
					body[schema] = object{name: values["string"]}
					key = schema
				} else {
					body[name] = values["string"]
				}
				got := f.get(t, "/Users/"+f.create(t, "/Users", body))
				if !equal(got[key], body[key]) {
					t.Errorf("%s was stored as %v", path, got[key])
				}
			}
		}
	})
}

func TestMediaTypes(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	send := func(t *testing.T, method, path, contentType, body string) *betterauthtest.Reply {
		return f.client.Do(t, method, "/scim/v2"+path, betterauthtest.Raw{ContentType: contentType, Data: body}, betterauthtest.WithHeader("Authorization", "Bearer "+token))
	}
	const unsupported = "SCIM requests must use application/scim+json or application/json"
	const broken = "SCIM request body must contain valid JSON"
	for name, c := range map[string]struct{ method, path, contentType, body, typ, detail string }{
		"text":         {"POST", "/Users", "text/plain", "{}", "", unsupported},
		"no type":      {"POST", "/Users", "", "{}", "", unsupported},
		"unknown path": {"PUT", "/Nope", "text/plain", "{}", "", unsupported},
		"malformed":    {"POST", "/Users", "application/scim+json", "{", "invalidSyntax", broken},
		"empty":        {"PATCH", "/Users/x", "application/json", "", "invalidSyntax", broken},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			status := 415
			if c.typ != "" {
				status = 400
			}
			wantError(t, send(t, c.method, c.path, c.contentType, c.body), status, c.typ, c.detail)
		})
	}
	t.Run("json", func(t *testing.T) {
		t.Parallel()
		res := send(t, "POST", "/Users", "Application/JSON; charset=utf-8", `{"schemas":["`+scim.UserSchema+`"],"userName":"json@example.com"}`)
		if res.Want(t, 201).Header.Get("Content-Type") != "application/scim+json" {
			t.Error("the response has another type")
		}
	})
	t.Run("too large", func(t *testing.T) {
		t.Parallel()
		f := start(t, scim.Config{}, func(c *betterauth.Config) { c.Advanced.MaxBodyBytes = 1000 })
		wantError(t, f.send(t, "POST", "/Users", person("a@example.com", object{"title": strings.Repeat("x", 1000)})), 413, "", "SCIM request body is too large")
	})
	t.Run("no limit", func(t *testing.T) {
		t.Parallel()
		f := start(t, scim.Config{}, func(c *betterauth.Config) { c.Advanced.MaxBodyBytes = -1 })
		f.create(t, "/Users", person("a@example.com", object{"title": strings.Repeat("x", 1000)}))
	})
	t.Run("other paths", func(t *testing.T) {
		t.Parallel()
		res := f.client.Post(t, "/sign-in/email", object{"email": "x@example.com", "password": "12345678"})
		if res.Header.Get("Content-Type") != "application/json" || res.Code() != "INVALID_EMAIL_OR_PASSWORD" {
			t.Errorf("got %d %s", res.Status, res.Body)
		}
	})
}

func TestErrors(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	f.create(t, "/Users", person("ada@example.com"))
	id := f.create(t, "/Users", person("typed@example.com", object{"phoneNumbers": list{object{"value": "1", "type": "work"}}}))

	const twoPhones = "[body.phoneNumbers] phoneNumbers cannot contain duplicate defined types"
	user := func(members ...object) object { return person("new@example.com", members...) }
	for name, c := range map[string]struct {
		method, path string
		body         object
		status       int
		typ, detail  string
	}{
		"same name":      {"POST", "/Users", person("ADA@example.com"), 409, "uniqueness", "SCIM User userName already exists"},
		"too long":       {"POST", "/Users", user(object{"title": strings.Repeat("x", 1025)}), 400, "invalidValue", "[body.title] Too big: expected string to have <=1024 characters"},
		"duplicate type": {"POST", "/Users", user(object{"emails": list{object{"value": "a@example.com", "type": "work"}, object{"value": "b@example.com", "type": "Work"}}}), 400, "invalidValue", "[body.emails] emails cannot contain duplicate defined types"},
		"duplicate type by PUT": {
			"PUT", "/Users/" + id, person("typed@example.com", object{"phoneNumbers": list{object{"value": "1", "type": "a"}, object{"value": "2", "type": "A"}}}), 400, "invalidValue", twoPhones,
		},
		"no schema":              {"POST", "/Users", user(object{"schemas": list{}}), 400, "invalidValue", "[body.schemas] Too small: expected array to have >=1 items; [body.schemas] schemas must contain " + scim.UserSchema},
		"unknown schema":         {"POST", "/Users", user(object{"schemas": list{scim.UserSchema, "urn:x"}}), 400, "invalidValue", "[body.schemas] Unsupported SCIM User schema urn:x"},
		"undeclared extension":   {"POST", "/Users", user(object{scim.EnterpriseSchema: object{"department": "x"}}), 400, "invalidValue", "[body.schemas] The Enterprise User extension requires " + scim.EnterpriseSchema + " in schemas"},
		"schema twice":           {"POST", "/Users", user(object{"schemas": list{scim.UserSchema, scim.UserSchema}}), 400, "invalidValue", strings.Join(slices.Repeat([]string{"[body.schemas] SCIM User schema " + scim.UserSchema + " must not be duplicated"}, 2), "; ")},
		"unknown group schema":   {"POST", "/Groups", with(team("x"), object{"schemas": list{scim.GroupSchema, "urn:x"}}), 400, "invalidValue", "[body.schemas] schemas must contain only the core SCIM Group schema"},
		"enterprise on a group":  {"POST", "/Groups", with(team("x"), object{"schemas": list{scim.GroupSchema, scim.EnterpriseSchema}}), 400, "invalidValue", "[body.schemas] schemas must contain only the core SCIM Group schema"},
		"address without a type": {"POST", "/Users", user(object{"addresses": list{object{"type": "work", "primary": true}}}), 400, "invalidValue", "[body.addresses.0] addresses must contain at least one address value"},
		"name is no address":     {"POST", "/Users", person("ada"), 400, "invalidValue", "[body.emails] emails must contain an email when userName is not an email address"},
		"unknown user":           {"GET", "/Users/unknown", nil, 404, "", "SCIM User not found"},
		"unknown group":          {"GET", "/Groups/unknown", nil, 404, "", "SCIM Group not found"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var body any
			if c.body != nil {
				body = c.body
			}
			wantError(t, f.send(t, c.method, c.path, body), c.status, c.typ, c.detail)
		})
	}
	t.Run("refused by the application", func(t *testing.T) {
		t.Parallel()
		f := start(t, scim.Config{}, func(c *betterauth.Config) {
			c.User.Validate = refuseEve
		})
		wantError(t, f.send(t, "POST", "/Users", person("eve@example.com")), 403, "", "Nobody called Eve")
		if n := len(rows[betterauth.User](t, f)); n != 0 {
			t.Errorf("%d users", n)
		}
	})
	t.Run("from Go", func(t *testing.T) {
		t.Parallel()
		in := scim.CreateUserInput{UserBody: scim.UserBody{Schemas: []string{scim.UserSchema}, UserName: "ada@example.com"}}
		_, err := f.scim.API.CreateUser.Call(t.Context(), in, credentials(token))
		if e, ok := asSCIM(err); !ok || e.Type != scim.Uniqueness || e.Status != 409 {
			t.Errorf("got %v", err)
		}
	})
	if n := len(rows[scim.UserRow](t, f)); n != 2 {
		t.Errorf("%d Users", n)
	}
}

// Without a real listener, a request has neither a stream nor a length for its
// body.
func TestListener(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	srv := httptest.NewServer(f)
	defer srv.Close()
	send := func(method, path, body string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, srv.URL+"/api/auth/scim/v2"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/scim+json")
		}
		if method == http.MethodDelete {
			req.Body, req.ContentLength = io.NopCloser(strings.NewReader("")), -1 // a chunked body without content
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		text, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res, string(text)
	}
	idOf := func(text string) string {
		_, rest, _ := strings.Cut(text, `"id":"`)
		id, _, _ := strings.Cut(rest, `"`)
		return id
	}
	res, text := send("POST", "/Users", `{"schemas":["`+scim.UserSchema+`"],"userName":"ada@example.com"}`)
	user := idOf(text)
	if res.StatusCode != 201 || user == "" || res.Header.Get("Location") != res.Header.Get("Content-Location") || !strings.HasSuffix(res.Header.Get("Location"), "/scim/v2/Users/"+user) {
		t.Fatalf("%d %v %s", res.StatusCode, res.Header, text)
	}
	res, text = send("POST", "/Groups", `{"schemas":["`+scim.GroupSchema+`"],"displayName":"Team","members":[{"value":"`+user+`"}]}`)
	if group := idOf(text); res.StatusCode != 201 {
		t.Fatalf("%d %s", res.StatusCode, text)
	} else if res, text = send("DELETE", "/Groups/"+group, ""); res.StatusCode != 204 || text != "" {
		t.Errorf("%d %s", res.StatusCode, text)
	}
	if res, text = send("DELETE", "/Users/"+user, ""); res.StatusCode != 204 || text != "" {
		t.Errorf("%d %s", res.StatusCode, text)
	}
	if res, _ = send("GET", "/Users/"+user, ""); res.StatusCode != 404 {
		t.Errorf("status %d after the deletion", res.StatusCode)
	}
}

func TestMicrosoftGroupSchema(t *testing.T) {
	t.Parallel()
	const marker = "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group"
	const only = "[body.schemas] schemas must contain only the core SCIM Group schema"
	marked := func(schemas ...any) object { return with(team("Team"), object{"schemas": list(schemas)}) }

	f := start(t, scim.Config{AcceptEntraGroupSchema: true})
	res := f.send(t, "POST", "/Groups", marked(marker, scim.GroupSchema)).Want(t, 201).Decode[object](t)
	id := res["id"].(string)
	if !equal(res["schemas"], list{scim.GroupSchema}) || !equal(f.get(t, "/Groups/"+id)["schemas"], list{scim.GroupSchema}) {
		t.Errorf("the marker is shown: %v", res)
	}
	if text := string(f.send(t, "GET", "/Schemas", nil).Body) + string(f.send(t, "GET", "/ResourceTypes", nil).Body); strings.Contains(text, marker) {
		t.Error("the marker is advertised")
	}
	for name, c := range map[string]struct {
		method, path string
		body         object
		detail       string
	}{
		"twice":        {"POST", "/Groups", marked(marker, scim.GroupSchema, marker), "The Microsoft Entra Group compatibility schema must not be duplicated"},
		"attributes":   {"POST", "/Groups", with(marked(scim.GroupSchema), object{marker: object{"x": 1}}), "The Microsoft Entra Group compatibility schema cannot contain attributes"},
		"replace":      {"PUT", "/Groups/" + id, marked(marker, scim.GroupSchema), only + "; "},
		"another":      {"POST", "/Groups", marked(scim.GroupSchema, "urn:other"), only},
		"Graph":        {"POST", "/Groups", marked(scim.GroupSchema, "urn:ietf:params:scim:schemas:extension:Microsoft:Entra:2.0:Group"), only},
		"only marker":  {"POST", "/Groups", marked(marker), only},
		"PATCH schema": {"PATCH", "/Groups/" + id, object{"schemas": list{marker}, "Operations": list{}}, `[body.schemas.0] Invalid input: expected "urn:ietf:params:scim:api:messages:2.0:PatchOp"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantError(t, f.send(t, c.method, c.path, c.body), 400, "invalidValue", strings.TrimSuffix(c.detail, "; "))
		})
	}
	t.Run("not accepted", func(t *testing.T) {
		t.Parallel()
		wantError(t, start(t, scim.Config{}).send(t, "POST", "/Groups", marked(marker, scim.GroupSchema)), 400, "invalidValue", only)
	})
}

// The openapi plugin describes the endpoints with their own media type.
func TestOpenAPI(t *testing.T) {
	t.Parallel()
	docs := openapi.New(openapi.Config{})
	start(t, scim.Config{}, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, docs) })
	document, err := docs.API.Document.Call(t.Context(), betterauth.None{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var parsed object
	if err := json.Unmarshal(b, &parsed); err != nil {
		t.Fatal(err)
	}
	at := func(v any, path ...string) any {
		for _, name := range path {
			o, _ := v.(object)
			v = o[name]
		}
		return v
	}
	schema := func(path, method, status string) any {
		return at(parsed, "paths", path, method, "responses", status, "content", "application/scim+json", "schema")
	}
	user := schema("/scim/v2/Users", "post", "201")
	if got := at(user, "properties", "schemas", "items", "enum"); !equal(got, list{scim.UserSchema, scim.EnterpriseSchema}) {
		t.Errorf("schemas are %v", got)
	}
	if at(user, "properties", "title", "type") != "string" || at(user, "properties", "phoneNumbers", "maxItems") != 10.0 || at(user, "properties", scim.EnterpriseSchema, "properties", "manager", "type") != "object" {
		t.Errorf("user is described as %v", user)
	}
	if schema("/scim/v2/Users", "post", "400") == nil {
		t.Error("errors are not described")
	}
	if at(user, "properties", "externalId") == nil || at(user, "properties", scim.EnterpriseSchema, "properties", "manager", "properties", "displayName") != nil {
		t.Errorf("user is described as %v", user)
	}

	// A client may leave out any attribute but these with a selection.
	group := schema("/scim/v2/Groups", "post", "201")
	for name, s := range map[string]any{"user": user, "group": group} {
		if got := at(s, "required"); !equal(got, list{"schemas", "id"}) {
			t.Errorf("a %s requires %v", name, got)
		}
		for _, path := range [][]string{{"name"}, {"emails", "items"}, {"members", "items"}, {"meta"}} {
			if part, ok := at(s, append([]string{"properties"}, path...)...).(object); ok && part["required"] != nil {
				t.Errorf("%s of a %s requires %v", path[0], name, part["required"])
			}
		}
	}
}
