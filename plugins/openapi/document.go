package openapi

import (
	_ "embed"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// Document is an OpenAPI 3.1 document.
type Document struct {
	OpenAPI    string                `json:"openapi"`
	Info       Info                  `json:"info"`
	Components Components            `json:"components"`
	Security   []map[string][]string `json:"security"`
	Servers    []Server              `json:"servers"`
	Tags       []Tag                 `json:"tags"`
	// Paths holds the operations by path, such as "/callback/{id}", and method
	// in lower case.
	Paths map[string]map[string]*Operation `json:"paths"`
}

// Info describes the API.
type Info struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Version     string `json:"version"`
}

// Components holds the schemas of the tables by name, such as "User", and the
// ways to authenticate.
type Components struct {
	Schemas         map[string]*bind.Schema      `json:"schemas"`
	SecuritySchemes map[string]map[string]string `json:"securitySchemes"`
}

// Server is a URL of the API.
type Server struct {
	URL string `json:"url"`
}

// Tag describes a group of operations.
type Tag struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Operation is one method of a path.
type Operation struct {
	Tags        []string              `json:"tags"`
	Description string                `json:"description,omitzero"`
	OperationID string                `json:"operationId,omitzero"`
	Security    []map[string][]string `json:"security"`
	// Parameters, RequestBody and Responses, the latter by status, hold objects
	// that encode to JSON as the specification demands.
	Parameters  []any          `json:"parameters"`
	RequestBody any            `json:"requestBody,omitzero"`
	Responses   map[string]any `json:"responses"`
}

type requestBody struct {
	Required *bool                `json:"required,omitzero"`
	Content  map[string]mediaType `json:"content"`
}

type response struct {
	Content     map[string]mediaType `json:"content,omitzero"`
	Description string               `json:"description"`
}

type mediaType struct {
	Schema *bind.Schema `json:"schema"`
}

func content(s *bind.Schema) map[string]mediaType {
	return map[string]mediaType{"application/json": {s}}
}

func object(required []string, properties ...bind.Property) *bind.Schema {
	return &bind.Schema{Type: bind.Types{"object"}, Properties: append(bind.Properties{}, properties...), Required: required}
}

func failure(description string, required ...string) response {
	message := bind.Property{Name: "message", Schema: &bind.Schema{Type: bind.Types{"string"}}}
	return response{Content: content(object(required, message)), Description: description}
}

// failures are answers that every operation may give.
var failures = map[string]any{
	"400": failure("Bad Request. Usually due to missing parameters, or invalid parameters.", "message"),
	"401": failure("Unauthorized. Due to missing or invalid authentication.", "message"),
	"403": failure("Forbidden. You do not have permission to access this resource or to perform this action."),
	"404": failure("Not Found. The requested resource was not found."),
	"429": failure("Too Many Requests. You have exceeded the rate limit. Try again later."),
	"500": failure("Internal Server Error. This is a problem with the server that you cannot fix."),
}

// upstreamDoc is what Better Auth documents about an endpoint by hand. Clients
// generated from its document get the same one here.
type upstreamDoc struct {
	Plugin      string         `json:"plugin"`
	OperationID string         `json:"operationId"`
	Description string         `json:"description"`
	Parameters  []any          `json:"parameters"`
	RequestBody map[string]any `json:"requestBody"`
	Responses   map[string]any `json:"responses"`
}

//go:embed upstream.json
var upstreamJSON []byte

var upstreamDocs = sync.OnceValues(func() (map[string]upstreamDoc, error) {
	var docs map[string]upstreamDoc
	return docs, jsonx.Unmarshal(upstreamJSON, &docs)
})

func (p *Plugin) build() (*Document, error) {
	docs, err := upstreamDocs()
	if err != nil {
		return nil, fmt.Errorf("openapi: %w", err)
	}
	d := &Document{
		OpenAPI: "3.1.1",
		Info:    Info{Title: "Better Auth", Description: "API Reference for your Better Auth Instance", Version: "1.1.0"},
		Components: Components{Schemas: map[string]*bind.Schema{}, SecuritySchemes: map[string]map[string]string{
			"apiKeyCookie": {"type": "apiKey", "in": "cookie", "name": "apiKeyCookie", "description": "API Key authentication via cookie"},
			"bearerAuth":   {"type": "http", "scheme": "bearer", "description": "Bearer token authentication"},
		}},
		Security: []map[string][]string{{"apiKeyCookie": {}, "bearerAuth": {}}},
		Tags: []Tag{{
			Name:        "Default",
			Description: "Default endpoints that are included with Better Auth by default. These endpoints are not part of any plugin.",
		}},
		Paths: map[string]map[string]*Operation{},
	}
	for _, t := range p.auth.Tables() {
		if t.Key != "session" && p.auth.Schema().Table(t.Key) == nil {
			continue // only in secondary storage; responses contain sessions
		}
		d.Components.Schemas[capitalize(t.Key)] = tableSchema(t)
	}
	ids := map[string]bool{}
	for _, e := range p.auth.Endpoints() {
		s := e.Info()
		if e.Plugin() == p.ID() || s.ServerOnly || s.Path == "" || p.disabled(s.Path) {
			continue
		}
		doc, known := docs[s.Name]
		core := e.Plugin() == "" || known && doc.Plugin == "" // or a replacement
		if known && !core && doc.Plugin != e.Plugin() {
			known = false // an endpoint of another plugin with this name
		}
		if !known {
			if s.Doc.Hidden {
				continue
			}
			doc = ownDoc(e)
		}
		o := Operation{
			Tags: []string{capitalize(e.Plugin())}, Description: doc.Description,
			Security: []map[string][]string{{"bearerAuth": {}}}, Parameters: parameters(e, doc.Parameters),
			Responses: maps.Clone(failures),
		}
		if core {
			o.Tags = []string{"Default"}
		}
		maps.Copy(o.Responses, doc.Responses)
		body := p.body(e, doc.RequestBody)
		if body == nil && core {
			body = requestBody{Content: content(object(nil))}
		}
		// Methods without a body come first, which decides who keeps the id.
		methods := slices.SortedStableFunc(slices.Values(s.Methods), func(a, b string) int { return hasBody(a) - hasBody(b) })
		for _, method := range methods {
			switch method {
			case http.MethodGet, http.MethodDelete, http.MethodPost, http.MethodPatch, http.MethodPut:
			default:
				continue
			}
			o := o
			o.OperationID = uniqueID(ids, doc.OperationID, method)
			if hasBody(method) == 1 {
				o.RequestBody = body
			}
			if d.Paths[s.Path] == nil {
				d.Paths[s.Path] = map[string]*Operation{}
			}
			d.Paths[s.Path][strings.ToLower(method)] = &o
		}
	}
	return d, nil
}

func hasBody(method string) int {
	if method == http.MethodGet || method == http.MethodDelete {
		return 0
	}
	return 1
}

func capitalize(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// uniqueID returns an operation id that is not in use, by appending the method
// and a number.
func uniqueID(used map[string]bool, id, method string) string {
	if id == "" {
		return ""
	}
	base := id + method[:1] + strings.ToLower(method[1:])
	for candidate, n := id, 1; ; n++ {
		if !used[candidate] {
			used[candidate] = true
			return candidate
		}
		if candidate = base; n > 1 {
			candidate += strconv.Itoa(n)
		}
	}
}

var parameter = regexp.MustCompile(`\{(\w+)\}`)

// disabled reports whether a route is in Config.DisabledPaths.
func (p *Plugin) disabled(path string) bool {
	return slices.Contains(p.auth.Config().DisabledPaths, path) ||
		slices.Contains(p.auth.Config().DisabledPaths, parameter.ReplaceAllString(path, ":$1"))
}

// ownDoc describes an endpoint that Better Auth does not have.
func ownDoc(e betterauth.AnyEndpoint) upstreamDoc {
	s := e.Info()
	doc := upstreamDoc{OperationID: s.Doc.OperationID, Description: s.Doc.Description, Responses: map[string]any{}}
	if doc.OperationID == "" {
		doc.OperationID = s.Name
	}
	ok := response{Description: "Success"}
	if out := e.OutputSchema(); out != nil && (len(out.Properties) > 0 || len(out.Type) == 0 || out.Type[0] != "object" || out.AdditionalProperties != nil) {
		ok.Content = content(out)
	}
	doc.Responses["200"] = ok
	for status, description := range s.Doc.Errors {
		doc.Responses[strconv.Itoa(status)] = failure(description)
	}
	return doc
}

// parameters returns those given or, without any, the query parameters. Those
// of the path are added if they are missing.
func parameters(e betterauth.AnyEndpoint, given []any) []any {
	list := append([]any{}, given...)
	seen := map[string]bool{}
	for _, g := range given {
		if m, ok := g.(map[string]any); ok && m["in"] == "path" {
			name, _ := m["name"].(string)
			seen[name] = true
		}
	}
	var path []any
	for _, param := range e.Parameters() {
		switch {
		case param.In == "path" && seen[param.Name]:
		case param.In == "path":
			seen[param.Name] = true
			param.Schema = &bind.Schema{Type: bind.Types{"string"}}
			path = append(path, param)
		case len(given) == 0 && !param.Choice:
			list = append(list, param)
		}
	}
	for _, match := range parameter.FindAllStringSubmatch(e.Info().Path, -1) {
		if !seen[match[1]] { // the handler reads it from Request.Params
			path = append(path, bind.Parameter{Name: match[1], In: "path", Required: true, Schema: &bind.Schema{Type: bind.Types{"string"}}})
		}
	}
	return append(list, path...)
}

// userInput are the paths that take values for additional columns of the user.
var userInput = map[string]bool{"/sign-up/email": true, "/update-user": true}

func (p *Plugin) body(e betterauth.AnyEndpoint, given map[string]any) any {
	path := e.Info().Path
	if given == nil {
		schema := e.InputSchema()
		if schema == nil {
			return nil
		}
		required := e.InputRequired()
		return requestBody{Required: &required, Content: content(schema)}
	}
	if !userInput[path] {
		return given
	}
	columns, err := p.auth.DB().ExtraColumns[betterauth.User]()
	if err != nil {
		return given
	}
	body := clone(given).(map[string]any)
	media, _ := body["content"].(map[string]any)["application/json"].(map[string]any)
	schema, _ := media["schema"].(map[string]any)
	properties, _ := schema["properties"].(map[string]any)
	if properties == nil {
		return given
	}
	required, _ := schema["required"].([]any)
	for _, c := range columns {
		if c.ReadOnly || properties[c.Name] != nil {
			continue
		}
		s := columnSchema(c)
		s.ReadOnly = false
		properties[c.Name] = s
		if path == "/sign-up/email" && !c.Nullable && !c.Optional && c.Default == nil {
			required = append(required, c.Name)
		}
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return body
}

func clone(v any) any {
	switch v := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(v))
		for name, member := range v {
			m[name] = clone(member)
		}
		return m
	case []any:
		list := make([]any, len(v))
		for i, item := range v {
			list[i] = clone(item)
		}
		return list
	}
	return v
}

func tableSchema(t *db.Table) *bind.Schema {
	s := object([]string{"id"}, bind.Property{Name: "id", Schema: &bind.Schema{Type: bind.Types{"string"}, ReadOnly: true}})
	for _, c := range t.Columns {
		if c.Name == "id" {
			continue
		}
		s.Properties = append(s.Properties, bind.Property{Name: c.Name, Schema: columnSchema(c)})
		if !c.Nullable && !c.Hidden {
			s.Required = append(s.Required, c.Name)
		}
	}
	return s
}

func columnSchema(c *db.Column) *bind.Schema {
	s := &bind.Schema{ReadOnly: c.ReadOnly}
	if c.Default != nil && c.DefaultConst {
		s.Default = c.Default()
	}
	typed := func(name string) { s.Type = bind.Types{name} }
	switch c.Kind {
	case db.KindString:
		typed("string")
		for _, v := range c.Enum {
			s.Enum = append(s.Enum, v)
		}
	case db.KindInt, db.KindFloat:
		if c.Ref != nil && c.Ref.Column == "id" {
			typed("string") // ids are strings also if the database counts them
			break
		}
		typed("number")
	case db.KindBool:
		typed("boolean")
	case db.KindTime:
		typed("string")
		s.Format = "date-time"
	case db.KindStrings:
		typed("array")
		s.Items = &bind.Schema{Type: bind.Types{"string"}}
	case db.KindInts:
		typed("array")
		s.Items = &bind.Schema{Type: bind.Types{"number"}}
	}
	return s
}
