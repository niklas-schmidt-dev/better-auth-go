// Package parity compares the server with the manifest of the Better Auth
// version it is compatible with, see "Proving parity" in docs/design.md.
package parity_test

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

var prune = flag.Bool("prune", false, "remove entries from pending.json that are done")

// TestManifest has one subtest per part of the manifest: core, every plugin
// with its configurations, and all plugins together.
//
// Compared are the names, methods, routes and media types of endpoints, which
// of them are not reachable over HTTP, demand headers, forbid caching or
// require a session; their inputs; error codes with their messages; tables
// with columns and indexes; cookie names and attributes; rate limits.
//
// Two files hold what may differ. pending.json lists what is still to be done.
// An entry that no longer applies fails the test, so the list only shrinks.
// accepted.json lists differences that stay, each with its reason. A "*" in an
// entry matches any text.
//
// Not compared, because one side does not know it or no client can notice:
//   - formats, patterns, numeric ranges, list lengths and custom checks of
//     inputs, and whether unknown members are refused. The conformance suite
//     covers what they do.
//   - alternatives of a union: they are merged into one object whose member
//     is required if every alternative requires it.
//   - integer or number, date or string.
//   - the lifetime of cookies, and functions behind defaults and transforms.
func TestManifest(t *testing.T) {
	m := load(t)
	exceptions := loadExceptions(t)

	t.Run("core", func(t *testing.T) {
		t.Parallel()
		c := &check{}
		a := newAuth(t)
		c.endpoints(m.Core.Endpoints, endpoints(a, ""))
		c.queries(t, a, m.Core.Endpoints)
		c.tables(m.Core.Tables, a.Schema(), nil)
		c.errorCodes(m.Core.ErrorCodes, declaredErrors(t, ".."))
		c.coreCookies(t, m)
		limits := maps.Clone(m.Core.RateLimits)
		delete(limits, "default")
		c.rateLimits(t, a, limits, m.Core.RateLimits["default"])
		c.report(t, exceptions, "core")
	})
	t.Run("social-providers", func(t *testing.T) {
		t.Parallel()
		c := &check{}
		c.names("provider", slices.Collect(maps.Keys(m.SocialProviders)), social.IDs())
		c.report(t, exceptions, "social-providers")
	})
	for _, id := range slices.Sorted(maps.Keys(m.Plugins)) {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			testPlugin(t, m, id, exceptions)
		})
	}
	t.Run("all-plugins", func(t *testing.T) {
		t.Parallel()
		testCombined(t, m, exceptions)
	})
	for id := range plugins {
		if _, ok := m.Plugins[id]; !ok {
			t.Errorf("registry_test.go: %s is not in the manifest", id)
		}
	}
}

func testPlugin(t *testing.T, m *manifest, id string, exceptions *exceptions) {
	want, s := m.Plugins[id], plugins[id]
	if s.configurations == nil {
		c := &check{}
		c.add("not registered in registry_test.go")
		c.report(t, exceptions, id)
		return
	}
	complete := want.Configurations["default"]
	for _, name := range slices.Sorted(maps.Keys(want.Configurations)) {
		unit := id
		if name != "default" {
			unit += " (" + name + ")"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := &check{}
			defer c.report(t, exceptions, unit)
			build, ok := s.configurations[name]
			if !ok {
				c.add("configuration is not in registry_test.go")
				return
			}
			config := want.Configurations[name]
			if name != "default" {
				config = config.over(complete)
			}
			var required []betterauth.Plugin
			before := newAuth(t)
			if s.requires != nil {
				before = newAuth(t, s.requires()...)
				required = s.requires()
			}
			plugin := build()
			a := newAuth(t, append(required, plugin)...)
			if plugin.ID() != want.ID {
				c.add("the plugin id is %s, want %s", plugin.ID(), want.ID)
			}
			c.endpoints(config.Endpoints, endpoints(a, plugin.ID()))
			c.queries(t, a, config.Endpoints)
			c.tables(config.Tables, a.Schema(), before.Schema())
			c.rateLimits(t, a, config.RateLimits, m.Core.RateLimits["default"], append(slices.Collect(maps.Keys(m.Core.RateLimits)), limitedPaths(before)...)...)
			if name != "default" {
				return
			}
			codes := map[string]string{}
			for _, e := range a.ErrorCodes(plugin.ID()) {
				codes[e.Code] = e.Message
			}
			c.errorCodes(want.ErrorCodes, codes)
			c.pluginCookies(t, want.Cookies, plugin)
		})
	}
	for name := range s.configurations {
		if _, ok := want.Configurations[name]; !ok {
			t.Errorf("registry_test.go: %s has no configuration %q in the manifest", id, name)
		}
	}
}

// testCombined builds a server with every plugin in the order of the manifest.
// It finds plugins that do not get along, and limits that depend on the order.
func testCombined(t *testing.T, m *manifest, exceptions *exceptions) {
	var all []betterauth.Plugin
	missing := map[string]bool{}
	for _, id := range m.Combined.Plugins {
		c := plugins[id].configurations
		build := c["default"]
		for _, larger := range []string{"organization-customers", "teams"} {
			if c[larger] != nil {
				build = c[larger]
			}
		}
		if build == nil {
			missing[id] = true
			continue
		}
		all = append(all, build())
	}
	if len(all) == 0 {
		t.Skip("no plugin is registered yet")
	}
	a := newAuth(t, all...)
	c := &check{}
	defer c.report(t, exceptions, "all-plugins")
	got := map[string]string{}
	for _, e := range a.Endpoints() {
		s := e.Info()
		path := upstreamPath(s.Path)
		if s.ServerOnly || s.Path == "" {
			path = "(server only)"
		}
		got[s.Name] = fmt.Sprintf("%s %s %s", strings.Join(slices.Sorted(slices.Values(s.Methods)), "|"), path, cmp.Or(e.Plugin(), "core"))
	}
	limits := map[string]limit{}
	for _, name := range slices.Sorted(maps.Keys(m.Combined.Endpoints)) {
		fields := strings.Fields(m.Combined.Endpoints[name])
		methods, owner := strings.Split(fields[0], "|"), fields[len(fields)-1]
		slices.Sort(methods)
		line := strings.Join(append([]string{strings.Join(methods, "|")}, fields[1:]...), " ")
		if missing[owner] || owner == "core" && got[name] == "" {
			continue // reported elsewhere
		}
		if got[name] != line {
			c.add("endpoint %s: %s, want %s", name, cmp.Or(got[name], "missing"), line)
		}
		if l, ok := m.Combined.RateLimits[fields[1]]; ok {
			limits[fields[1]] = l
		}
	}
	c.rateLimits(t, a, limits, m.Core.RateLimits["default"])
}

const secret = "manifest-manifest-manifest-manifest-0123456789"

func newAuth(t *testing.T, plugins ...betterauth.Plugin) *betterauth.Auth {
	t.Helper()
	return newAuthFrom(t, betterauth.Config{Plugins: plugins})
}

func newAuthFrom(t *testing.T, c betterauth.Config) *betterauth.Auth {
	t.Helper()
	c.BaseURL = cmp.Or(c.BaseURL, "http://localhost:3000")
	c.Secret = secret
	c.Database = memory.New()
	c.EmailPassword.Enabled = true
	c.HTTPClient = &http.Client{Transport: noNetwork{}}
	c.OnError.Handle = func(context.Context, error) {}
	c.RateLimit = betterauth.RateLimit{
		Mode: betterauth.RateLimitOn, Storage: betterauth.RateLimitDatabase,
		Rules: map[string]betterauth.RateLimitRule{"/**": {Func: probeLimit}},
	}
	a, err := betterauth.New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.WithoutCancel(t.Context())) })
	return a
}

type noNetwork struct{}

func (noNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no network in this test")
}

// check collects differences.
type check struct{ issues []string }

func (c *check) add(format string, args ...any) {
	c.issues = append(c.issues, fmt.Sprintf(format, args...))
}

func (c *check) names(kind string, want, got []string) {
	for _, name := range slices.Sorted(slices.Values(want)) {
		if !slices.Contains(got, name) {
			c.add("%s %s: missing", kind, name)
		}
	}
	for _, name := range slices.Sorted(slices.Values(got)) {
		if !slices.Contains(want, name) {
			c.add("%s %s: not in the manifest", kind, name)
		}
	}
}

// Endpoints.

// endpoints returns the endpoints of a plugin by name.
func endpoints(a *betterauth.Auth, plugin string) map[string]betterauth.AnyEndpoint {
	out := map[string]betterauth.AnyEndpoint{}
	for _, e := range a.Endpoints() {
		if e.Plugin() == plugin {
			out[e.Info().Name] = e
		}
	}
	return out
}

var parameter = regexp.MustCompile(`\{(\w+)\}`)

func upstreamPath(path string) string { return parameter.ReplaceAllString(path, ":$1") }

func (c *check) endpoints(want map[string]endpoint, got map[string]betterauth.AnyEndpoint) {
	c.names("endpoint", slices.Collect(maps.Keys(want)), slices.Collect(maps.Keys(got)))
	for _, name := range slices.Sorted(maps.Keys(want)) {
		e, ok := got[name]
		if !ok {
			continue
		}
		w, s := want[name], e.Info()
		differ := func(what string, got, want any) {
			if !reflect.DeepEqual(got, want) {
				c.add("endpoint %s: %s is %v, want %v", name, what, got, want)
			}
		}
		set := func(list []string) string { return strings.Join(slices.Sorted(slices.Values(list)), ", ") }
		serverOnly := s.ServerOnly || s.Path == ""
		differ("server-only", serverOnly, w.ServerOnly)
		if w.Path != "" || !serverOnly {
			differ("path", upstreamPath(s.Path), w.Path)
		}
		differ("method", set(s.Methods), set(w.Methods))
		media := func(list []string) string {
			if len(list) == 0 {
				list = []string{"application/json"}
			}
			return set(list)
		}
		if w.Body != nil || w.AllowedMediaTypes != nil {
			differ("media types", media(s.MediaTypes), media(w.AllowedMediaTypes))
		}
		differ("no-store", s.NoStore, w.NoStore)
		differ("needs headers", s.NeedsHeader, w.RequireHeaders)
		differ("needs a request", s.NeedsRequest, w.RequireRequest)
		differ("ignores the body", s.IgnoreBody, w.DisableBody)
		for upstream, guard := range guards {
			if slices.Contains(w.Middleware, upstream) && !uses(s.Use, guard) {
				c.add("endpoint %s: does not use %s", name, functionName(guard))
			}
		}

		var body *shape
		if schema := e.InputSchema(); schema != nil {
			body = shapeOf(convert(schema))
		}
		c.input("endpoint "+name+": body", w.Body, body, true)
		query := &shape{kinds: []string{"object"}, members: map[string]*shape{}}
		for _, p := range e.Parameters() {
			if p.In == "query" {
				query.members[p.Name] = shapeOf(convert(p.Schema))
			}
		}
		if len(query.members) == 0 {
			query = nil
		}
		c.input("endpoint "+name+": query", w.Query, query, false)
	}
}

// guards are the middlewares that protect an endpoint.
var guards = map[string]betterauth.Middleware{
	"sessionMiddleware":            betterauth.RequireSession,
	"sensitiveSessionMiddleware":   betterauth.RequireStoredSession,
	"freshSessionMiddleware":       betterauth.RequireFreshSession,
	"requestOnlySessionMiddleware": betterauth.RequireSessionOverHTTP,
}

func uses(list []betterauth.Middleware, m betterauth.Middleware) bool {
	return slices.ContainsFunc(list, func(o betterauth.Middleware) bool { return functionName(o) == functionName(m) })
}

func functionName(f any) string {
	name := runtime.FuncForPC(reflect.ValueOf(f).Pointer()).Name()
	return name[strings.LastIndexByte(name, '.')+1:]
}

func (c *check) input(where string, want *jsonSchema, got *shape, required bool) {
	switch {
	case want == nil && got == nil:
	case want == nil:
		c.add("%s: not in the manifest", where)
	case got == nil:
		if w := shapeOf(want); len(w.members) > 0 {
			c.add("%s: missing", where)
		}
	default:
		c.shape(where, shapeOf(want), got, required)
	}
}

// queries compares which query parameters are required. The schema does not
// tell, so it asks the endpoint.
func (c *check) queries(t *testing.T, a *betterauth.Auth, want map[string]endpoint) {
	missing := regexp.MustCompile(`\[query\.([^\]]+)\]`)
	for _, name := range slices.Sorted(maps.Keys(want)) {
		w := want[name]
		if w.Query == nil {
			continue
		}
		res, err := a.CallByName(t.Context(), name, betterauth.RawCall{Body: map[string]any{}, Query: map[string]any{}})
		if err != nil || res.Status != http.StatusBadRequest || strings.Contains(string(res.Body), "[body.") {
			continue // reported as missing, or without required parameters
		}
		got := map[string]bool{}
		for _, match := range missing.FindAllStringSubmatch(string(res.Body), -1) {
			got[match[1]] = true
		}
		query := shapeOf(w.Query)
		for _, member := range slices.Sorted(maps.Keys(query.members)) {
			if got[member] != query.required[member] {
				c.add("endpoint %s: query.%s: required is %t, want %t", name, member, got[member], query.required[member])
			}
		}
	}
}

// Input schemas.

// jsonSchema is the part of JSON Schema that both sides use.
type jsonSchema struct {
	Type                 any                    `json:"type"`
	Enum                 []any                  `json:"enum"`
	Const                any                    `json:"const"`
	Format               string                 `json:"format"`
	MinLength            *int                   `json:"minLength"`
	MaxLength            *int                   `json:"maxLength"`
	Properties           map[string]*jsonSchema `json:"properties"`
	Required             any                    `json:"required"` // upstream also has a stray true
	Items                *jsonSchema            `json:"items"`
	AdditionalProperties any                    `json:"additionalProperties"`
	AnyOf                []*jsonSchema          `json:"anyOf"`
	OneOf                []*jsonSchema          `json:"oneOf"`
	AllOf                []*jsonSchema          `json:"allOf"`
	Not                  any                    `json:"not"`
	XType                string                 `json:"x-type"`
	XValidator           string                 `json:"x-validator"`
}

func convert(s *bind.Schema) *jsonSchema {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return parseSchema(b)
}

func parseSchema(b []byte) *jsonSchema {
	var out jsonSchema
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return &out
}

// shape is a schema without the distinctions that TestManifest ignores.
type shape struct {
	kinds    []string // empty accepts anything
	enum     []string
	min, max *int
	format   bool
	never    bool
	items    *shape
	record   *shape
	members  map[string]*shape
	required map[string]bool
}

func shapeOf(s *jsonSchema) *shape {
	out := &shape{members: map[string]*shape{}, required: map[string]bool{}, min: s.MinLength, max: s.MaxLength, format: s.Format != ""}
	if s.Not != nil {
		out.never = true
		return out
	}
	switch v := s.Type.(type) {
	case string:
		out.kind(v)
	case []any:
		for _, name := range v {
			out.kind(name.(string))
		}
	}
	if s.XType == "date" {
		out.kind("string")
	}
	values := s.Enum
	if s.Const != nil {
		values = []any{s.Const}
	}
	for _, v := range values {
		b, _ := json.Marshal(v)
		out.enum = append(out.enum, string(b))
		if s.Type == nil {
			switch v.(type) {
			case string:
				out.kind("string")
			case bool:
				out.kind("boolean")
			case nil:
				out.kind("null")
			default:
				out.kind("number")
			}
		}
	}
	slices.Sort(out.enum)
	for name, member := range s.Properties {
		out.members[name] = shapeOf(member)
	}
	required, _ := s.Required.([]any)
	for _, name := range required {
		out.required[name.(string)] = true
	}
	if s.Items != nil {
		out.items = shapeOf(s.Items)
	}
	if m, ok := s.AdditionalProperties.(map[string]any); ok {
		b, _ := json.Marshal(m)
		out.record = shapeOf(parseSchema(b))
	}
	for i, alternative := range append(slices.Clone(s.AnyOf), s.OneOf...) {
		if i == 0 && len(out.kinds) == 0 {
			*out = *shapeOf(alternative)
			continue
		}
		out.or(shapeOf(alternative))
	}
	for _, part := range s.AllOf {
		out.and(shapeOf(part))
	}
	return out
}

func (s *shape) kind(name string) {
	if name == "integer" {
		name = "number"
	}
	if !slices.Contains(s.kinds, name) {
		s.kinds = append(s.kinds, name)
		slices.Sort(s.kinds)
	}
}

func (s *shape) is(kind string) bool { return slices.Contains(s.kinds, kind) }

// or adds an alternative.
func (s *shape) or(o *shape) {
	null := func(s *shape) bool { return len(s.kinds) == 1 && s.kinds[0] == "null" }
	if null(o) {
		if len(s.kinds) > 0 {
			s.kind("null")
		}
		return
	}
	if len(s.kinds) == 0 || len(o.kinds) == 0 {
		*s = shape{members: map[string]*shape{}, required: map[string]bool{}}
		return
	}
	if s.is("object") && o.is("object") {
		for name := range s.required {
			if !o.required[name] {
				delete(s.required, name)
			}
		}
	} else if o.is("object") {
		s.required = o.required
	}
	if (s.enum == nil) != (o.enum == nil) && s.is("string") == o.is("string") {
		s.enum = nil
	} else {
		s.enum = append(s.enum, o.enum...)
		slices.Sort(s.enum)
		s.enum = slices.Compact(s.enum)
	}
	if s.is("string") && o.is("string") && (o.min == nil || o.max == nil) {
		s.min, s.max = nil, nil
	}
	for _, k := range o.kinds {
		s.kind(k)
	}
	for name, member := range o.members {
		if mine, ok := s.members[name]; ok {
			mine.or(member)
		} else {
			s.members[name] = member
		}
	}
	s.items = cmp.Or(s.items, o.items)
	s.record = cmp.Or(s.record, o.record)
}

// and adds a part of an intersection of objects.
func (s *shape) and(o *shape) {
	for _, k := range o.kinds {
		s.kind(k)
	}
	maps.Copy(s.members, o.members)
	maps.Copy(s.required, o.required)
	s.record = cmp.Or(s.record, o.record)
}

func (s *shape) String() string {
	switch {
	case len(s.kinds) == 0:
		return "anything"
	case s.enum != nil:
		return "one of " + strings.Join(s.enum, " ")
	}
	return strings.Join(s.kinds, " or ")
}

func (c *check) shape(where string, want, got *shape, required bool) {
	if want.never {
		return
	}
	if !slices.Equal(want.kinds, got.kinds) || !slices.Equal(want.enum, got.enum) {
		c.add("%s: %s, want %s", where, got, want)
		return
	}
	number := func(p *int) string {
		if p == nil {
			return "none"
		}
		return strconv.Itoa(*p)
	}
	if want.is("string") && !want.format && want.enum == nil && (number(want.min) != number(got.min) || number(want.max) != number(got.max)) {
		c.add("%s: length %s to %s, want %s to %s", where, number(got.min), number(got.max), number(want.min), number(want.max))
	}
	for _, name := range slices.Sorted(maps.Keys(want.members)) {
		member, ok := got.members[name]
		if !ok {
			if !want.members[name].never {
				c.add("%s.%s: missing", where, name)
			}
			continue
		}
		c.shape(where+"."+name, want.members[name], member, true)
		if required && want.required[name] != got.required[name] {
			c.add("%s.%s: required is %t, want %t", where, name, got.required[name], want.required[name])
		}
	}
	for _, name := range slices.Sorted(maps.Keys(got.members)) {
		if _, ok := want.members[name]; !ok {
			c.add("%s.%s: not in the manifest", where, name)
		}
	}
	if want.items != nil && got.items != nil {
		c.shape(where+"[]", want.items, got.items, true)
	}
	if (want.record == nil) != (got.record == nil) {
		c.add("%s: accepts other members is %t, want %t", where, got.record != nil, want.record != nil)
	} else if want.record != nil {
		c.shape(where+"{}", want.record, got.record, true)
	}
}

// Tables.

var kinds = map[db.Kind]string{
	db.KindString: "string", db.KindInt: "number", db.KindFloat: "number", db.KindBool: "boolean",
	db.KindTime: "date", db.KindJSON: "json", db.KindStrings: "string[]", db.KindInts: "number[]",
}

// tables compares the part of got that is not in before with want.
func (c *check) tables(want map[string]table, got, before db.Schema) {
	for _, key := range slices.Sorted(maps.Keys(want)) {
		w, g := want[key], got.Table(key)
		if g == nil {
			c.add("table %s: missing", key)
			continue
		}
		if !w.Extends && g.Name != w.Name {
			c.add("table %s: the name is %s, want %s", key, g.Name, w.Name)
		}
		if g.Unmanaged != w.DisableMigrations {
			c.add("table %s: unmanaged is %t, want %t", key, g.Unmanaged, w.DisableMigrations)
		}
		var had *db.Table
		if had = before.Table(key); had == nil {
			had = &db.Table{}
		}
		for _, name := range slices.Sorted(maps.Keys(w.Columns)) {
			if column := g.Column(name); column == nil {
				c.add("column %s.%s: missing", key, name)
			} else {
				c.column(key+"."+name, w.Columns[name], column)
			}
		}
		for _, column := range g.Columns {
			if _, ok := w.Columns[column.Name]; !ok && column.Name != "id" && had.Column(column.Name) == nil {
				c.add("column %s.%s: not in the manifest", key, column.Name)
			}
		}
		describe := func(columns []string, unique bool) string {
			return fmt.Sprintf("%s unique=%t", strings.Join(columns, "+"), unique)
		}
		var wanted, present []string
		for _, ix := range w.Indexes {
			wanted = append(wanted, describe(ix.Fields, ix.Unique))
		}
		for _, ix := range g.Indexes {
			if slices.ContainsFunc(had.Indexes, func(o db.Index) bool { return slices.Equal(o.Columns, ix.Columns) }) {
				continue
			}
			present = append(present, describe(ix.Columns, ix.Unique))
		}
		c.names("index "+key, wanted, present)
	}
	for _, g := range got {
		if _, ok := want[g.Key]; !ok && before.Table(g.Key) == nil {
			c.add("table %s: not in the manifest", g.Key)
		}
	}
}

func (c *check) column(where string, want column, got *db.Column) {
	differ := func(what string, got, want any) {
		if !reflect.DeepEqual(got, want) {
			c.add("column %s: %s is %v, want %v", where, what, got, want)
		}
	}
	kind := kinds[got.Kind]
	if got.Enum != nil {
		kind = "one of " + strings.Join(got.Enum, " ")
	}
	wantKind, _ := want.Type.(string)
	if m, ok := want.Type.(map[string]any); ok {
		var values []string
		for _, v := range m["enum"].([]any) {
			values = append(values, v.(string))
		}
		wantKind = "one of " + strings.Join(values, " ")
	}
	differ("type", kind, wantKind)
	differ("the name in the database", got.Physical(), cmp.Or(want.Column, got.Name))
	differ("nullable", got.Nullable, !want.Required)
	differ("unique", got.Unique, want.Unique)
	differ("indexed", got.Index, want.Index)
	differ("sortable", got.Sortable, want.Sortable)
	differ("bigint", got.BigInt, want.BigInt)
	differ("hidden", got.Hidden, want.Hidden)
	differ("read-only", got.ReadOnly, want.Input != nil && !*want.Input)
	if want.RequiredImplicit && got.Default == nil && !got.Nullable && !got.Optional {
		c.add("column %s: an insert without it is refused", where)
	}
	reference := func(table, column, onDelete string) string { return table + "." + column + " on delete " + onDelete }
	wantRef, gotRef := "none", "none"
	if r := want.References; r != nil {
		wantRef = reference(r.Model, r.Field, cmp.Or(r.OnDelete, "cascade"))
	}
	if r := got.Ref; r != nil {
		actions := map[db.OnDelete]string{db.Cascade: "cascade", db.NoAction: "no action", db.Restrict: "restrict", db.SetNull: "set null", db.SetDefault: "set default"}
		gotRef = reference(r.Table, r.Column, actions[r.OnDelete])
	}
	differ("the reference", gotRef, wantRef)
	c.value(where, "default", want.Default, got.Default)
	c.value(where, "value on update", want.OnUpdate, got.OnUpdate)
}

func (c *check) value(where, what string, want any, get func() any) {
	if get == nil {
		if want != nil {
			c.add("column %s: no %s, want %s", where, what, encode(want))
		}
		return
	}
	got := get()
	if want == nil {
		c.add("column %s: a %s that is not in the manifest", where, what)
		return
	}
	if m, ok := want.(map[string]any); ok && m["computed"] != nil {
		near := func(t time.Time) bool { return time.Since(t).Abs() < time.Minute }
		t, isTime := got.(time.Time)
		n, isInt := got.(int64)
		switch m["computed"] {
		case "now":
			if !isTime || !near(t) {
				c.add("column %s: %s is %v, want the current time", where, what, got)
			}
		case "now-ms":
			if !isInt || !near(time.UnixMilli(n)) {
				c.add("column %s: %s is %v, want the current time in ms", where, what, got)
			}
		}
		return
	}
	if encode(got) != encode(want) {
		c.add("column %s: %s is %s, want %s", where, what, encode(got), encode(want))
	}
}

func encode(v any) string {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// Error codes.

func (c *check) errorCodes(want map[string]errorCode, got map[string]string) {
	codes := map[string]string{}
	for key, e := range want {
		codes[cmp.Or(e.Code, key)] = e.Message
	}
	c.names("error code", slices.Collect(maps.Keys(codes)), slices.Collect(maps.Keys(got)))
	for _, code := range slices.Sorted(maps.Keys(codes)) {
		if message, ok := got[code]; ok && message != codes[code] {
			c.add("error code %s: the message is %q, want %q", code, message, codes[code])
		}
	}
}

// declaredErrors finds the codes that the Go files of a directory declare with
// NewError.
func declaredErrors(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, file := range parseDir(t, dir) {
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			if name, ok := call.Fun.(*ast.Ident); !ok || name.Name != "NewError" {
				return true
			}
			code, message := literal(call.Args[0]), literal(call.Args[1])
			if code != "" {
				out[code] = message
			}
			return true
		})
	}
	return out
}

func literal(e ast.Expr) string {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	s, _ := strconv.Unquote(lit.Value)
	return s
}

func parseDir(t *testing.T, dir string) []*ast.File {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	return files
}

// Cookies.

func (c *check) coreCookies(t *testing.T, m *manifest) {
	keys := map[string]bool{}
	for name, config := range map[string]betterauth.Config{
		"http":           {},
		"https":          {BaseURL: "https://auth.example.com"},
		"crossSubDomain": {BaseURL: "https://auth.example.com", Advanced: betterauth.Advanced{Cookies: betterauth.CookieConfig{CrossSubDomain: true, Domain: "example.com"}}},
	} {
		a := newAuthFrom(t, config)
		cookies := reread[map[string]cookie](t, m.Core.Cookies[name])
		for _, full := range slices.Sorted(maps.Keys(cookies)) {
			key := full[strings.LastIndexByte(full, '.')+1:]
			keys[key] = true
			w, g := cookies[full], a.NewCookie(key, 0)
			got := cookie{Domain: g.Domain, Path: g.Path, HTTPOnly: g.HTTPOnly, Secure: g.Secure, MaxAge: w.MaxAge}
			if g.SameSite == http.SameSiteLaxMode {
				got.SameSite = "lax"
			}
			if g.Name != full || got != w {
				c.add("cookie %s (%s): %s %+v, want %+v", full, name, g.Name, got, w)
			}
		}
	}
	for key := range reread[map[string]any](t, m.Core.Cookies["other"]) {
		keys[key] = true
	}
	c.mentions(t, slices.Collect(maps.Keys(keys)), "..", "../cookie")
}

func (c *check) pluginCookies(t *testing.T, want map[string]any, p betterauth.Plugin) {
	typ := reflect.TypeOf(p)
	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	dir, ok := strings.CutPrefix(typ.PkgPath(), "github.com/niklas-schmidt-dev/better-auth-go/")
	if ok && len(want) > 0 {
		c.mentions(t, slices.Collect(maps.Keys(want)), filepath.Join("..", dir))
	}
}

// mentions checks that the source has a string constant for every cookie. What
// the cookies hold and how long is up to the conformance suite.
func (c *check) mentions(t *testing.T, keys []string, dirs ...string) {
	found := map[string]bool{}
	for _, dir := range dirs {
		for _, file := range parseDir(t, dir) {
			ast.Inspect(file, func(n ast.Node) bool {
				if e, ok := n.(ast.Expr); ok {
					found[literal(e)] = true
				}
				return true
			})
		}
	}
	for _, key := range slices.Sorted(slices.Values(keys)) {
		if !strings.HasPrefix(key, "<") && !found[key] {
			c.add("cookie %s: missing", key)
		}
	}
}

// Rate limits.

type limitKey struct{}

var errProbe = errors.New("rate limit probe")

// probeLimit is a custom rule for all paths. It records the limit that would
// apply and ends the request.
func probeLimit(ctx context.Context, _ *http.Request, current betterauth.RateLimitRule) (betterauth.RateLimitRule, error) {
	if seen, ok := ctx.Value(limitKey{}).(*limit); ok {
		*seen = limit{Window: current.Window.Seconds(), Max: current.Max}
		return current, errProbe
	}
	return current, nil
}

// limitedPaths returns the routes that can be reached over HTTP.
func limitedPaths(a *betterauth.Auth) []string {
	var paths []string
	for _, e := range a.Endpoints() {
		if s := e.Info(); s.Path != "" && !s.ServerOnly {
			paths = append(paths, upstreamPath(s.Path))
		}
	}
	return paths
}

// rateLimits compares the limit of every route. Those in skip are of interest
// only if the manifest names them.
func (c *check) rateLimits(t *testing.T, a *betterauth.Auth, want map[string]limit, standard limit, skip ...string) {
	paths := append(limitedPaths(a), slices.Collect(maps.Keys(want))...)
	slices.Sort(paths)
	for _, path := range slices.Compact(paths) {
		w, listed := want[path]
		if !listed {
			if slices.Contains(skip, path) {
				continue
			}
			w = standard
		}
		var got limit
		url := "http://localhost:3000/api/auth" + regexp.MustCompile(`:\w+`).ReplaceAllString(path, "x")
		req := httptest.NewRequestWithContext(context.WithValue(t.Context(), limitKey{}, &got), http.MethodGet, url, nil)
		req.Header.Set("X-Forwarded-For", "192.0.2.1")
		a.ServeHTTP(httptest.NewRecorder(), req)
		if got != w {
			c.add("rate limit %s: %s, want %s", path, got, w)
		}
	}
}

// The manifest.

type manifest struct {
	Version string
	Core    struct {
		Endpoints  map[string]endpoint
		ErrorCodes map[string]errorCode `json:"errorCodes"`
		Tables     map[string]table
		Cookies    map[string]any
		RateLimits map[string]limit `json:"rateLimits"`
	}
	Plugins map[string]struct {
		ID             string
		ErrorCodes     map[string]errorCode `json:"errorCodes"`
		Cookies        map[string]any
		Configurations map[string]configuration
	}
	Combined struct {
		Plugins    []string
		Endpoints  map[string]string
		RateLimits map[string]limit `json:"rateLimits"`
	}
	SocialProviders map[string]any `json:"socialProviders"`
}

type configuration struct {
	Endpoints        map[string]endpoint
	Tables           map[string]table
	RateLimits       map[string]limit `json:"rateLimits"`
	RemovedEndpoints []string         `json:"removedEndpoints"`
	RemovedColumns   []string         `json:"removedColumns"`
}

// over returns c, which lists only what differs, with everything else from the
// default configuration.
func (c configuration) over(complete configuration) configuration {
	out := configuration{Endpoints: maps.Clone(complete.Endpoints), Tables: map[string]table{}, RateLimits: maps.Clone(complete.RateLimits)}
	if out.Endpoints == nil {
		out.Endpoints = map[string]endpoint{}
	}
	if out.RateLimits == nil {
		out.RateLimits = map[string]limit{}
	}
	maps.Copy(out.Endpoints, c.Endpoints)
	for _, name := range c.RemovedEndpoints {
		delete(out.Endpoints, name)
	}
	for key, t := range complete.Tables {
		t.Columns = maps.Clone(t.Columns)
		for _, removed := range c.RemovedColumns {
			if name, ok := strings.CutPrefix(removed, key+"."); ok {
				delete(t.Columns, name)
			}
		}
		out.Tables[key] = t
	}
	for key, t := range c.Tables {
		if base, ok := out.Tables[key]; ok {
			maps.Copy(base.Columns, t.Columns)
			base.Indexes = append(slices.Clip(base.Indexes), t.Indexes...)
			t = base
		}
		out.Tables[key] = t
	}
	maps.Copy(out.RateLimits, c.RateLimits)
	return out
}

type endpoint struct {
	Path              string
	Methods           []string
	ServerOnly        bool     `json:"serverOnly"`
	RequireHeaders    bool     `json:"requireHeaders"`
	RequireRequest    bool     `json:"requireRequest"`
	DisableBody       bool     `json:"disableBody"`
	NoStore           bool     `json:"noStore"`
	AllowedMediaTypes []string `json:"allowedMediaTypes"`
	Middleware        []string
	Body, Query       *jsonSchema
}

type table struct {
	Name              string
	Extends           bool
	DisableMigrations bool `json:"disableMigrations"`
	Columns           map[string]column
	Indexes           []struct {
		Fields []string
		Unique bool
	}
}

type column struct {
	Type             any
	Column           string
	Required         bool
	RequiredImplicit bool `json:"requiredImplicit"`
	Unique           bool
	Index            bool
	Sortable         bool
	BigInt           bool `json:"bigint"`
	Hidden           bool
	Input            *bool
	Default          any
	OnUpdate         any `json:"onUpdate"`
	References       *struct {
		Model, Field string
		OnDelete     string `json:"onDelete"`
	}
}

type cookie struct {
	Domain   string
	Path     string
	MaxAge   int64 `json:"maxAge"`
	HTTPOnly bool  `json:"httpOnly"`
	Secure   bool
	SameSite string `json:"sameSite"`
}

// reread decodes a member of the manifest whose type depends on its name.
func reread[T any](t *testing.T, v any) (out T) {
	t.Helper()
	b, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(b, &out, json.MatchCaseInsensitiveNames(true))
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type limit struct {
	Window float64
	Max    int
}

func (l limit) String() string { return fmt.Sprintf("%d in %v s", l.Max, l.Window) }

// errorCode is a message, or an object if the code differs from the key.
type errorCode struct{ Code, Message string }

func (e *errorCode) UnmarshalJSON(b []byte) error {
	if b[0] == '"' {
		return json.Unmarshal(b, &e.Message)
	}
	type plain errorCode
	return json.Unmarshal(b, (*plain)(e), json.MatchCaseInsensitiveNames(true))
}

func load(t *testing.T) *manifest {
	t.Helper()
	var m manifest
	readJSON(t, filepath.Join("..", "upstream", betterauth.UpstreamVersion, "manifest.json"), &m)
	var versions map[string]jsontext.Value
	readJSON(t, "../upstream/versions.json", &versions)
	var track string
	var tracked struct{ Version string }
	if err := errors.Join(json.Unmarshal(versions["track"], &track), json.Unmarshal(versions[track], &tracked, json.MatchCaseInsensitiveNames(true))); err != nil {
		t.Fatal(err)
	}
	if tracked.Version != betterauth.UpstreamVersion {
		t.Errorf("UpstreamVersion is %s, but upstream/versions.json tracks %s", betterauth.UpstreamVersion, tracked.Version)
	}
	return &m
}

func readJSON(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) && filepath.Dir(name) == "." {
		return
	}
	if err == nil {
		err = json.Unmarshal(b, v, json.MatchCaseInsensitiveNames(true))
	}
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// Exceptions.

type exceptions struct {
	pending  map[string][]string          // by part of the manifest
	accepted map[string]map[string]string // the same, with reasons
	mu       sync.Mutex
}

func loadExceptions(t *testing.T) *exceptions {
	e := &exceptions{pending: map[string][]string{}, accepted: map[string]map[string]string{}}
	readJSON(t, "pending.json", &e.pending)
	readJSON(t, "accepted.json", &e.accepted)
	return e
}

func matches(pattern, text string) bool {
	parts := strings.Split(pattern, "*")
	for i, part := range parts {
		parts[i] = regexp.QuoteMeta(part)
	}
	return regexp.MustCompile("^(?s:" + strings.Join(parts, ".*") + ")$").MatchString(text)
}

// report fails the test for differences that no exception covers, and for
// exceptions that cover nothing.
func (c *check) report(t *testing.T, e *exceptions, unit string) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	covers := map[string]int{}
	for _, pattern := range e.pending[unit] {
		covers[pattern] = 0
	}
	for pattern, reason := range e.accepted[unit] {
		covers[pattern] = 0
		if reason == "" {
			t.Errorf("accepted.json: %s: %q has no reason", unit, pattern)
		}
	}
	var open []string
	for _, issue := range c.issues {
		covered := false
		for pattern := range covers {
			if matches(pattern, issue) {
				covers[pattern]++
				covered = true
			}
		}
		if !covered {
			open = append(open, issue)
		}
	}
	if len(open) > 0 {
		t.Errorf("%s: %d differences from Better Auth %s:\n    %s", unit, len(open), betterauth.UpstreamVersion, strings.Join(open, "\n    "))
	}
	var done []string
	for _, pattern := range slices.Sorted(maps.Keys(covers)) {
		if covers[pattern] > 0 {
			continue
		}
		if _, ok := e.accepted[unit][pattern]; ok {
			t.Errorf("accepted.json: %s: %q does not occur, remove it", unit, pattern)
		} else {
			done = append(done, pattern)
		}
	}
	if len(done) == 0 {
		return
	}
	if !*prune {
		t.Errorf("pending.json: %s: done, remove it (or run with -prune):\n    %s", unit, strings.Join(done, "\n    "))
		return
	}
	// Read again, since others may have changed the file.
	pending := map[string][]string{}
	readJSON(t, "pending.json", &pending)
	pending[unit] = slices.DeleteFunc(pending[unit], func(p string) bool { return slices.Contains(done, p) })
	if len(pending[unit]) == 0 {
		delete(pending, unit)
	}
	b, err := json.Marshal(pending, json.Deterministic(true), jsontext.WithIndent("\t"))
	if err == nil {
		err = os.WriteFile("pending.json", append(b, '\n'), 0o644)
	}
	if err != nil {
		t.Error(err)
	}
}
