package scim

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

const (
	mediaType = "application/scim+json"
	basePath  = "/scim/v2/"
)

// intercept answers requests that are no SCIM and brings the others into the
// form the endpoints validate:
//
//   - Attribute names get the letter case of the schema, since RFC 7643, section
//     2.1, makes them case-insensitive.
//   - In a resource, null means that an attribute is not assigned (section 2.5),
//     so these members are dropped. PATCH operations keep them, see expandNulls.
//   - Microsoft Entra ID sends some booleans as strings and an extra schema.
func (p *Plugin) prepare(ctx context.Context, req *http.Request) (*http.Request, error) {
	path := req.URL.EscapedPath()
	if !strings.Contains(path, basePath) {
		return req, nil
	}
	if err := p.requireTransactions(ctx); err != nil {
		return nil, err
	}
	switch req.Method {
	case http.MethodDelete:
		// Some clients announce a body and send none.
		out := req.Clone(ctx)
		out.Body, out.ContentLength = http.NoBody, 0
		return out, nil
	case http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		return req, nil
	}

	media, _, _ := strings.Cut(req.Header.Get("Content-Type"), ";")
	if media = strings.ToLower(strings.TrimSpace(media)); media != "application/json" && media != mediaType {
		return nil, refuse(http.StatusUnsupportedMediaType, "", "SCIM requests must use application/scim+json or application/json")
	}
	var text []byte
	if req.Body != nil {
		var err error
		limited := req.Body
		if p.maxBody >= 0 {
			limited = http.MaxBytesReader(nil, req.Body, p.maxBody)
		}
		text, err = io.ReadAll(limited)
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			return nil, refuse(http.StatusRequestEntityTooLarge, "", "SCIM request body is too large")
		}
		if err != nil {
			return nil, invalid("", "SCIM request body could not be read")
		}
	}
	body, err := jsonx.Parse(text)
	if err != nil {
		return nil, invalid(InvalidSyntax, "SCIM request body must contain valid JSON")
	}
	if r := mutated(req.Method, path); r != nil {
		if body, err = r.normalize(req.Method, body, p.config.AcceptEntraGroupSchema); err != nil {
			return nil, err
		}
		if text, err = jsonx.Stringify(body); err != nil {
			return nil, err
		}
	}
	out := req.Clone(ctx)
	out.Body, out.ContentLength = io.NopCloser(bytes.NewReader(text)), int64(len(text))
	out.Header.Del("Content-Length")
	return out, nil
}

// reply sends an error of this package without calling an endpoint.
func (p *Plugin) reply(w http.ResponseWriter, req *http.Request, err error) {
	e, ok := errors.AsType[*betterauth.Error](err)
	if !ok {
		p.Auth().ServeError(w, req, err)
		return
	}
	res, err := betterauth.JSON(e.Status, e.Extra)
	if err != nil {
		p.Auth().ServeError(w, req, err)
		return
	}
	res.Header.Set("Content-Type", mediaType)
	res.ServeHTTP(w, req)
}

// wrap prepares the requests of directories and sets the media type of the
// answers.
func (p *Plugin) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r, ok := betterauth.RequestFrom(req.Context())
		if !ok {
			next.ServeHTTP(w, req)
			return
		}
		prepared, err := p.prepare(req.Context(), req)
		if err != nil {
			p.reply(w, req, err)
			return
		}
		next.ServeHTTP(&protocolWriter{w, r}, prepared)
	})
}

// protocolWriter sets the media type of responses for directories.
type protocolWriter struct {
	http.ResponseWriter
	r *betterauth.Request
}

func (w *protocolWriter) WriteHeader(status int) {
	if w.r.Value(protocolKey{}) != nil {
		w.Header().Set("Content-Type", mediaType)
	}
	w.ResponseWriter.WriteHeader(status)
}

// mutated returns the resource type a request writes, or nil.
func mutated(method, path string) *resource {
	_, path, _ = strings.CutLast(path, basePath)
	for _, r := range resources {
		id, ok := strings.CutPrefix("/"+path, r.typ.Endpoint)
		collection := id == ""
		single := strings.HasPrefix(id, "/") && len(id) > 1 && !strings.Contains(id[1:], "/")
		if ok && (method == http.MethodPost && collection || method != http.MethodPost && single) {
			return r
		}
	}
	return nil
}

// normalize changes the body of a request that creates, replaces or patches a
// resource. Anything it does not understand stays for the validation to report.
func (r *resource) normalize(method string, body any, acceptMarker bool) (any, error) {
	doc, ok := body.(*jsonx.Object)
	if !ok {
		return body, nil
	}
	if method == http.MethodPatch {
		return doc, r.normalizeOperations(doc)
	}
	doc, err := r.canonical(doc)
	if err != nil {
		return nil, err
	}
	doc = assignedOnly(doc)
	if r == groups {
		return doc, normalizeMarker(doc, acceptMarker && method == http.MethodPost)
	}
	normalizeBooleans(doc)
	return doc, nil
}

func (r *resource) normalizeOperations(doc *jsonx.Object) error {
	if r == groups {
		if err := normalizeMarker(doc, false); err != nil {
			return err
		}
	}
	operations, _ := doc.Get("Operations")
	list, _ := operations.([]any)
	for _, item := range list {
		op, ok := item.(*jsonx.Object)
		if !ok {
			continue
		}
		v, qualified := op.Get("path")
		path, isPath := v.(string)
		value, given := op.Get("value")
		if qualified && !isPath || !given {
			continue
		}
		path = js.TrimSpace(path)
		value, err := r.canonicalValue(path, value)
		if err != nil {
			return err
		}
		if r == users {
			value = normalizeOperation(path, value)
		}
		op.Set("value", value)
	}
	return nil
}

// Attribute names.

// canonical returns a resource with the attribute names of its schemas.
func (r *resource) canonical(doc *jsonx.Object) (*jsonx.Object, error) {
	return rename(doc, func(name string) (string, []Attribute) {
		if r.extension != nil && equalFold(name, r.extension.ID) {
			return r.extension.ID, r.extension.Attributes
		}
		if a := r.attribute(name); a != nil {
			return a.Name, a.SubAttributes
		}
		return name, nil
	})
}

// canonicalValue is canonical for the value of a PATCH operation. The members of
// one without a path may be paths themselves, such as name.givenName.
func (r *resource) canonicalValue(path string, v any) (any, error) {
	if path != "" {
		return canonicalSub(v, r.subAttributes(path))
	}
	doc, ok := v.(*jsonx.Object)
	if !ok {
		return v, nil
	}
	doc, err := r.canonical(doc)
	if err != nil || r == groups {
		return doc, err
	}
	for name, item := range doc.Clone().All() {
		if item, err = canonicalSub(item, r.subAttributes(name)); err != nil {
			return nil, err
		}
		doc.Set(name, item)
	}
	return doc, nil
}

// subAttributes describes the members a value may have at a path.
func (r *resource) subAttributes(path string) []Attribute {
	if r == groups {
		if equalFold(r.unqualified(path), "members") {
			return r.attribute("members").SubAttributes
		}
		return nil
	}
	t, err := resolveUserPath(path)
	switch {
	case err != nil:
		return nil
	case t.root():
		return enterpriseSchema.Attributes
	case t.sub != nil:
		return t.sub.SubAttributes
	}
	return t.attribute.SubAttributes
}

// canonicalSub renames the members of a complex value, or of each in a list.
func canonicalSub(v any, attributes []Attribute) (any, error) {
	if attributes == nil {
		return v, nil
	}
	lookup := func(name string) (string, []Attribute) {
		if a := findAttribute(attributes, name); a != nil {
			return a.Name, a.SubAttributes
		}
		return name, nil
	}
	switch v := v.(type) {
	case *jsonx.Object:
		return rename(v, lookup)
	case []any:
		list := slices.Clone(v)
		for i, item := range list {
			if item, ok := item.(*jsonx.Object); ok {
				renamed, err := rename(item, lookup)
				if err != nil {
					return nil, err
				}
				list[i] = renamed
			}
		}
		return list, nil
	}
	return v, nil
}

// rename returns a copy of doc with the names that lookup returns, applied to
// nested values as well.
func rename(doc *jsonx.Object, lookup func(name string) (string, []Attribute)) (*jsonx.Object, error) {
	out := &jsonx.Object{}
	for name, v := range doc.All() {
		name, sub := lookup(name)
		if _, repeated := out.Get(name); repeated {
			return nil, invalid(InvalidSyntax, name+" appears more than once with different letter case")
		}
		v, err := canonicalSub(v, sub)
		if err != nil {
			return nil, err
		}
		out.Set(name, v)
	}
	return out, nil
}

// Null.

// maxNullDepth is where the search for null ends. Nothing valid is that deep.
const maxNullDepth = 32

// assignedOnly returns a resource without the attributes that are null. A User
// keeps "active", because leaving it out would activate the User.
func assignedOnly(doc *jsonx.Object) *jsonx.Object {
	active, given := doc.Get("active")
	out := withoutNulls(doc, 0).(*jsonx.Object)
	if given && active == nil {
		out.Set("active", nil)
	}
	return out
}

// withoutNulls returns v without members that are null, and without objects that
// held nothing else. Null in a list stays.
func withoutNulls(v any, depth int) any {
	if depth > maxNullDepth {
		return v
	}
	switch v := v.(type) {
	case []any:
		list := make([]any, len(v))
		for i, item := range v {
			list[i] = withoutNulls(item, depth+1)
		}
		return list
	case *jsonx.Object:
		out := &jsonx.Object{}
		for name, item := range v.All() {
			if item == nil {
				continue
			}
			kept := withoutNulls(item, depth+1)
			if o, ok := kept.(*jsonx.Object); ok && o.Len() == 0 && item.(*jsonx.Object).Len() > 0 {
				continue
			}
			out.Set(name, kept)
		}
		return out
	}
	return v
}

// Microsoft Entra ID.

// entraMarker is a schema that the classic provisioning client adds to Groups. It
// has no attributes.
const entraMarker = "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group"

// normalizeMarker removes one marker from the schemas of a Group. If it is not
// accepted it stays, so that validation refuses it.
func normalizeMarker(doc *jsonx.Object, accept bool) error {
	if _, ok := doc.Get(entraMarker); ok {
		return invalid(InvalidValue, "The Microsoft Entra Group compatibility schema cannot contain attributes")
	}
	v, _ := doc.Get("schemas")
	list, _ := v.([]any)
	others := slices.DeleteFunc(slices.Clone(list), func(v any) bool { return v == any(entraMarker) })
	switch removed := len(list) - len(others); {
	case removed == 0 || !accept:
	case removed > 1:
		return invalid(InvalidValue, "The Microsoft Entra Group compatibility schema must not be duplicated")
	default:
		doc.Set("schemas", others)
	}
	return nil
}

// primaryLists are the attributes whose values may be primary.
var primaryLists = []string{"emails", "phoneNumbers", "addresses", "roles", "entitlements"}

// toBoolean returns the boolean that "true" and "false" in any letter case stand
// for, and other values as they are.
func toBoolean(v any) any {
	if s, ok := v.(string); ok {
		switch {
		case equalFold(s, "true"):
			return true
		case equalFold(s, "false"):
			return false
		}
	}
	return v
}

func setBoolean(v any, name string) {
	if o, ok := v.(*jsonx.Object); ok {
		if b, ok := o.Get(name); ok {
			o.Set(name, toBoolean(b))
		}
	}
}

// normalizeBooleans changes active and the primary flags of a User.
func normalizeBooleans(doc *jsonx.Object) {
	setBoolean(doc, "active")
	for _, name := range primaryLists {
		if v, ok := doc.Get(name); ok {
			normalizePrimary(v)
		}
	}
}

// normalizePrimary changes the primary flag of a value, or of each in a list.
func normalizePrimary(v any) {
	setBoolean(v, "primary")
	if list, ok := v.([]any); ok {
		for _, item := range list {
			setBoolean(item, "primary")
		}
	}
}

// normalizeOperation changes the booleans in the value of a PATCH operation.
func normalizeOperation(path string, v any) any {
	if path == "" {
		if doc, ok := v.(*jsonx.Object); ok {
			normalizeBooleans(doc)
		}
		return v
	}
	path = users.unqualified(path)
	if equalFold(path, "active") {
		return toBoolean(v)
	}
	p := parsePath(path)
	if p.malformed || !slices.ContainsFunc(primaryLists, func(name string) bool { return equalFold(name, p.name) }) {
		return v
	}
	switch {
	case equalFold(p.attribute, "primary"):
		return toBoolean(v)
	case p.attribute == "":
		normalizePrimary(v)
	}
	return v
}
