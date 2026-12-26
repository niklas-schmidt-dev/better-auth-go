// Package bind decodes untyped input into structs and validates it.
//
// A struct declares its input with tags. [For] compiles it once into a [Plan],
// which reports bad tags, and the plan decodes every request:
//
//	type SignUpInput struct {
//		Email      string            `json:"email" check:"email" doc:"The email of the user"`
//		Password   string            `json:"password" check:"nonempty"`
//		Image      *string           `json:"image" check:"url"`                // may be missing
//		Nickname   opt.Value[string] `json:"nickname" check:"trim,max=40"`     // may be missing or null
//		Remember   *bool             `json:"rememberMe" default:"true"`
//		Extra      map[string]any    `json:",embed"`                           // all other members
//		DisableURL bool              `query:"disableRedirect" check:"coerce,optional"`
//	}
//
// # Sources
//
// The json tag names a member of the JSON or form body, query a query parameter
// and path a path parameter. Names are case-sensitive. A field without any of
// them is an error, `json:"-"` leaves it out. An optional field may have both a
// json and a query tag, for endpoints that accept a form as well as a URL: the
// parameter then counts if the body leaves the field empty. Embedded structs contribute their
// fields. A map tagged ",embed" collects members without a field, and `query`
// takes that option too. With check:"record" on that map, a body that is no
// object is reported a second time, as the original does for some endpoints.
//
// # Presence
//
// A field is required. It may be missing when it is a pointer, an [opt.Value],
// has a default, or is marked optional. Null is an error except for an
// opt.Value or with nullable. A missing or null field that is no pointer and no
// opt.Value keeps its zero value.
//
// # Constraints
//
// The check tag lists constraints, which run in order. A value with a comma is
// put in single quotes: check:"regex='^[a-z]{1,3}$',max=9".
//
//	optional, required, nullable    presence, see above
//	min=n, max=n, length=n          characters of a string, items of a slice, or
//	nonempty                        the value of a number
//	email, url, ipv4, ipv6          formats; url also trims the value
//	redirecturi, safeurl            netx.CheckRedirectURI and netx.CheckSafeURL
//	regex=e, startswith=s, endswith=s, includes=s
//	trim, lower, upper              change the string for all that follows
//	oneof=a b c                     allowed values. In first place it also takes
//	                                over the type check, as an enum does; write
//	                                string,oneof=... to have a missing value or
//	                                a list reported as such
//	int, positive, nonnegative, gt=n, lt=n
//	coerce                          convert like String(x), Number(x), Boolean(x)
//	single                          a slice that also accepts one bare element
//	unwrap                          a value that may come as a list with one element
//	type=string|number|...          the types an any field accepts: string,
//	                                number, boolean, object, array, null,
//	                                string[] and number[]
//	never                           the member must not exist
//
// The each tag does the same for the elements of a slice or map. The msg tag
// replaces the message of all constraints of a field, and msg.name that of one,
// as in msg.max:"too long" or msg.each:"no".
// For a string, msg.type is the message for a missing value or one of another
// type. The doc tag is a description for
// the API schema, and default a value for a missing field: plain text for a
// string, JSON for anything else.
//
// # Struct options
//
// A field `_ struct{}` with a check tag sets options of the struct: strict
// rejects members without a field, optional allows the whole body to be
// missing, and record makes messages expect a record instead of an object, as
// for an endpoint that takes any members. union and xor make the struct a
// choice between its fields. They are pointers without a name, and decoding
// sets the first one the input fits; xor also rejects input that fits several.
// An embedded choice applies to the same object as the struct around it, or to
// the query parameters when the embedded field is tagged query:",embed".
//
//	type RoleRef struct {
//		_    struct{} `check:"union"`
//		Name *struct{ RoleName string `json:"roleName" check:"nonempty"` }
//		ID   *struct{ RoleID string `json:"roleId" check:"nonempty"` }
//	}
//
// # Own types and rules
//
// A type with a method UnmarshalValue(any) error decodes itself from nil, bool,
// float64, string, []any or map[string]any. A type with Validate() error is
// asked after its fields and constraints are satisfied; [Invalid] points at a
// member. An embedded struct's Validate is found like any promoted method, so a
// struct that declares its own has to call it.
//
// Messages equal those of the validator the JavaScript implementation uses. Only
// problems with members that have no field, and with the members of a map, are
// ordered differently: by name, since Go maps have no order.
package bind

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Unmarshaler is implemented by types that decode themselves.
type Unmarshaler interface{ UnmarshalValue(v any) error }

// Validator is implemented by types with rules that tags cannot express.
type Validator interface{ Validate() error }

// Source is the input of one request.
type Source struct {
	// Body is the decoded JSON body, or the result of [Form].
	Body any
	// HasBody tells a body that is the JSON null from no body. It is implied by
	// a Body that is not nil.
	HasBody bool
	// Query holds query parameters. See [Query].
	Query map[string]any
	// Path holds path parameters.
	Path map[string]string
}

// Query prepares query parameters: a string for one value, a list for several.
func Query(values url.Values) map[string]any {
	if len(values) == 0 {
		return nil
	}
	m := make(map[string]any, len(values))
	for name, list := range values {
		switch len(list) {
		case 0:
		case 1:
			m[name] = list[0]
		default:
			items := make([]any, len(list))
			for i, v := range list {
				items[i] = v
			}
			m[name] = items
		}
	}
	return m
}

// Form prepares a form body. Of several values with one name the last counts.
func Form(values url.Values) map[string]any {
	m := make(map[string]any, len(values))
	for name, list := range values {
		if len(list) > 0 {
			m[name] = list[len(list)-1]
		}
	}
	return m
}

// Plan decodes and validates input for a T. It is safe for concurrent use.
type Plan[T any] struct {
	body  *objectNode // also set for a struct without body members
	value node        // for a T that is not a plain struct
	query *objectNode
	path  *objectNode

	validate *validateNode // T's own rule when it reads several sources
}

// Option adapts a plan to a configuration that is only known at run time.
type Option struct {
	optional []string
	members  *memberOption
}

// Optional lets members of the body be missing that the tags of T require. Their
// fields then keep the zero value.
func Optional(names ...string) Option { return Option{optional: names} }

// For compiles the tags of T.
func For[T any](opts ...Option) (*Plan[T], error) {
	p, err := compile[T]()
	if err != nil {
		return nil, err
	}
	for _, o := range opts {
		for _, name := range o.optional {
			if err := p.makeOptional(name); err != nil {
				return nil, err
			}
		}
		if o.members != nil {
			if err := p.addMembers(o.members); err != nil {
				return nil, err
			}
		}
	}
	return p, nil
}

func (p *Plan[T]) makeOptional(name string) error {
	if p.body != nil {
		for i := range p.body.fields {
			if f := &p.body.fields[i]; f.name == name {
				f.optional, f.omitZero = true, true
				return nil
			}
		}
	}
	return fmt.Errorf("bind: %v has no body member %q", reflect.TypeFor[T](), name)
}

func compile[T any]() (*Plan[T], error) {
	t := reflect.TypeFor[T]()
	c := &compiler{structs: map[reflect.Type]*objectNode{}}
	if t.Kind() != reflect.Struct || isLeaf(t) || structOptions(t).choice() {
		n, err := c.node(t, tags{})
		if err != nil {
			return nil, fmt.Errorf("bind: %v: %w", t, err)
		}
		return &Plan[T]{value: n}, nil
	}
	sources, err := c.object(t)
	if err != nil {
		return nil, fmt.Errorf("bind: %w", err)
	}
	p := &Plan[T]{body: sources[inBody]}
	if q := sources[inQuery]; len(q.fields) > 0 || q.extra != nil || len(q.choices) > 0 {
		p.query = q
	}
	if path := sources[inPath]; len(path.fields) > 0 {
		p.path = path
	}
	if v := p.body.validate; v != nil && (p.query != nil || p.path != nil) {
		p.validate, p.body.validate = v, nil
		if p.body.rules, err = c.bodyRules(t); err != nil {
			return nil, fmt.Errorf("bind: %w", err)
		}
	}
	return p, nil
}

// bodyRules returns the rules of embedded structs that describe the body alone.
// They run with the checks of the body, not after those of all sources. Methods of
// an unexported struct are out of reach.
func (c *compiler) bodyRules(t reflect.Type) ([]rule, error) {
	var rules []rule
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() || !embedsStruct(f) || !validates(f.Type) || structOptions(f.Type).choice() {
			continue
		}
		sources, err := c.object(f.Type)
		if err != nil {
			return nil, err
		}
		if query := sources[inQuery]; len(query.fields) == 0 && query.extra == nil && len(query.choices) == 0 && len(sources[inPath].fields) == 0 {
			rules = append(rules, rule{f.Index, validator(f.Type, nil)})
		}
	}
	return rules, nil
}

// MustFor is [For] for package-level variables. It panics on bad tags.
func MustFor[T any](opts ...Option) *Plan[T] {
	p, err := For[T](opts...)
	if err != nil {
		panic(err)
	}
	return p
}

// ReadsBody reports whether T takes anything from the body.
func (p *Plan[T]) ReadsBody() bool {
	return p.value != nil || len(p.body.fields) > 0 || p.body.extra != nil || len(p.body.choices) > 0 || p.body.options.declared
}

// BodyRequired reports whether a request without a body is an error.
func (p *Plan[T]) BodyRequired() bool {
	return p.ReadsBody() && (p.value != nil || !p.body.options.optional)
}

// Decode decodes and validates a request. The error is an [*Error] for the first
// source with a problem: body, query, then path parameters.
func (p *Plan[T]) Decode(src Source) (*T, error) {
	out := new(T)
	dst := reflect.ValueOf(out).Elem()
	d := decoder{}
	if p.ReadsBody() {
		body := src.Body
		if body == nil && !src.HasBody {
			body = js.Undefined{}
		}
		if err := p.decodeBody(&d, body, dst); err != nil {
			return nil, d.error("body")
		}
	}
	if p.query != nil {
		query := src.Query
		if query == nil {
			query = map[string]any{}
		}
		p.query.decode(&d, query, dst)
		if len(d.issues) > 0 {
			return nil, d.error("query")
		}
	}
	if p.path != nil {
		params := make(map[string]any, len(src.Path))
		for name, v := range src.Path {
			params[name] = v
		}
		p.path.decode(&d, params, dst)
		if len(d.issues) > 0 {
			return nil, d.error("params")
		}
	}
	if p.validate != nil {
		p.validate.run(&d, dst)
		if len(d.issues) > 0 {
			if p.ReadsBody() {
				return nil, d.error("body")
			}
			return nil, d.error("query")
		}
	}
	return out, nil
}

var errInvalid = errors.New("invalid")

func (p *Plan[T]) decodeBody(d *decoder, v any, dst reflect.Value) error {
	if p.value != nil {
		p.value.decode(d, v, dst)
	} else if v != any(js.Undefined{}) || !p.body.options.optional {
		p.body.decode(d, v, dst)
	}
	if len(d.issues) > 0 {
		return errInvalid
	}
	return nil
}

// DecodeValue decodes a value that is no request, such as a stored JSON
// document, with the json tags of T. Paths in the error have no prefix.
func (p *Plan[T]) DecodeValue(v any) (*T, error) {
	out := new(T)
	d := decoder{}
	if err := p.decodeBody(&d, v, reflect.ValueOf(out).Elem()); err != nil {
		return nil, d.error("")
	}
	return out, nil
}

// Encode is the inverse of Decode, so that a call from Go can take the way of a
// request. Nil pointers, absent [opt.Value]s and zero values of optional fields
// and fields with a default are left out.
func (p *Plan[T]) Encode(in *T) (Source, error) {
	src := reflect.ValueOf(in).Elem()
	if p.value != nil {
		body, err := p.value.encode(src)
		return Source{Body: body, HasBody: true}, err
	}
	var out Source
	if p.ReadsBody() {
		body, err := p.body.encodeObject(src)
		if err != nil {
			return Source{}, err
		}
		out.Body = body
	}
	if p.query != nil {
		query, err := p.query.encodeObject(src)
		if err != nil {
			return Source{}, err
		}
		out.Query = query
	}
	if p.path != nil {
		params, err := p.path.encodeObject(src)
		if err != nil {
			return Source{}, err
		}
		out.Path = make(map[string]string, len(params))
		for name, v := range params {
			out.Path[name] = js.String(v)
		}
	}
	return out, nil
}

func sortedKeys(m map[string]any) []string { return slices.Sorted(maps.Keys(m)) }
