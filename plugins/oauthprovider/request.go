package oauthprovider

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// ResourceURI is a resource indicator (RFC 8707): an absolute URI without a
// fragment. Any scheme will do, since only configured resources are accepted.
type ResourceURI string

// UnmarshalValue implements bind.Unmarshaler.
func (u *ResourceURI) UnmarshalValue(v any) error {
	s, _ := v.(string)
	if _, err := netx.ParseURL(s); err != nil {
		return errors.New("resource must be an absolute URI")
	}
	*u = ResourceURI(s)
	return nil
}

// Validate implements bind.Validator.
func (u ResourceURI) Validate() error {
	switch parsed, err := netx.ParseURL(string(u)); {
	case err != nil:
		return errors.New("resource must be an absolute URI")
	case strings.Contains(string(u), "#"):
		return errors.New("resource must not contain a fragment")
	case parsed.Scheme == "javascript", parsed.Scheme == "data", parsed.Scheme == "vbscript":
		return errors.New("resource cannot use javascript:, data:, or vbscript: scheme")
	}
	return nil
}

// Resources is a resource parameter. One value encodes as a string.
type Resources []ResourceURI

// MarshalJSONTo implements json.MarshalerTo.
func (l Resources) MarshalJSONTo(enc *jsontext.Encoder) error {
	if len(l) == 1 {
		return enc.WriteToken(jsontext.String(string(l[0])))
	}
	return json.MarshalEncode(enc, []ResourceURI(l))
}

// list returns the identifiers, or nil without any.
func (l Resources) list() []string {
	if len(l) == 0 {
		return nil
	}
	out := make([]string, len(l))
	for i, u := range l {
		out[i] = string(u)
	}
	return out
}

// MaxAge is the max_age parameter in seconds.
type MaxAge int64

// UnmarshalValue implements bind.Unmarshaler.
func (m *MaxAge) UnmarshalValue(v any) error {
	var n float64
	switch v := v.(type) {
	case float64:
		n = v
	case string:
		if v = js.TrimSpace(v); v == "" {
			return errors.New("Too small: expected string to have >=1 characters")
		}
		n = js.ParseNumber(v)
	default:
		return errors.New("Invalid input")
	}
	if n < 0 || n != math.Trunc(n) || n > 1<<53 {
		return errors.New("max_age must be a non-negative integer")
	}
	*m = MaxAge(n)
	return nil
}

var promptValues = []string{promptNone, promptConsent, promptLogin, promptCreate, promptSelectAccount}

const (
	promptNone          = "none"
	promptConsent       = "consent"
	promptLogin         = "login"
	promptCreate        = "create"
	promptSelectAccount = "select_account"
)

// Prompt is the prompt parameter, a list separated by spaces.
type Prompt string

// Has reports whether the list contains a value.
func (p *Prompt) Has(value string) bool { return p != nil && slices.Contains(p.list(), value) }

// list leaves out all white space around the values. A value that Validate
// accepts must have its effect.
func (p *Prompt) list() []string {
	list := strings.Split(string(*p), " ")
	for i := range list {
		list[i] = js.TrimSpace(list[i])
	}
	return slices.DeleteFunc(list, func(s string) bool { return s == "" })
}

// Validate implements bind.Validator.
func (p *Prompt) Validate() error {
	list := p.list()
	if len(list) == 0 {
		return errors.New("prompt must include at least one value")
	}
	var errs []error
	for _, value := range list {
		if !slices.Contains(promptValues, value) {
			errs = append(errs, bind.Invalid("unsupported prompt value: "+value))
		}
	}
	if slices.Contains(list, promptNone) && slices.ContainsFunc(list, func(s string) bool {
		return s != promptNone && slices.Contains(promptValues, s)
	}) {
		errs = append(errs, bind.Invalid("prompt=none cannot be combined with other prompt values"))
	}
	return errors.Join(errs...)
}

// AuthorizationRequest holds the parameters of an authorization request (RFC
// 6749 §4.1.1, OpenID Connect Core §3.1.2.1 and extensions). nil means that a
// parameter was not sent.
type AuthorizationRequest struct {
	ResponseType *string `json:"response_type,omitzero" check:"string,oneof=code"`
	// Request is an OpenID request object, which is refused.
	Request             *string   `json:"request,omitzero"`
	RequestURI          *string   `json:"request_uri,omitzero"`
	RedirectURI         *string   `json:"redirect_uri,omitzero" check:"redirecturi"`
	Scope               *string   `json:"scope,omitzero"`
	State               *string   `json:"state,omitzero"`
	ClientID            string    `json:"client_id" check:"nonempty" msg.nonempty:"client_id is required"`
	Prompt              *Prompt   `json:"prompt,omitzero"`
	Display             *string   `json:"display,omitzero"`
	UILocales           *string   `json:"ui_locales,omitzero"`
	MaxAge              *MaxAge   `json:"max_age,omitzero"`
	ACRValues           *string   `json:"acr_values,omitzero"`
	LoginHint           *string   `json:"login_hint,omitzero"`
	IDTokenHint         *string   `json:"id_token_hint,omitzero"`
	CodeChallenge       *string   `json:"code_challenge,omitzero"`
	CodeChallengeMethod *string   `json:"code_challenge_method,omitzero" check:"string,oneof=S256"`
	Nonce               *string   `json:"nonce,omitzero"`
	Claims              any       `json:"claims,omitzero" check:"type=string|object,optional" msg.type:"Invalid input"`
	DPoPThumbprint      *string   `json:"dpop_jkt,omitzero" check:"regex=^[A-Za-z0-9_-]{43}$" msg.regex:"dpop_jkt must be a base64url-encoded SHA-256 JWK thumbprint"`
	Resource            Resources `json:"resource,omitzero" check:"single,min=1,optional" each:"type=string"`
	// Extra holds all other parameters.
	Extra map[string]any `json:",embed"`
}

var authorizationPlan = bind.MustFor[AuthorizationRequest]()

// scopes returns the requested scopes and whether the parameter was sent.
func (q *AuthorizationRequest) scopes() ([]string, bool) {
	if q.Scope == nil {
		return nil, false
	}
	return scopeList(*q.Scope), true
}

// scopeList splits a scope parameter. It never returns nil.
func scopeList(s string) []string {
	return slices.DeleteFunc(strings.Split(s, " "), func(s string) bool { return s == "" })
}

// params returns the request as query parameters.
func (q *AuthorizationRequest) params() netx.Query {
	var out netx.Query
	add := func(name string, v *string) {
		if v != nil {
			out.Add(name, *v)
		}
	}
	add("response_type", q.ResponseType)
	add("request", q.Request)
	add("request_uri", q.RequestURI)
	add("redirect_uri", q.RedirectURI)
	add("scope", q.Scope)
	add("state", q.State)
	out.Add("client_id", q.ClientID)
	add("prompt", (*string)(q.Prompt))
	add("display", q.Display)
	add("ui_locales", q.UILocales)
	if q.MaxAge != nil {
		out.Add("max_age", strconv.FormatInt(int64(*q.MaxAge), 10))
	}
	add("acr_values", q.ACRValues)
	add("login_hint", q.LoginHint)
	add("id_token_hint", q.IDTokenHint)
	add("code_challenge", q.CodeChallenge)
	add("code_challenge_method", q.CodeChallengeMethod)
	add("nonce", q.Nonce)
	switch v := q.Claims.(type) {
	case nil:
	case string:
		out.Add("claims", v)
	default:
		if b, err := jsonx.Marshal(v); err == nil {
			out.Add("claims", string(b))
		}
	}
	add("dpop_jkt", q.DPoPThumbprint)
	for _, u := range q.Resource {
		out.Add("resource", string(u))
	}
	for _, name := range slices.Sorted(maps.Keys(q.Extra)) {
		switch v := q.Extra[name].(type) {
		case nil:
		case []any:
			for _, v := range v {
				out.Add(name, js.String(v))
			}
		default:
			out.Add(name, js.String(v))
		}
	}
	return out
}

// CodeGrant is what an authorization code stands for. It is stored as the value
// of a verification.
type CodeGrant struct {
	Request     AuthorizationRequest
	UserID      string
	SessionID   string
	ReferenceID string
	// Resources the user has consented to.
	Resources []string
	// AuthTime is in milliseconds.
	AuthTime int64
	// AuthContext is that of the approval.
	AuthContext AuthContext
	// ServerData is CodeInput.ServerData.
	ServerData map[string]any
}

type codeGrantJSON struct {
	Type        string         `json:"type"`
	Query       jsontext.Value `json:"query"`
	UserID      string         `json:"userId"`
	SessionID   string         `json:"sessionId"`
	ReferenceID *string        `json:"referenceId,omitzero"`
	AuthTime    *float64       `json:"authTime,omitzero"`
	ACR         *string        `json:"acr,omitzero"`
	AMR         []string       `json:"amr,omitzero"`
	Resource    *[]string      `json:"resource,omitzero"`
	ServerData  map[string]any `json:"serverContext,omitzero"`
}

func (g *CodeGrant) encode() (string, error) {
	query, err := jsonx.Marshal(&g.Request)
	if err != nil {
		return "", err
	}
	authTime, resources := float64(g.AuthTime), g.Resources
	if resources == nil {
		resources = []string{}
	}
	b, err := jsonx.Marshal(codeGrantJSON{
		Type: "authorization_code", Query: query, UserID: g.UserID, SessionID: g.SessionID,
		ReferenceID: ptr(g.ReferenceID), AuthTime: &authTime, ACR: ptr(g.AuthContext.ACR), AMR: g.AuthContext.AMR,
		Resource: &resources, ServerData: g.ServerData,
	})
	return string(b), err
}

var errMalformedGrant = errors.New("malformed verification value")

func decodeGrant(value string) (*CodeGrant, error) {
	var v codeGrantJSON
	if err := jsonx.Unmarshal([]byte(value), &v); err != nil || v.Type != "authorization_code" || v.UserID == "" || v.SessionID == "" {
		return nil, errMalformedGrant
	}
	tree, err := jsonx.Decode(v.Query)
	if err != nil {
		return nil, errMalformedGrant
	}
	request, err := authorizationPlan.DecodeValue(tree)
	if err != nil || request.Claims != nil && parseClaims(request.Claims) == nil {
		return nil, errMalformedGrant
	}
	g := &CodeGrant{
		Request: *request, UserID: v.UserID, SessionID: v.SessionID, ReferenceID: text(v.ReferenceID),
		AuthContext: AuthContext{ACR: text(v.ACR), AMR: v.AMR}, ServerData: v.ServerData,
	}
	if v.AuthTime != nil {
		g.AuthTime = int64(*v.AuthTime)
	}
	if v.Resource != nil {
		g.Resources = *v.Resource
	}
	if len(g.Resources) == 0 {
		g.Resources = request.Resource.list()
	}
	return g, nil
}
