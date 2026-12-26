package oauthprovider

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// ServerMetadata is the discovery document of RFC 8414.
type ServerMetadata struct {
	Issuer                       string           `json:"issuer"`
	AuthorizationEndpoint        string           `json:"authorization_endpoint"`
	TokenEndpoint                string           `json:"token_endpoint"`
	JWKSURI                      string           `json:"jwks_uri,omitzero"`
	RegistrationEndpoint         string           `json:"registration_endpoint,omitzero"`
	IntrospectionEndpoint        string           `json:"introspection_endpoint"`
	RevocationEndpoint           string           `json:"revocation_endpoint"`
	Scopes                       []string         `json:"scopes_supported"`
	ResponseTypes                []string         `json:"response_types_supported"`
	ResponseModes                []string         `json:"response_modes_supported"`
	GrantTypes                   []string         `json:"grant_types_supported"`
	AuthMethods                  []string         `json:"token_endpoint_auth_methods_supported"`
	AuthAlgorithms               []jose.Algorithm `json:"token_endpoint_auth_signing_alg_values_supported"`
	IntrospectionAuthMethods     []string         `json:"introspection_endpoint_auth_methods_supported"`
	IntrospectionAuthAlgorithms  []jose.Algorithm `json:"introspection_endpoint_auth_signing_alg_values_supported"`
	RevocationAuthMethods        []string         `json:"revocation_endpoint_auth_methods_supported"`
	RevocationAuthAlgorithms     []jose.Algorithm `json:"revocation_endpoint_auth_signing_alg_values_supported"`
	CodeChallengeMethods         []string         `json:"code_challenge_methods_supported"`
	IssuerInResponse             bool             `json:"authorization_response_iss_parameter_supported"`
	DPoPAlgorithms               []jose.Algorithm `json:"dpop_signing_alg_values_supported"`
	BackchannelLogout            bool             `json:"backchannel_logout_supported"`
	BackchannelLogoutWithSession bool             `json:"backchannel_logout_session_supported"`
	// Front-channel logout needs nothing but the browser.
	FrontchannelLogout            bool   `json:"frontchannel_logout_supported"`
	FrontchannelLogoutWithSession bool   `json:"frontchannel_logout_session_supported"`
	PushEndpoint                  string `json:"pushed_authorization_request_endpoint,omitzero"`
	// RequirePushedRequests is nil if clients cannot push requests.
	RequirePushedRequests *bool `json:"require_pushed_authorization_requests,omitzero"`
	*OpenIDMetadata
	// Extra holds the members of extensions.
	Extra map[string]any `json:",embed"`
}

// OpenIDMetadata holds the additional members of OpenID Connect Discovery.
type OpenIDMetadata struct {
	Claims              []string         `json:"claims_supported"`
	ClaimsParameter     bool             `json:"claims_parameter_supported"`
	UserInfoEndpoint    string           `json:"userinfo_endpoint"`
	SubjectTypes        []string         `json:"subject_types_supported"`
	ACRValues           []string         `json:"acr_values_supported"`
	IDTokenAlgorithms   []jose.Algorithm `json:"id_token_signing_alg_values_supported"`
	EndSessionEndpoint  string           `json:"end_session_endpoint"`
	RequestParameter    bool             `json:"request_parameter_supported"`
	RequestURIParameter bool             `json:"request_uri_parameter_supported"`
	Prompts             []string         `json:"prompt_values_supported"`
}

// ServerMetadata returns the discovery document of RFC 8414 for a request.
func (p *Plugin) ServerMetadata(ctx context.Context, r *betterauth.Request) (ServerMetadata, error) {
	return p.metadata(ctx, r, p.isOpenID())
}

// OpenIDMetadata returns the document of OpenID Connect Discovery for a request.
func (p *Plugin) OpenIDMetadata(ctx context.Context, r *betterauth.Request) (ServerMetadata, error) {
	return p.metadata(ctx, r, true)
}

// metadata returns the discovery document of an OpenID provider or a plain
// authorization server.
func (p *Plugin) metadata(ctx context.Context, r *betterauth.Request, openID bool) (ServerMetadata, error) {
	c := &p.config
	methods := c.Advertised.AuthMethods
	for _, m := range methods {
		if m != authNone && !slices.Contains(p.authMethods(), m) {
			return ServerMetadata{}, fmt.Errorf("oauthprovider: Advertised.AuthMethods lists %q, which nothing supports", m)
		}
	}
	if methods == nil {
		if methods = p.authMethods(); c.Registration.Anonymous || len(p.discoveries()) > 0 {
			methods = append([]string{authNone}, methods...)
		}
	}
	revocation := p.authMethods()
	if slices.Contains(methods, authNone) {
		revocation = append([]string{authNone}, revocation...)
	}
	scopes := c.Advertised.Scopes
	if scopes == nil {
		scopes = c.Scopes
	}
	m := ServerMetadata{
		Issuer: p.issuer(r), AuthorizationEndpoint: endpointURL(r, pathAuthorize), TokenEndpoint: endpointURL(r, pathToken),
		IntrospectionEndpoint: endpointURL(r, pathIntrospect), RevocationEndpoint: endpointURL(r, pathRevoke), Scopes: scopes,
		ResponseTypes: []string{}, ResponseModes: []string{"query"}, GrantTypes: p.grantTypes(), AuthMethods: methods,
		AuthAlgorithms: assertionAlgorithms, IntrospectionAuthMethods: p.authMethods(), IntrospectionAuthAlgorithms: assertionAlgorithms,
		RevocationAuthMethods: revocation, RevocationAuthAlgorithms: assertionAlgorithms, CodeChallengeMethods: []string{"S256"},
		IssuerInResponse: true, DPoPAlgorithms: p.dpopAlgorithms(),
		BackchannelLogout: !c.OpaqueTokens, BackchannelLogoutWithSession: !c.OpaqueTokens,
		FrontchannelLogout: true, FrontchannelLogoutWithSession: true,
	}
	if p.pushes() {
		m.PushEndpoint, m.RequirePushedRequests = endpointURL(r, pathPush), &c.PushedRequests.Required
	}
	if slices.Contains(m.GrantTypes, oauth.GrantAuthorizationCode) {
		m.ResponseTypes = []string{"code"}
	}
	if c.Registration.Enabled {
		m.RegistrationEndpoint = endpointURL(r, pathRegister)
	}
	if !c.OpaqueTokens {
		keys := p.jwt.Config().Keys
		if m.JWKSURI = keys.RemoteURL; m.JWKSURI == "" {
			m.JWKSURI = endpointURL(r, keys.Path)
		}
	}
	if openID {
		m.OpenIDMetadata = &OpenIDMetadata{
			Claims: p.supportedClaims(), ClaimsParameter: true, UserInfoEndpoint: endpointURL(r, pathUserInfo),
			SubjectTypes: []string{subjectPublic}, ACRValues: p.acrValues(), IDTokenAlgorithms: p.idTokenAlgorithms(),
			EndSessionEndpoint: endpointURL(r, pathEndSession), Prompts: []string{promptLogin, promptConsent, promptCreate, promptSelectAccount, promptNone},
		}
		if c.PairwiseSecret != "" {
			m.SubjectTypes = append(m.SubjectTypes, subjectPairwise)
		}
	}
	err := p.extendMetadata(ctx, &m)
	return m, err
}

// extendMetadata adds what extensions contribute. The members of the provider are
// taken. Then come those of client discoveries, of which the last one counts. Lists that
// several extensions contribute are united, and of other values the first one counts.
func (p *Plugin) extendMetadata(ctx context.Context, m *ServerMetadata) error {
	if len(p.extensions) == 0 {
		return nil
	}
	document, err := objectOf(m)
	if err != nil {
		return err
	}
	ignored := func(e *Extension, name, reason string) {
		p.warnOnce(ctx, metadataWarning{m.OpenIDMetadata != nil, name, p.nameOf(e)}, reason)
	}
	m.Extra = map[string]any{}
	owners := map[string]*Extension{}
	provided := maps.Clone(document)
	for _, name := range []string{"jwks_uri", "registration_endpoint"} {
		provided[name] = nil // also without a value
	}
	for _, e := range p.extensions {
		for _, d := range e.Discoveries {
			for _, name := range slices.Sorted(maps.Keys(d.Metadata)) {
				if _, taken := provided[name]; taken {
					ignored(e, name, "the provider sets it")
					continue
				}
				m.Extra[name], document[name] = d.Metadata[name], d.Metadata[name]
			}
		}
	}
	discovered := maps.Clone(m.Extra)
	for _, e := range p.extensions {
		if e.Metadata == nil {
			continue
		}
		more, err := e.Metadata(ctx, MetadataInput{OpenID: m.OpenIDMetadata != nil, Document: document})
		if err != nil {
			return err
		}
		for _, name := range slices.Sorted(maps.Keys(more)) {
			_, byProvider := provided[name]
			_, byDiscovery := discovered[name]
			owner := owners[name]
			switch list, isList := unitedLists(m.Extra[name], more[name]); {
			case byProvider:
				ignored(e, name, "the provider sets it")
			case byDiscovery:
				ignored(e, name, "a client discovery sets it")
			case owner == nil:
				m.Extra[name], owners[name] = more[name], e
			case isList:
				m.Extra[name] = list
			default:
				ignored(e, name, p.nameOf(owner)+" sets it")
			}
		}
	}
	return nil
}

// objectOf returns the members a value has as JSON.
func objectOf(v any) (map[string]any, error) {
	b, err := jsonx.Marshal(v)
	if err != nil {
		return nil, err
	}
	var o map[string]any
	return o, jsonx.Unmarshal(b, &o)
}

// unitedLists returns the values of two lists without repetitions. It reports false if
// one of them is no list.
func unitedLists(a, b any) ([]any, bool) {
	var out []any
	for _, v := range []any{a, b} {
		list := reflect.ValueOf(v)
		if list.Kind() != reflect.Slice {
			return nil, false
		}
		for i := range list.Len() {
			item := list.Index(i).Interface()
			if !slices.ContainsFunc(out, func(known any) bool { return reflect.DeepEqual(known, item) }) {
				out = append(out, item)
			}
		}
	}
	return out, true
}

// metadataWarning is a member of a discovery document that an extension cannot set. The
// documents are built for every request, and the log mentions it once.
type metadataWarning struct {
	openID            bool
	member, extension string
}

func (p *Plugin) warnOnce(ctx context.Context, w metadataWarning, reason string) {
	if _, known := p.warned.LoadOrStore(w, true); !known {
		p.Auth().Logger().WarnContext(ctx, "an OAuth provider extension contributes metadata that is ignored",
			"extension", w.extension, "member", w.member, "reason", reason)
	}
}

// nameOf describes an extension in messages.
func (p *Plugin) nameOf(e *Extension) string { return extensionName(p.extensions, e) }

func (p *Plugin) isOpenID() bool { return slices.Contains(p.config.Scopes, scopeOpenID) }

func (p *Plugin) serverConfig(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (ServerMetadata, error) {
	return p.ServerMetadata(ctx, r)
}

func (p *Plugin) openIDConfig(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (ServerMetadata, error) {
	if !p.isOpenID() {
		return ServerMetadata{}, bare(http.StatusNotFound)
	}
	return p.OpenIDMetadata(ctx, r)
}

const (
	pathServerMetadata = "/.well-known/oauth-authorization-server"
	pathOpenIDConfig   = "/.well-known/openid-configuration"
	metadataCaching    = "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400"
)

// serveMetadata answers requests for the discovery documents at their paths,
// which are partly outside of the base path. RFC 8414 puts the path of the issuer
// behind the well-known one, OpenID Connect Discovery before it.
func (p *Plugin) serveMetadata(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r, ok := betterauth.RequestFrom(req.Context())
		if !ok || !p.atMetadata(req, r) {
			next.ServeHTTP(w, req)
			return
		}
		res, err := MetadataResponse(req.Method, func() (any, error) { return p.metadata(req.Context(), r, p.isOpenID()) })
		if err != nil {
			p.Auth().ServeError(w, req, err)
			return
		}
		res.ServeHTTP(w, req)
	})
}

func (p *Plugin) atMetadata(req *http.Request, r *betterauth.Request) bool {
	path := req.URL.EscapedPath()
	if !strings.Contains(path, "/.well-known/") {
		return false
	}
	if p.Auth().Config().Advanced.IgnoreTrailingSlash {
		path = strings.TrimRight(path, "/")
	}
	issuerPath := ""
	for _, candidate := range []string{p.configuredIssuer(r), r.BaseURL()} {
		if u, err := netx.ParseURL(candidate); err == nil {
			issuerPath = strings.TrimSuffix(u.Path, "/")
			break
		}
	}
	return p.isOpenID() && path == issuerPath+pathOpenIDConfig || path == pathServerMetadata+issuerPath || path == issuerPath+pathServerMetadata
}

// MetadataResponse answers a request for a discovery document. Only GET and HEAD
// are allowed.
func MetadataResponse(method string, document func() (any, error)) (*betterauth.Response, error) {
	if method != http.MethodGet && method != http.MethodHead {
		return &betterauth.Response{Status: http.StatusMethodNotAllowed, Header: http.Header{"Allow": {"GET, HEAD"}}}, nil
	}
	doc, err := document()
	if err != nil {
		return nil, err
	}
	res, err := betterauth.JSON(http.StatusOK, doc)
	if err != nil {
		return nil, err
	}
	res.Header.Set("Cache-Control", metadataCaching)
	if method == http.MethodHead {
		res.Body = nil
	}
	return res, nil
}

// MetadataHandler serves the document of RFC 8414. The server answers requests at
// the well-known paths by itself if it gets them:
//
//	mux.Handle("/.well-known/", auth)
//
// Use this handler to serve it elsewhere. A Cache-Control header that is already
// set stays.
func (p *Plugin) MetadataHandler() http.Handler { return p.metadataHandler(p.API.ServerMetadata) }

// OpenIDHandler is [Plugin.MetadataHandler] for openid-configuration.
func (p *Plugin) OpenIDHandler() http.Handler { return p.metadataHandler(p.API.OpenIDMetadata) }

func (p *Plugin) metadataHandler(e *betterauth.Endpoint[betterauth.None, ServerMetadata]) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		res, err := MetadataResponse(req.Method, func() (any, error) {
			return e.Call(req.Context(), betterauth.None{}, betterauth.WithRequest(req))
		})
		if err != nil {
			status := http.StatusInternalServerError
			if e, ok := err.(*betterauth.Error); ok && e.Status != 0 {
				status = e.Status
			} else {
				p.Auth().Logger().ErrorContext(req.Context(), "failed to build the OAuth server metadata", "error", err)
			}
			w.WriteHeader(status)
			return
		}
		for name, v := range res.Header {
			if name != "Cache-Control" || w.Header().Get(name) == "" {
				w.Header()[name] = v
			}
		}
		w.WriteHeader(res.Status)
		_, _ = w.Write(res.Body)
	})
}
