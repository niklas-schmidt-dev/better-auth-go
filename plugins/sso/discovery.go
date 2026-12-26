package sso

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// DiscoveryCode classifies a DiscoveryError. It is the code of the response.
type DiscoveryCode string

const (
	// DiscoveryTimeout and DiscoveryNotFound are about the request for the
	// document, and DiscoveryUnexpectedFailure is anything else that went wrong
	// with it.
	DiscoveryTimeout           DiscoveryCode = "discovery_timeout"
	DiscoveryNotFound          DiscoveryCode = "discovery_not_found"
	DiscoveryUnexpectedFailure DiscoveryCode = "discovery_unexpected_error"
	// DiscoveryInvalidJSON is a document that cannot be read, DiscoveryIncomplete
	// one without a required member, and DiscoveryIssuerMismatch that of another
	// issuer.
	DiscoveryInvalidJSON    DiscoveryCode = "discovery_invalid_json"
	DiscoveryIncomplete     DiscoveryCode = "discovery_incomplete"
	DiscoveryIssuerMismatch DiscoveryCode = "issuer_mismatch"
	// DiscoveryInvalidURL is an endpoint that is no HTTP URL.
	DiscoveryInvalidURL DiscoveryCode = "discovery_invalid_url"
	// DiscoveryUntrustedOrigin is an endpoint whose origin is not in the trusted
	// origins of the server, and DiscoveryPrivateHost one in a private network.
	DiscoveryUntrustedOrigin DiscoveryCode = "discovery_untrusted_origin"
	DiscoveryPrivateHost     DiscoveryCode = "discovery_private_host"
	// DiscoveryRedirect is an endpoint that redirects, which is not followed.
	DiscoveryRedirect DiscoveryCode = "oidc_endpoint_redirect"
	// DiscoveryUnsupportedAuth is a provider without a method of client
	// authentication that this server knows.
	DiscoveryUnsupportedAuth DiscoveryCode = "unsupported_token_auth_method"
)

// DiscoveryError is an endpoint of an OpenID Connect provider that cannot be
// used, or a discovery document.
type DiscoveryError struct {
	Code DiscoveryCode
	// Message is shown to whoever registers the provider.
	Message string
	Err     error
}

func (e *DiscoveryError) Error() string { return "sso: " + string(e.Code) + ": " + e.Message }

// Unwrap returns the cause.
func (e *DiscoveryError) Unwrap() error { return e.Err }

// response returns the answer for the client. Other errors pass.
func discoveryResponse(err error) error {
	e, ok := errors.AsType[*DiscoveryError](err)
	if !ok {
		return err
	}
	status, prefix := http.StatusBadRequest, ""
	switch e.Code {
	case DiscoveryTimeout:
		status, prefix = http.StatusBadGateway, "OIDC discovery timed out: "
	case DiscoveryUnexpectedFailure:
		status, prefix = http.StatusBadGateway, "OIDC discovery failed: "
	case DiscoveryNotFound:
		prefix = "OIDC discovery endpoint not found. The issuer may not support OIDC discovery, or the URL is incorrect. "
	case DiscoveryInvalidURL:
		prefix = "Invalid OIDC endpoint URL: "
	case DiscoveryUntrustedOrigin:
		prefix = "Untrusted OIDC discovery URL: "
	case DiscoveryInvalidJSON:
		prefix = "OIDC discovery returned invalid data: "
	case DiscoveryIncomplete:
		prefix = "OIDC discovery document is missing required fields: "
	case DiscoveryIssuerMismatch:
		prefix = "OIDC issuer mismatch: "
	case DiscoveryUnsupportedAuth:
		prefix = "Incompatible OIDC provider: "
	}
	return newError(status, string(e.Code), prefix+e.Message).Because(e)
}

func parseEndpoint(name, endpoint string) (*netx.URL, error) {
	u, err := netx.ParseURL(endpoint)
	if err != nil {
		return nil, &DiscoveryError{Code: DiscoveryInvalidURL, Message: fmt.Sprintf("The url %q must be valid: %s", name, endpoint)}
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, &DiscoveryError{Code: DiscoveryInvalidURL, Message: fmt.Sprintf("The url %q must use the http or https supported protocols: %s", name, endpoint)}
	}
	return u, nil
}

// discoveryURL returns where the document of an issuer is.
func discoveryURL(issuer string) string {
	return strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
}

const discoveryLimit = 10 * time.Second

// discover fills in the endpoints that known lacks from the discovery document
// of the issuer. It goes to known.DiscoveryURL, if that is set. All of them
// need a trusted origin.
func (p *Plugin) discover(ctx context.Context, issuer string, known *OIDCConfig, trusts func(string) bool) (*OIDCConfig, error) {
	c := *known
	if c.DiscoveryURL == "" {
		c.DiscoveryURL = discoveryURL(issuer)
	}
	u, err := parseEndpoint(discoveryEndpoint, c.DiscoveryURL)
	if err != nil {
		return nil, err
	}
	if !trusts(u.String()) {
		return nil, &DiscoveryError{Code: DiscoveryUntrustedOrigin, Message: fmt.Sprintf("The main discovery endpoint \"%s\" is not trusted by your trusted origins configuration.", u)}
	}
	doc, err := p.fetchDiscovery(ctx, c.DiscoveryURL, trusts)
	if err != nil {
		return nil, err
	}
	found, err := readDiscovery(doc, issuer, trusts)
	if err != nil {
		return nil, err
	}
	c.Issuer = cmp.Or(c.Issuer, found.Issuer)
	c.Endpoints = c.Endpoints.Or(found.Endpoints)
	c.TokenEndpointAuth = cmp.Or(c.TokenEndpointAuth, found.TokenEndpointAuth)
	return &c, nil
}

func (p *Plugin) fetchDiscovery(ctx context.Context, url string, trusts func(string) bool) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, discoveryLimit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, &DiscoveryError{Code: DiscoveryUnexpectedFailure, Message: "Unexpected error during discovery: invalid request", Err: err}
	}
	res, err := oauth.Fetcher{Client: p.fetch.clientFor(discoveryEndpoint, trusts)}.Do(req)
	timeout := func(err error) error {
		return &DiscoveryError{Code: DiscoveryTimeout, Message: "Discovery request timed out", Err: err}
	}
	if err != nil {
		if e, ok := errors.AsType[*DiscoveryError](err); ok {
			return nil, e
		}
		if t, ok := errors.AsType[interface {
			error
			Timeout() bool
		}](err); ok && t.Timeout() || errors.Is(err, context.DeadlineExceeded) {
			return nil, timeout(err)
		}
		// The cause could tell about the network of this server.
		return nil, &DiscoveryError{Code: DiscoveryUnexpectedFailure, Message: "Unexpected error during discovery: fetch failed", Err: err}
	}
	switch {
	case res.StatusCode == http.StatusNotFound:
		return nil, &DiscoveryError{Code: DiscoveryNotFound, Message: "Discovery endpoint not found"}
	case res.StatusCode == http.StatusRequestTimeout:
		return nil, timeout(nil)
	case !res.OK():
		return nil, &DiscoveryError{Code: DiscoveryUnexpectedFailure, Message: "Unexpected discovery error: " + http.StatusText(res.StatusCode)}
	case len(strings.TrimSpace(string(res.Body))) == 0:
		return nil, &DiscoveryError{Code: DiscoveryInvalidJSON, Message: "Discovery endpoint returned an empty response"}
	}
	doc, err := jsonx.Decode(bytes.TrimPrefix(res.Body, []byte("\ufeff")))
	if err != nil {
		return nil, &DiscoveryError{Code: DiscoveryInvalidJSON, Message: "Discovery endpoint returned invalid JSON", Err: err}
	}
	members, _ := doc.(map[string]any)
	return members, nil
}

// readDiscovery checks a discovery document and returns what it says.
func readDiscovery(doc map[string]any, issuer string, trusts func(string) bool) (*OIDCConfig, error) {
	str := func(name string) string { s, _ := doc[name].(string); return s }
	var missing []string
	for _, name := range []string{"issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"} {
		if str(name) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return nil, &DiscoveryError{Code: DiscoveryIncomplete, Message: "Discovery document is missing required fields: " + strings.Join(missing, ", ")}
	}
	if str("issuer") != issuer {
		return nil, &DiscoveryError{Code: DiscoveryIssuerMismatch, Message: fmt.Sprintf(`Discovered issuer "%s" does not match configured issuer "%s"`, str("issuer"), issuer)}
	}
	c := &OIDCConfig{Issuer: issuer, TokenEndpointAuth: chooseAuth(doc["token_endpoint_auth_methods_supported"])}
	unused := ""
	for _, e := range []struct {
		name string
		to   *string
	}{
		{"token_endpoint", &c.TokenURL}, {"authorization_endpoint", &c.AuthorizationURL}, {"jwks_uri", &c.KeysURL},
		{"userinfo_endpoint", &c.UserInfoURL},
		{"revocation_endpoint", &unused}, {"end_session_endpoint", &unused}, {"introspection_endpoint", &unused},
	} {
		if str(e.name) == "" {
			continue
		}
		u, err := resolveEndpoint(e.name, str(e.name), issuer)
		if err != nil {
			return nil, err
		}
		if !trusts(u) {
			return nil, &DiscoveryError{Code: DiscoveryUntrustedOrigin, Message: fmt.Sprintf(`The %s "%s" is not trusted by your trusted origins configuration.`, e.name, u)}
		}
		*e.to = u
	}
	return c, nil
}

// resolveEndpoint returns an endpoint of a discovery document as an absolute
// URL. Some providers publish paths below the issuer.
func resolveEndpoint(name, endpoint, issuer string) (string, error) {
	if u, err := parseEndpoint(name, endpoint); err == nil {
		return u.String(), nil
	}
	base, err := parseEndpoint(name, issuer)
	if err != nil {
		return "", err
	}
	u, err := parseEndpoint(name, base.Origin()+strings.TrimRight(base.Path, "/")+"/"+strings.TrimLeft(endpoint, "/"))
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

// chooseAuth selects how to authenticate at the token endpoint. private_key_jwt
// is only chosen if there is nothing else, since it needs a key.
func chooseAuth(supported any) oauth.AuthMethod {
	list, _ := supported.([]any)
	for _, method := range []oauth.AuthMethod{oauth.AuthBasic, oauth.AuthPost, oauth.AuthPrivateKeyJWT} {
		if slices.ContainsFunc(list, func(v any) bool { return js.String(v) == string(method) }) {
			return method
		}
	}
	return oauth.AuthBasic
}

// checkEndpoints refuses internal hosts in the endpoints that are set.
func (c *OIDCConfig) checkEndpoints(trusts func(string) bool, names ...string) error {
	for _, e := range []struct{ name, url string }{
		{authorizationEndpoint, c.AuthorizationURL}, {tokenEndpoint, c.TokenURL}, {userInfoEndpoint, c.UserInfoURL},
		{jwksEndpoint, c.KeysURL}, {discoveryEndpoint, c.DiscoveryURL},
	} {
		if e.url == "" || len(names) > 0 && !slices.Contains(names, e.name) {
			continue
		}
		if err := checkEndpoint(e.name, e.url, trusts); err != nil {
			return err
		}
	}
	return nil
}

// complete returns the configuration with all endpoints a flow needs. Providers
// that were stored without some are discovered at every sign-in.
func (p *Plugin) complete(ctx context.Context, r *betterauth.Request, provider *Provider, c *OIDCConfig) (*OIDCConfig, error) {
	if c.TokenURL == "" || c.KeysURL == "" || c.AuthorizationURL == "" {
		var err error
		if c, err = p.discover(ctx, provider.Issuer, c, r.TrustsTarget); err != nil {
			return nil, err
		}
	}
	return c, c.checkEndpoints(r.TrustsTarget, tokenEndpoint, userInfoEndpoint, jwksEndpoint)
}
