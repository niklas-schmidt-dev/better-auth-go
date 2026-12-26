package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// ErrMissingClientID is returned for requests of a client without an id.
var ErrMissingClientID = errors.New("oauth: client id is required")

// Client is a registration at one authorization server. It is safe for
// concurrent use as long as its fields do not change.
type Client struct {
	ID     string
	Secret string
	// RedirectURI replaces the redirect URI of every request, if set.
	RedirectURI string
	// Endpoints has the URLs, of which the client uses AuthorizationURL and
	// TokenURL.
	Endpoints Endpoints
	// Auth authenticates token requests. The default sends the secret in the
	// body, or only the client id if there is no secret.
	Auth ClientAuth
	// HTTPClient sends token requests. See [Fetcher].
	HTTPClient *http.Client
}

// AuthorizationOptions are parameters of an authorization request that depend
// on the provider and not on the sign-in attempt. Empty fields are left out.
type AuthorizationOptions struct {
	ResponseType   string // default "code"
	ResponseMode   string
	Prompt         string
	AccessType     string
	HostedDomain   string
	Duration       string
	ScopeSeparator string // default " "
	// Claims are requested for the ID token next to email and email_verified.
	Claims []string
	// Defaults are extra parameters the caller may override.
	Defaults netx.Query
	// Fixed are extra parameters the caller cannot override.
	Fixed netx.Query
}

// ReservedAuthorizationParams are the parameters callers cannot set through
// AuthorizationRequest.Extra. The callback depends on them.
func ReservedAuthorizationParams() []string {
	return []string{
		"state", "client_id", "redirect_uri", "response_type",
		"code_challenge", "code_challenge_method", "nonce", "scope",
	}
}

// IsReservedAuthorizationParam reports whether name is in
// [ReservedAuthorizationParams].
func IsReservedAuthorizationParam(name string) bool {
	return slices.Contains(ReservedAuthorizationParams(), name)
}

// AuthorizationURL builds the URL the user is sent to. opts may be nil. The
// query of the configured endpoint is kept byte for byte, apart from parameters
// that are replaced. Reserved names in req.Extra are ignored.
func (c *Client) AuthorizationURL(req AuthorizationRequest, opts *AuthorizationOptions) (*url.URL, error) {
	if c.ID == "" {
		return nil, ErrMissingClientID
	}
	if opts == nil {
		opts = &AuthorizationOptions{}
	}
	var p netx.Query
	set := func(name, value string) {
		if value != "" {
			p.Set(name, value)
		}
	}
	p.Set("response_type", or(opts.ResponseType, "code"))
	p.Set("client_id", c.ID)
	p.Set("state", req.State)
	set("scope", strings.Join(req.Scopes, or(opts.ScopeSeparator, " ")))
	p.Set("redirect_uri", or(c.RedirectURI, req.RedirectURI))
	set("duration", opts.Duration)
	set("display", req.Display)
	set("login_hint", req.LoginHint)
	set("nonce", req.Nonce)
	set("prompt", opts.Prompt)
	set("hd", opts.HostedDomain)
	set("access_type", opts.AccessType)
	set("response_mode", opts.ResponseMode)
	if req.CodeVerifier != "" {
		p.Set("code_challenge_method", "S256")
		p.Set("code_challenge", CodeChallenge(req.CodeVerifier))
	}
	if opts.Claims != nil {
		p.Set("claims", idTokenClaims(opts.Claims))
	}
	for _, d := range opts.Defaults {
		p.Set(d.Name, d.Value)
	}
	req.ApplyExtra(&p)
	for _, f := range opts.Fixed {
		p.Set(f.Name, f.Value)
	}
	return withQuery(c.Endpoints.AuthorizationURL, p)
}

// ApplyExtra sets the parameters of Extra on those of an authorization URL.
// Reserved and blocked names are ignored. [Client.AuthorizationURL] does that; it
// is for providers that build the URL themselves.
func (req *AuthorizationRequest) ApplyExtra(q *netx.Query, blocked ...string) {
	// They may come from a request and be many, and Set looks at all others.
	known := make(map[string]bool, len(*q)+len(req.Extra))
	for _, p := range *q {
		known[p.Name] = true
	}
	for _, p := range req.Extra {
		switch {
		case IsReservedAuthorizationParam(p.Name) || slices.Contains(blocked, p.Name):
		case known[p.Name]:
			q.Set(p.Name, p.Value)
		default:
			known[p.Name] = true
			q.Add(p.Name, p.Value)
		}
	}
}

// CodeChallenge returns the S256 PKCE challenge of a verifier.
func CodeChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// idTokenClaims encodes an OpenID Connect claims request. It is written by hand
// to keep the given order.
func idTokenClaims(claims []string) string {
	var b strings.Builder
	b.WriteString(`{"id_token":{`)
	seen := map[string]bool{}
	for _, claim := range slices.Concat([]string{"email", "email_verified"}, claims) {
		if seen[claim] {
			continue
		}
		if len(seen) > 0 {
			b.WriteByte(',')
		}
		seen[claim] = true
		name, _ := json.Marshal(claim)
		b.Write(name)
		b.WriteString(":null")
	}
	b.WriteString("}}")
	return b.String()
}

// withQuery sets params on endpoint. The remaining query keeps its text,
// because re-encoding it breaks providers that sign it.
func withQuery(endpoint string, params netx.Query) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("oauth: authorization endpoint: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("oauth: authorization endpoint %q is not an absolute URL", endpoint)
	}
	normalizeHost(u)
	var query []string
	if u.RawQuery != "" {
		for pair := range strings.SplitSeq(u.RawQuery, "&") {
			name, _, _ := strings.Cut(pair, "=")
			if pair == "" || !params.Has(netx.UnescapeForm(name)) {
				query = append(query, escapeQuery(pair))
			}
		}
	}
	if len(params) > 0 {
		query = append(query, params.String())
	}
	u.RawQuery = strings.Join(query, "&")
	return u, nil
}

// normalizeHost applies the URL Standard's canonical form of http(s) origins.
func normalizeHost(u *url.URL) {
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	if host, port, err := net.SplitHostPort(u.Host); err == nil &&
		(u.Scheme == "https" && port == "443" || u.Scheme == "http" && port == "80" || port == "") {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		u.Host = host
	}
	if u.Path == "" {
		u.Path = "/"
	}
}

func escapeQuery(s string) string {
	const upperHex = "0123456789ABCDEF"
	const special = " \"#<>'"
	var b strings.Builder
	for i := range len(s) {
		if c := s[i]; c <= ' ' || c >= 0x7f || strings.IndexByte(special, c) >= 0 {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&15])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// TokenOptions are optional parts of a token request.
type TokenOptions struct {
	// Header is sent along. Client authentication overrides it.
	Header http.Header
	// Params are extra body parameters. They cannot replace those of the grant.
	Params netx.Query
	// Resources are RFC 8707 resource indicators.
	Resources []string
}

// Exchange trades an authorization code for tokens. opts may be nil. A
// successful response is returned even without an access token, since some
// providers answer 200 with an error body: check Tokens.Raw.
func (c *Client) Exchange(ctx context.Context, req CodeExchange, opts *TokenOptions) (*Tokens, error) {
	body := netx.Params("grant_type", GrantAuthorizationCode, "code", req.Code)
	if req.CodeVerifier != "" {
		body.Set("code_verifier", req.CodeVerifier)
	}
	if req.DeviceID != "" {
		body.Set("device_id", req.DeviceID)
	}
	body.Set("redirect_uri", or(c.RedirectURI, req.RedirectURI))
	raw, err := c.token(ctx, GrantAuthorizationCode, body, opts)
	if err != nil {
		return nil, err
	}
	return ParseTokens(raw), nil
}

// Refresh obtains new tokens. opts may be nil. A response without an access
// token is an error, whatever its status.
func (c *Client) Refresh(ctx context.Context, refreshToken string, opts *TokenOptions) (*Tokens, error) {
	body := netx.Params("grant_type", GrantRefreshToken, "refresh_token", refreshToken)
	raw, err := c.token(ctx, GrantRefreshToken, body, opts)
	if err != nil {
		return nil, err
	}
	tokens := ParseTokens(raw)
	if tokens.AccessToken == "" {
		return nil, c.missingToken(raw)
	}
	return tokens, nil
}

// ClientCredentials obtains an access token for the client itself. opts may be
// nil. Tokens.Scopes is nil when the server does not report the granted scopes,
// which then equal the requested ones.
func (c *Client) ClientCredentials(ctx context.Context, scopes []string, opts *TokenOptions) (*Tokens, error) {
	body := netx.Params("grant_type", GrantClientCredentials)
	if len(scopes) > 0 {
		body.Set("scope", strings.Join(scopes, " "))
	}
	raw, err := c.token(ctx, GrantClientCredentials, body, opts)
	if err != nil {
		return nil, err
	}
	tokens := ParseTokens(raw)
	if tokens.AccessToken == "" {
		return nil, c.missingToken(raw)
	}
	if raw["scope"] == nil {
		tokens.Scopes = nil
	}
	return tokens, nil
}

func (c *Client) missingToken(raw map[string]any) error {
	e := &ResponseError{Endpoint: c.Endpoints.TokenURL, StatusCode: http.StatusOK}
	if u, err := url.Parse(c.Endpoints.TokenURL); err == nil {
		e.Endpoint = endpointName(u)
	}
	e.Code, _ = raw["error"].(string)
	e.Description, _ = raw["error_description"].(string)
	if e.Description == "" {
		e.Description = "the response has no access token"
	}
	e.Body, _ = json.Marshal(raw, json.Deterministic(true))
	return e
}

func (c *Client) token(ctx context.Context, grant string, body netx.Query, opts *TokenOptions) (map[string]any, error) {
	r := &TokenRequest{
		URL:          c.Endpoints.TokenURL,
		GrantType:    grant,
		ClientID:     c.ID,
		ClientSecret: c.Secret,
		Body:         &body,
		Header:       http.Header{},
	}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if opts != nil {
		for name, values := range opts.Header {
			r.Header[http.CanonicalHeaderKey(name)] = slices.Clone(values)
		}
		for _, resource := range opts.Resources {
			body.Add("resource", resource)
		}
		for _, p := range opts.Params {
			if !body.Has(p.Name) {
				body.Add(p.Name, p.Value)
			}
		}
	}
	if err := authenticate(ctx, c.Auth, r); err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoints.TokenURL, strings.NewReader(body.String()))
	if err != nil {
		return nil, fmt.Errorf("oauth: token endpoint: %w", err)
	}
	httpReq.Header = r.Header
	var raw map[string]any
	if err := (Fetcher{Client: c.HTTPClient}).JSON(httpReq, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func or(s, def string) string {
	if s != "" {
		return s
	}
	return def
}
