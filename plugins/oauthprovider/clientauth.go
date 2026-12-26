package oauthprovider

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// ClientCredentials are the parameters every endpoint for clients accepts next
// to the Authorization header.
type ClientCredentials struct {
	ClientID            *string `json:"client_id"`
	ClientSecret        *string `json:"client_secret"`
	ClientAssertion     *string `json:"client_assertion"`
	ClientAssertionType *string `json:"client_assertion_type"`
}

// credentials are what a request presents, before anything is verified. method
// is empty if the request names no client at all.
type credentials struct {
	method       string
	clientID     string
	secret       string
	proven       bool // by an assertion
	confirmation *Confirmation
}

// basicScheme matches liberally, since the scheme is case-insensitive and may be
// followed by several spaces.
var (
	basicScheme = regexp.MustCompile(`(?i)^Basic +`)
	authScheme  = regexp.MustCompile("^([!#$%&'*+\\-.^_`|~0-9A-Za-z]+)(?:\\s|$)")
)

// normalize reads the credentials from the raw form, where a repeated parameter
// is visible, and refuses more than one way of authentication (RFC 6749 §2.3).
// Empty parameters count as missing.
func (c *ClientCredentials) normalize(r *betterauth.Request) (detected bool, err error) {
	fields := []struct {
		name  string
		value **string
	}{
		{"client_id", &c.ClientID}, {"client_secret", &c.ClientSecret},
		{"client_assertion", &c.ClientAssertion}, {"client_assertion_type", &c.ClientAssertionType},
	}
	form, isForm := rawForm(r)
	for _, f := range fields {
		if text(*f.value) == "" {
			*f.value = nil
		}
		if !isForm {
			continue
		}
		given := slices.DeleteFunc(values(form, f.name), func(s string) bool { return s == "" })
		switch {
		case len(given) > 1:
			return false, badRequest(codeInvalidRequest, f.name+" must not be repeated")
		case len(given) == 1:
			*f.value = &given[0]
		case f.name == "client_id":
			*f.value = nil
		}
	}
	header := authorization(r) != ""
	hasSecret, hasAssertion := c.ClientSecret != nil, c.ClientAssertion != nil || c.ClientAssertionType != nil
	if header && (hasSecret || hasAssertion) || hasSecret && hasAssertion {
		return false, badRequest(codeInvalidRequest, "A request must use only one client authentication method")
	}
	return header || hasSecret || hasAssertion, nil
}

// rawForm parses the body of an HTTP request that sent a form.
func rawForm(r *betterauth.Request) (netx.Query, bool) {
	if r.HTTP == nil || !strings.Contains(strings.ToLower(r.HTTP.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		return nil, false
	}
	return netx.ParseQuery(string(r.RawBody())), true
}

// authorization is the header of the HTTP request. A call from Go without one
// passes credentials as input.
func authorization(r *betterauth.Request) string {
	if r.HTTP == nil {
		return ""
	}
	return r.HTTP.Header.Get("Authorization")
}

// credentials verifies assertions and extracts everything else. endpoint is the URL that
// the request was sent to.
func (p *Plugin) credentials(ctx context.Context, r *betterauth.Request, in ClientCredentials, endpoint string) (*credentials, error) {
	if _, err := in.normalize(r); err != nil {
		return nil, err
	}
	return p.readCredentials(ctx, r, in, endpoint)
}

// credentialsOf is credentials for a request that belongs to a certain client,
// whether it names the client or not.
func (p *Plugin) credentialsOf(ctx context.Context, r *betterauth.Request, in ClientCredentials, endpoint, clientID string) (*credentials, error) {
	if _, err := in.normalize(r); err != nil {
		return nil, err
	}
	const description = "client_id does not match the expected client"
	// Before an assertion is used up.
	if in.ClientID != nil && *in.ClientID != clientID {
		scheme := ""
		if basicScheme.MatchString(authorization(r)) {
			scheme = "Basic"
		}
		return nil, invalidClient(description, "", scheme)
	}
	in.ClientID = &clientID
	c, err := p.readCredentials(ctx, r, in, endpoint)
	if err == nil && c.clientID != clientID { // in the header or an assertion
		err = invalidClient(description, c.method, "")
	}
	return c, err
}

func (p *Plugin) readCredentials(ctx context.Context, r *betterauth.Request, in ClientCredentials, endpoint string) (*credentials, error) {
	header := authorization(r)
	switch {
	case in.ClientAssertion != nil || in.ClientAssertionType != nil:
		if in.ClientAssertion == nil || in.ClientAssertionType == nil {
			return nil, badRequest(codeInvalidClient, "client_assertion and client_assertion_type must both be provided")
		}
		return p.assertedCredentials(ctx, r, &in, endpoint)
	case header != "" && !basicScheme.MatchString(header):
		scheme := authScheme.FindStringSubmatch(header)
		if scheme == nil {
			return nil, badRequest(codeInvalidRequest, "Invalid authorization header format")
		}
		return nil, invalidClient("unsupported authorization scheme", "", scheme[1])
	case header != "":
		id, secret, err := oauth.DecodeBasicCredentials(header)
		if err != nil {
			return nil, challenged(Error(http.StatusUnauthorized, codeInvalidClient, "invalid authorization header format"), basicChallenge)
		}
		return &credentials{method: authBasic, clientID: id, secret: secret}, nil
	case in.ClientID != nil && in.ClientSecret != nil:
		return &credentials{method: authPost, clientID: *in.ClientID, secret: *in.ClientSecret}, nil
	case in.ClientID != nil:
		return &credentials{method: authNone, clientID: *in.ClientID}, nil
	}
	return &credentials{}, nil
}

func (p *Plugin) assertedCredentials(ctx context.Context, r *betterauth.Request, in *ClientCredentials, endpoint string) (*credentials, error) {
	method, a, ok := p.authenticator(*in.ClientAssertionType)
	if !ok {
		client, err := p.verifyAssertion(ctx, r, assertionCheck{
			token: *in.ClientAssertion, kind: *in.ClientAssertionType, clientID: text(in.ClientID), endpoint: endpoint,
		})
		if err != nil {
			return nil, err
		}
		return &credentials{method: authPrivateKeyJWT, clientID: client.ClientID, proven: true}, nil
	}
	who, err := a.Authenticate(ctx, Assertion{
		Token: *in.ClientAssertion, Type: *in.ClientAssertionType, ClientID: text(in.ClientID), Audiences: p.assertionAudiences(r, endpoint),
	})
	if err != nil {
		return nil, err
	}
	if err := who.Confirmation.check("ClientAuth." + method); err != nil {
		return nil, err
	}
	return &credentials{method: method, clientID: who.ClientID, proven: true, confirmation: who.Confirmation}, nil
}

// invalidClient answers 400, or 401 with a challenge if the client used the
// Authorization header (RFC 6749 §5.2).
func invalidClient(description, method, scheme string) error {
	if strings.EqualFold(scheme, "basic") || method == authBasic {
		scheme = basicChallenge
	}
	if scheme == "" {
		return badRequest(codeInvalidClient, description)
	}
	return challenged(Error(http.StatusUnauthorized, codeInvalidClient, description), scheme)
}

// authenticate returns the client the credentials belong to, if they are right
// and the client may use the grant type. An empty one is not checked.
func (p *Plugin) authenticate(ctx context.Context, c *credentials, grantType string) (*Client, error) {
	refuse := func(description string) error { return invalidClient(description, c.method, "") }
	client, err := p.Client(ctx, c.clientID)
	switch {
	case err != nil:
		return nil, err
	case client == nil:
		return nil, refuse("client not found")
	case is(client.Disabled):
		return nil, refuse("client is disabled")
	}
	registered := text(client.AuthMethod)
	if registered == "" {
		registered = authBasic
	}
	if c.method != "" && registered != c.method {
		return nil, refuse("client registered for " + registered + " cannot use " + c.method)
	}
	if !c.proven {
		if registered == authPrivateKeyJWT || p.extendedAuthMethod(registered) {
			return nil, badRequest(codeInvalidClient, "client registered for "+registered+" must use client_assertion")
		}
		if err := p.checkClientSecret(ctx, client, c.secret, refuse); err != nil {
			return nil, err
		}
	}
	if grantType != "" && !client.Allows(grantType) {
		return nil, badRequest(codeUnauthorizedClient, "client is not authorized to use grant type "+grantType)
	}
	return client, nil
}

func (p *Plugin) checkClientSecret(ctx context.Context, client *Client, secret string, refuse func(string) error) error {
	if secret == "" {
		if !client.Public() {
			return refuse("client secret must be provided")
		}
		return nil
	}
	if text(client.Secret) == "" {
		return refuse("public client, client secret should not be received")
	}
	ok, err := p.checkSecret(ctx, *client.Secret, secret)
	switch {
	case err != nil:
		return err
	case !ok:
		return refuse("invalid client_secret")
	case client.SecretExpiresAt != nil && !client.SecretExpiresAt.After(time.Now()):
		return refuse("client secret has expired")
	}
	return nil
}

// allowScopes refuses scopes the client is not registered for.
func (c *Client) allowScopes(scopes []string) error {
	if c.Scopes == nil {
		return nil
	}
	for _, scope := range scopes {
		if !slices.Contains(c.Scopes, scope) {
			return badRequest(codeInvalidScope, "client does not allow scope "+scope)
		}
	}
	return nil
}
