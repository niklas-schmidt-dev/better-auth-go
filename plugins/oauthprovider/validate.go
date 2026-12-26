package oauthprovider

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// refusal says what is wrong with an authorization request. A client that sends its
// request directly gets the answer, a browser is redirected as to says.
type refusal struct {
	code, description string
	to                delivery
}

type delivery uint8

const (
	// toErrorPage keeps the error on this server, since nobody knows whether the
	// redirect URI is the client's.
	toErrorPage delivery = iota
	// toTrusted is for a request that was not read completely. The error goes to
	// the client if the redirect URI turns out to be registered.
	toTrusted
	toClient
)

func (e *refusal) Error() string { return e.code + ": " + e.description }

func (e *refusal) answer() error { return badRequest(e.code, e.description) }

// direct turns a refusal into an answer for a request without a browser.
func direct(err error) error {
	if refused, ok := errors.AsType[*refusal](err); ok {
		return refused.answer()
	}
	return err
}

var authorizeErrors = fieldCodes{fields: map[string]fieldCode{
	"response_type": {unsupported: "unsupported_response_type"},
	"resource":      {unsupported: codeInvalidTarget},
}}

// decodeRequest reads the parameters of an authorization request.
func decodeRequest(raw map[string]any) (*AuthorizationRequest, error) {
	req, err := authorizationPlan.DecodeValue(raw)
	if err != nil {
		invalid, ok := errors.AsType[*bind.Error](err)
		if !ok {
			return nil, err
		}
		if description := resourceProblem(invalid, raw); description != "" {
			return nil, &refusal{codeInvalidTarget, description, toTrusted}
		}
		code, description := authorizeErrors.translate(invalid)
		return nil, &refusal{code, description, toTrusted}
	}
	if req.Claims == nil {
		if v, given := raw["claims"]; given {
			req.Claims = v
		}
	}
	return req, nil
}

// checkedRequest is an authorization request that the client may send. Whether the
// user agrees is another question.
type checkedRequest struct {
	req    *AuthorizationRequest // always names the scopes
	client *Client
	scopes []string
	claims *claimsRequest
}

// validate compares a request with the registration of the client and the
// configuration. The error is a *refusal if the request is wrong. With headless a
// request without a redirect_uri is accepted, for a code that does not travel
// through a browser (RFC 6749 §4.1.3).
func (p *Plugin) validate(ctx context.Context, r *betterauth.Request, req *AuthorizationRequest, headless bool) (*checkedRequest, error) {
	switch {
	case req.ResponseType == nil:
		return nil, &refusal{codeInvalidRequest, "response_type is required", toTrusted}
	case req.Prompt.Has(promptSelectAccount) && p.config.SelectAccount.Page == "":
		return nil, &refusal{"unsupported_prompt_select_account", "unsupported prompt type", toErrorPage}
	}
	client, err := p.identify(ctx, req, headless)
	if err != nil {
		return nil, err
	}
	c := &checkedRequest{req: req, client: client}
	if err := p.checkDetails(ctx, r, req); err != nil {
		return nil, err
	}
	if err := c.resolveScopes(&p.config); err != nil {
		return nil, err
	}
	if err := c.resolveClaims(p.acrValues()); err != nil {
		return nil, err
	}
	if len(req.Resource) > 0 {
		// Found out now, the user does not have to consent in vain.
		_, err := p.policy(ctx, r, client.ClientID, req.Resource.list(), c.scopes)
		if err != nil && !isAnswer(err) {
			return nil, err
		}
		if err != nil {
			return nil, &refusal{ErrorCode(err), errorDescription(err), toClient}
		}
	}
	challenge, method := text(req.CodeChallenge), text(req.CodeChallengeMethod)
	reason := pkceReason(client, c.scopes, text(req.Nonce))
	switch {
	case reason != "" && (challenge == "" || method == ""):
		return nil, &refusal{codeInvalidRequest, reason, toClient}
	case (challenge == "") != (method == ""):
		return nil, &refusal{codeInvalidRequest, "code_challenge and code_challenge_method must both be provided", toClient}
	}
	return c, nil
}

// identify finds the client and checks the redirect URI. Until that is done, errors
// stay on this server.
func (p *Plugin) identify(ctx context.Context, req *AuthorizationRequest, headless bool) (*Client, error) {
	c, err := p.Client(ctx, req.ClientID)
	uri := text(req.RedirectURI)
	switch {
	case err != nil:
		return nil, err
	case c == nil:
		return nil, &refusal{codeInvalidClient, "client not found", toErrorPage}
	case is(c.Disabled):
		return nil, clientDisabled()
	case !c.Allows(oauth.GrantAuthorizationCode):
		return nil, &refusal{codeUnauthorizedClient, "client is not authorized to use the authorization_code grant", toErrorPage}
	case uri == "" && headless:
		return c, nil
	case uri == "":
		return nil, &refusal{"invalid_redirect", "redirect_uri is required", toErrorPage}
	case !p.allowsTransport(ctx, uri, text(c.ApplicationType) == ApplicationWeb):
		return nil, &refusal{codeInvalidRequest, netx.ErrInsecureRedirect.Error(), toErrorPage}
	case !p.checkRedirect(ctx, c, uri):
		return nil, &refusal{"invalid_redirect", "invalid redirect uri", toErrorPage}
	}
	return c, nil
}

func clientDisabled() *refusal { return &refusal{"client_disabled", "client is disabled", toErrorPage} }

// checkDetails refuses authorization_details if some grant supports them, since the
// client would rely on them (RFC 9396 §5). This endpoint ignores them otherwise.
func (p *Plugin) checkDetails(ctx context.Context, r *betterauth.Request, req *AuthorizationRequest) error {
	if _, given := req.Extra["authorization_details"]; !given {
		return nil
	}
	m, err := p.metadata(ctx, r, false)
	if err != nil {
		return err
	}
	types := reflect.ValueOf(m.Extra["authorization_details_types_supported"])
	if types.Kind() != reflect.Slice || types.Len() == 0 {
		return nil
	}
	return &refusal{"invalid_authorization_details", "authorization_details is not supported at the authorization endpoint", toClient}
}

// resolveScopes checks the scopes, or chooses them for a request that names none.
func (c *checkedRequest) resolveScopes(config *Config) error {
	allowed := []string(c.client.Scopes)
	if allowed == nil {
		allowed = config.Scopes
	}
	scopes, given := c.req.scopes()
	if given {
		invalid := slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return slices.Contains(allowed, s) })
		if len(invalid) > 0 {
			return &refusal{codeInvalidScope, "The following scopes are invalid: " + strings.Join(invalid, ", "), toClient}
		}
	}
	if config.RequireOpenID && !slices.Contains(scopes, scopeOpenID) {
		return &refusal{codeInvalidScope, "the openid scope is required", toClient}
	}
	if !given {
		scopes = slices.Clone(allowed)
		// What a client may ask for is not what it has asked for.
		if defaults := config.Registration.Scopes; defaults != nil {
			scopes = slices.DeleteFunc(scopes, func(s string) bool { return !slices.Contains(defaults, s) })
		}
		joined := strings.Join(scopes, " ")
		c.req.Scope = &joined
	}
	c.scopes = scopes
	return nil
}

func (c *checkedRequest) resolveClaims(acrValues []string) error {
	if c.req.Claims == nil {
		return nil
	}
	if !slices.Contains(c.scopes, scopeOpenID) {
		return &refusal{codeInvalidRequest, "openid scope must be requested when using the claims parameter", toClient}
	}
	if c.claims = parseClaims(c.req.Claims); c.claims == nil {
		return &refusal{codeInvalidRequest, "claims must be a valid Claims request object", toClient}
	}
	// The sign-in is judged at the approval. If none can do, it does not have to
	// happen.
	if !slices.ContainsFunc(acrValues, c.claims.satisfiable) {
		return essentialACR()
	}
	return nil
}

func essentialACR() *refusal {
	return &refusal{codeAccessDenied, "essential acr requirement cannot be met", toClient}
}

// withoutCredentials removes what authenticates a client. It belongs to the request
// that carries it and is not kept.
func withoutCredentials(q netx.Query) netx.Query {
	return slices.DeleteFunc(slices.Clone(q), func(p netx.Param) bool { return isCredential(p.Name) })
}

func isCredential(name string) bool {
	return name == "client_secret" || name == "client_assertion" || name == "client_assertion_type"
}
