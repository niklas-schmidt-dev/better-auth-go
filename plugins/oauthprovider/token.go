package oauthprovider

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// TokenInput is a token request. Which members are needed depends on the
// grant type.
type TokenInput struct {
	GrantType string `json:"grant_type" check:"trim,min=1" doc:"OAuth2 grant type"`
	ClientCredentials
	Code         *string   `json:"code" doc:"Authorization code (for authorization_code grant)"`
	CodeVerifier *string   `json:"code_verifier" doc:"PKCE code verifier (for authorization_code grant)"`
	RedirectURI  *string   `json:"redirect_uri" check:"redirecturi" doc:"Redirect URI (for authorization_code grant)"`
	RefreshToken *string   `json:"refresh_token" doc:"Refresh token (for refresh_token grant)"`
	Resource     Resources `json:"resource" check:"single,min=1,optional" each:"type=string" doc:"Requested protected resource(s) for the access token"`
	Scope        *string   `json:"scope" doc:"Requested scopes (for client_credentials grant)"`
	// Extra holds the parameters of extension grants.
	Extra map[string]any `json:",embed"`
}

var tokenErrors = fieldCodes{fields: map[string]fieldCode{
	"grant_type": {missing: codeInvalidRequest, unsupported: codeUnsupportedGrant},
	"resource":   {unsupported: codeInvalidTarget},
}}

func (p *Plugin) token(ctx context.Context, r *betterauth.Request, in *TokenInput) (TokenResponse, error) {
	// The decoded form holds only the last of several resources.
	if form, ok := rawForm(r); ok {
		given := slices.DeleteFunc(values(form, "resource"), func(s string) bool { return s == "" })
		if len(given) > 1 {
			in.Resource = nil
			for _, s := range given {
				in.Resource = append(in.Resource, ResourceURI(s))
			}
		}
	}
	if slices.Contains(p.config.GrantTypes, in.GrantType) {
		switch in.GrantType {
		case oauth.GrantAuthorizationCode:
			return p.codeGrant(ctx, r, in)
		case oauth.GrantClientCredentials:
			return p.machineGrant(ctx, r, in)
		case oauth.GrantRefreshToken:
			return p.refreshGrant(ctx, r, in)
		}
	}
	if h := p.grantHandler(in.GrantType); h != nil {
		return h(ctx, &Grant{Type: in.GrantType, Input: in, r: r, p: p})
	}
	return TokenResponse{}, badRequest(codeUnsupportedGrant, "unsupported grant_type "+in.GrantType)
}

// codeGrant exchanges an authorization code. The code is taken only after every
// check has passed, so that a client can repeat a request that was wrong.
func (p *Plugin) codeGrant(ctx context.Context, r *betterauth.Request, in *TokenInput) (TokenResponse, error) {
	c, err := p.credentials(ctx, r, in.ClientCredentials, endpointURL(r, pathToken))
	if err != nil {
		return TokenResponse{}, err
	}
	code, verifier := text(in.Code), text(in.CodeVerifier)
	switch {
	case c.clientID == "":
		return TokenResponse{}, badRequest(codeInvalidRequest, "client_id is required")
	case code == "":
		return TokenResponse{}, badRequest(codeInvalidRequest, "code is required")
	case c.secret == "" && verifier == "" && !c.proven:
		return TokenResponse{}, badRequest(codeInvalidRequest, "Either code_verifier or client_secret is required")
	}
	client, err := p.authenticate(ctx, c, oauth.GrantAuthorizationCode)
	if err != nil {
		return TokenResponse{}, err
	}
	found, err := p.findCode(ctx, code)
	if err != nil {
		return TokenResponse{}, err
	}
	grant, codeID := found.grant, found.id
	resources, err := grant.check(client, text(in.RedirectURI), in.Resource.list())
	if err != nil {
		return TokenResponse{}, err
	}
	scope := text(grant.Request.Scope)
	if grant.Request.Scope == nil {
		return TokenResponse{}, Error(http.StatusInternalServerError, codeInvalidScope, "verification scope unset")
	}
	scopes := splitScopes(scope)
	if err := client.allowScopes(scopes); err != nil {
		return TokenResponse{}, err
	}
	if err := grant.checkVerifier(client, scopes, verifier); err != nil {
		return TokenResponse{}, err
	}

	user, err := p.Auth().Users.Get(ctx, grant.UserID)
	if errors.Is(err, db.ErrNotFound) {
		return TokenResponse{}, badRequest("invalid_user", "missing user, user may have been deleted")
	} else if err != nil {
		return TokenResponse{}, err
	}
	session, err := p.Auth().DB().First[betterauth.Session](ctx, db.Eq("id", grant.SessionID))
	if errors.Is(err, db.ErrNotFound) || err == nil && session.ExpiresAt.Before(time.Now()) {
		return TokenResponse{}, badRequest(codeInvalidRequest, "session no longer exists")
	} else if err != nil {
		return TokenResponse{}, err
	}

	issue := &Issue{
		Client: client, User: user, Scopes: scopes, Resources: resources, GrantedResources: grant.Resources,
		ReferenceID: grant.ReferenceID, SessionID: session.ID, AuthTime: millis(float64(grant.AuthTime)),
		UserInfoClaims: parseClaims(grant.Request.Claims).userInfoClaims(p.supportedClaims()),
		grantType:      oauth.GrantAuthorizationCode, code: grant, codeID: codeID,
	}
	if issue.AuthTime.IsZero() {
		issue.AuthTime = session.CreatedAt
	}
	policy, err := p.policy(ctx, r, client.ClientID, resources, scopes)
	if err != nil {
		return TokenResponse{}, err
	}
	proof, err := p.bind(ctx, r, bindingRequest{client: client, required: policy.dpopRequired, code: text(grant.Request.DPoPThumbprint)})
	if err != nil {
		return TokenResponse{}, err
	}
	take := func(ctx context.Context) error {
		v, err := p.Auth().Verifications.Take(ctx, codeID)
		if errors.Is(err, db.ErrNotFound) || err == nil && v.ID != found.rowID {
			return errCodeTaken
		}
		return err
	}
	if proof.confirmation != nil {
		// The record of the proof cannot be part of the transaction.
		issue.Confirmation = proof.confirmation
		if err = take(ctx); err == nil {
			if err := proof.claim(ctx); err != nil {
				return TokenResponse{}, err
			}
		}
	} else {
		issue.claim = take
	}
	var res TokenResponse
	if err == nil {
		res, err = p.issue(ctx, r, issue)
	}
	if errors.Is(err, errCodeTaken) {
		return TokenResponse{}, p.refuseCode(ctx, codeID)
	}
	return res, err
}

var errCodeTaken = errors.New("oauthprovider: another request has used the authorization code")

type foundCode struct {
	id    string // the stored form of the code
	rowID string
	grant *CodeGrant
}

func (p *Plugin) findCode(ctx context.Context, code string) (*foundCode, error) {
	id, err := p.StoredToken(ctx, Token{KindCode, code})
	if err != nil {
		return nil, err
	}
	v, err := p.Auth().Verifications.Get(ctx, id)
	if errors.Is(err, db.ErrNotFound) || err == nil && v.ExpiresAt.Before(time.Now()) {
		return nil, p.refuseCode(ctx, id)
	}
	if err != nil {
		return nil, err
	}
	grant, err := decodeGrant(v.Value)
	if err != nil {
		return nil, badRequest(codeInvalidGrant, err.Error())
	}
	return &foundCode{id: id, rowID: v.ID, grant: grant}, nil
}

// refuseCode refuses a code that is unknown, expired or used. Tokens issued for
// it are revoked, since somebody else may have got them (RFC 6749 §4.1.2).
func (p *Plugin) refuseCode(ctx context.Context, codeID string) error {
	conn, of := p.Auth().DB(), db.Eq("authorizationCodeId", codeID)
	report := func(err error) {
		if err != nil {
			p.Auth().Logger().ErrorContext(ctx, "failed to revoke the tokens of a replayed authorization code", "error", err)
		}
	}
	_, err := conn.Delete[AccessToken](ctx, of)
	report(err)
	_, err = conn.Delete[RefreshToken](ctx, of)
	report(err)
	// See storeAccessToken: a slower redemption may have added one.
	_, err = conn.Delete[AccessToken](ctx, of)
	report(err)
	return badRequest(codeInvalidGrant, "invalid code")
}

// check compares the token request with the authorization request and returns the
// resources for the access token.
func (g *CodeGrant) check(client *Client, redirectURI string, requested []string) ([]string, error) {
	if g.Request.ClientID != client.ClientID {
		return nil, badRequest(codeInvalidGrant, "invalid client_id")
	}
	// Required only if the authorization request had one (RFC 6749 §4.1.3).
	switch bound := text(g.Request.RedirectURI); {
	case bound != "" && redirectURI == "":
		return nil, badRequest(codeInvalidRequest, "redirect_uri is required")
	case bound != redirectURI:
		return nil, badRequest(codeInvalidGrant, "redirect_uri mismatch")
	}
	if requested == nil {
		if len(g.Resources) == 0 {
			return nil, nil
		}
		return g.Resources, nil
	}
	if len(g.Resources) > 0 && !containsAll(g.Resources, requested) {
		return nil, badRequest(codeInvalidTarget, "requested resource not authorized")
	}
	return requested, nil
}

// checkVerifier checks PKCE: the verifier has to be there if the authorization
// request had a challenge, and only then.
func (g *CodeGrant) checkVerifier(client *Client, scopes []string, verifier string) error {
	if pkceReason(client, scopes, text(g.Request.Nonce)) != "" && verifier == "" {
		return badRequest(codeInvalidRequest, "PKCE is required for this client")
	}
	challenge := text(g.Request.CodeChallenge)
	switch {
	case challenge != "" && verifier == "":
		return badRequest(codeInvalidRequest, "code_verifier required because PKCE was used in authorization")
	case challenge == "" && verifier != "":
		return badRequest(codeInvalidRequest, "code_verifier provided but PKCE was not used in authorization")
	case challenge == "":
		return nil
	case text(g.Request.CodeChallengeMethod) != "S256", !secret.Equal(oauth.CodeChallenge(verifier), challenge):
		return badRequest(codeInvalidGrant, "code verification failed")
	}
	return nil
}

// pkceReason returns why the request needs PKCE, or "". A confidential client may
// be registered without it; refresh tokens then need the nonce of OpenID Connect
// as another protection against injected codes.
func pkceReason(c *Client, scopes []string, nonce string) string {
	switch {
	case c.Public():
		return "pkce is required for public clients"
	case slices.Contains(scopes, scopeOffline) && (nonce == "" || !slices.Contains(scopes, scopeOpenID)):
		return "pkce or OIDC nonce is required when requesting offline_access scope"
	case c.RequirePKCE == nil || *c.RequirePKCE:
		return "pkce is required for this client"
	}
	return ""
}

// machineGrant issues tokens to a client that acts for itself.
func (p *Plugin) machineGrant(ctx context.Context, r *betterauth.Request, in *TokenInput) (TokenResponse, error) {
	c, err := p.credentials(ctx, r, in.ClientCredentials, endpointURL(r, pathToken))
	if err != nil {
		return TokenResponse{}, err
	}
	if c.clientID == "" {
		return TokenResponse{}, badRequest(codeInvalidRequest, "Missing required client_id")
	}
	client, err := p.authenticate(ctx, c, oauth.GrantClientCredentials)
	if err != nil {
		return TokenResponse{}, err
	}
	switch {
	case client.Public():
		return TokenResponse{}, badRequest(codeUnauthorizedClient, "public clients cannot use the client_credentials grant")
	case len(client.MachineScopes) == 0:
		return TokenResponse{}, badRequest(codeUnauthorizedClient, "client has no authorized client_credentials scopes")
	}
	scopes := slices.Clone([]string(client.MachineScopes))
	if in.Scope != nil {
		scopes = splitScopes(*in.Scope)
		invalid := slices.DeleteFunc(slices.Clone(scopes), func(s string) bool {
			return slices.Contains(client.MachineScopes, s) && !isUserScope(s)
		})
		if len(invalid) > 0 {
			return TokenResponse{}, badRequest(codeInvalidScope, "The following scopes are invalid: "+strings.Join(invalid, ", "))
		}
	}
	return p.issue(ctx, r, &Issue{Client: client, Scopes: scopes, Resources: in.Resource.list(), grantType: oauth.GrantClientCredentials})
}

// isUserScope reports whether a scope makes sense only with a user.
func isUserScope(s string) bool { return slices.Contains(DefaultScopes(), s) }

// Grant is a token request for a grant type of an extension.
type Grant struct {
	Type  string
	Input *TokenInput
	p     *Plugin
	r     *betterauth.Request
}

// AuthenticateClient is [Plugin.AuthenticateClient] for this grant. It also
// checks that the client may use the grant type.
func (g *Grant) AuthenticateClient(ctx context.Context, o ClientAuthOptions) (*AuthenticatedClient, error) {
	o.GrantType = g.Type
	return g.p.AuthenticateClient(ctx, g.r, g.Input.ClientCredentials, o)
}

// Issue issues the tokens.
func (g *Grant) Issue(ctx context.Context, in Issue) (TokenResponse, error) {
	return g.p.IssueTokens(ctx, g.r, g.Type, in)
}

// Policy checks what issuing tokens for the resources would check, before a
// grant is used up. The error is an answer for the client.
func (g *Grant) Policy(ctx context.Context, clientID string, resources, scopes []string) error {
	_, err := g.p.policy(ctx, g.r, clientID, resources, scopes)
	return err
}

// ClientAuthOptions configure [Plugin.AuthenticateClient].
type ClientAuthOptions struct {
	// Scopes must all be allowed for the client.
	Scopes []string
	// GrantType must be allowed for the client, if it is not empty.
	GrantType string
	// AllowPublic accepts clients that only send their id.
	AllowPublic bool
	// ClientID is the client that the request belongs to, if the endpoint knows it
	// already. The request does not have to name it then, and must not name
	// another one.
	ClientID string
}

// AuthenticatedClient is a client whose credentials are right.
type AuthenticatedClient struct {
	*Client
	// Method is the token_endpoint_auth_method that was used.
	Method string
	// Confirmation is what the client has proven on the way, see AssertedClient.
	// Pass it on to Issue.
	Confirmation *Confirmation
}

// AuthenticateClient checks the client credentials of a request to an endpoint of
// an extension. Assertions have to be made for the URL of that endpoint.
func (p *Plugin) AuthenticateClient(ctx context.Context, r *betterauth.Request, in ClientCredentials, o ClientAuthOptions) (*AuthenticatedClient, error) {
	path := r.Path
	if path == "" {
		path = pathToken
	}
	var c *credentials
	var err error
	if o.ClientID == "" {
		c, err = p.credentials(ctx, r, in, endpointURL(r, path))
	} else {
		c, err = p.credentialsOf(ctx, r, in, endpointURL(r, path), o.ClientID)
	}
	if err != nil {
		return nil, err
	}
	switch {
	case c.clientID == "":
		return nil, badRequest(codeInvalidRequest, "Missing required client_id")
	case !o.AllowPublic && c.secret == "" && !c.proven:
		return nil, badRequest(codeInvalidClient, "Missing required client credentials")
	}
	client, err := p.authenticate(ctx, c, "")
	if err != nil {
		return nil, err
	}
	if err := client.allowScopes(o.Scopes); err != nil {
		return nil, err
	}
	if o.GrantType != "" && !client.Allows(o.GrantType) {
		return nil, badRequest(codeUnauthorizedClient, "client is not authorized to use grant type "+o.GrantType)
	}
	return &AuthenticatedClient{Client: client, Method: c.method, Confirmation: c.confirmation}, nil
}

// IssueTokens creates tokens and stores them. It is the last step of a grant,
// after everything has been checked: client, user, scopes and resources are taken
// as they are, except that the policy of the resources applies.
func (p *Plugin) IssueTokens(ctx context.Context, r *betterauth.Request, grantType string, in Issue) (TokenResponse, error) {
	if grantType == "" || in.Client == nil {
		return TokenResponse{}, errors.New("oauthprovider: IssueTokens needs a grant type and a client")
	}
	if err := in.pending(); err != nil {
		return TokenResponse{}, err
	}
	in.grantType = grantType
	return p.issue(ctx, r, &in)
}
