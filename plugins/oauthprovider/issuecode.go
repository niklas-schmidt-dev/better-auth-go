package oauthprovider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// CodeInput is an authorization request for which an endpoint of an extension has
// signed the user in by itself.
type CodeInput struct {
	// Query has the parameters of /oauth2/authorize, except request and request_uri.
	// redirect_uri is optional. client_id names the client that the request has to
	// come from.
	Query netx.Query
	// Session is the session of the user. A request with prompt=login or an old
	// max_age needs one that this request has created, with [betterauth.Request.SignIn]
	// or Auth.Sessions.Create.
	Session *betterauth.SessionUser
	// AMR are the methods the endpoint has checked itself. Never take them from the
	// client.
	AMR []string
	// ServerData is stored with the code, as CodeGrant.ServerData. Everybody who can
	// read the database can read it.
	ServerData map[string]any
}

// IssuedCode is an authorization code for the client.
type IssuedCode struct {
	Code      string
	ExpiresAt time.Time
	// RedirectURL is the redirect_uri of the request with the code, if there was one.
	RedirectURL string
}

// IssueCode returns an authorization code without a redirect. The request r has to
// come from the client, with the credentials and the DPoP proof it would send to the
// token endpoint. The user must have consented already. Whatever would need a page of
// the provider is an [Error], such as consent_required.
func (p *Plugin) IssueCode(ctx context.Context, r *betterauth.Request, in CodeInput) (*IssuedCode, error) {
	if err := p.needCodes(); err != nil {
		return nil, err
	}
	if in.Session == nil {
		return nil, errors.New("oauthprovider: CodeInput without a session")
	}
	// Before the request uses up an assertion or a proof.
	if _, err := jsonx.Marshal(in.ServerData); err != nil {
		return nil, fmt.Errorf("oauthprovider: CodeInput.ServerData: %w", err)
	}
	params, err := p.readDirect(ctx, r, input(in.Query), noRequestURI)
	if err != nil {
		return nil, err
	}
	c, err := p.checkHeadless(ctx, r, params)
	if err != nil {
		return nil, err
	}
	if err := p.bindRequest(ctx, r, c.req); err != nil {
		return nil, err
	}
	asked := c.req.params() // the hook sees prompt and max_age
	if err := p.checkSignIn(r, c.req, in.Session); err != nil {
		return nil, err
	}
	login, err := p.beforeAuthorization(ctx, AuthorizationAttempt{Query: asked, Client: c.client, Session: in.Session})
	if err != nil {
		return nil, direct(err)
	}
	if login {
		// The hook would be asked again after the sign-in, which cannot happen here.
		return nil, badRequest(loginRequired, "beforeAuthorization requires a new sign-in")
	}
	reference, err := p.agreed(ctx, c, in.Session)
	if err != nil {
		return nil, err
	}
	user, session := &in.Session.User, &in.Session.Session
	judged, err := p.authContext(ctx, AuthContextInput{User: user, Session: session, Client: c.client, Scopes: c.scopes, AMR: in.AMR}, c)
	if err != nil {
		return nil, err
	}
	if !c.claims.satisfiable(judged.acr()) {
		return nil, essentialACR().answer()
	}
	code, err := p.storeCode(ctx, &CodeGrant{
		Request: *c.req, UserID: user.ID, SessionID: session.ID, ReferenceID: reference, Resources: c.req.Resource.list(),
		AuthTime: session.CreatedAt.UnixMilli(), AuthContext: judged, ServerData: in.ServerData,
	})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil, Error(http.StatusInternalServerError, codeServerError, notStored)
	}
	if err != nil {
		return nil, err
	}
	issued := &IssuedCode{Code: code.plain, ExpiresAt: code.expiresAt}
	if c.req.RedirectURI != nil {
		issued.RedirectURL, err = p.codeURL(r, *c.req.RedirectURI, text(c.req.State), code.plain)
	}
	return issued, err
}

const noRequestURI = "pass the authorization request parameters, not a request_uri"

func (p *Plugin) needCodes() error {
	if !slices.Contains(p.config.GrantTypes, oauth.GrantAuthorizationCode) {
		return badRequest("unsupported_response_type", "the authorization_code grant is disabled")
	}
	return nil
}

// CheckedAuthorization is an authorization request that is valid.
type CheckedAuthorization struct {
	// Query has the default scopes if the request named none, and no credentials.
	Query  netx.Query
	Client *Client
}

// CheckAuthorization checks a request as [Plugin.IssueCode] will, except for the
// user, Config.BeforeAuthorization and the credentials of the client. Call it before
// the user has to do something.
func (p *Plugin) CheckAuthorization(ctx context.Context, r *betterauth.Request, q netx.Query) (*CheckedAuthorization, error) {
	if err := p.needCodes(); err != nil {
		return nil, err
	}
	params := input(withoutCredentials(q))
	if id, _ := params["client_id"].(string); id == "" {
		return nil, badRequest(codeInvalidRequest, "client_id is required")
	}
	if err := refuseReferences(params, noRequestURI); err != nil {
		return nil, err
	}
	c, err := p.checkHeadless(ctx, r, params)
	if err != nil {
		return nil, err
	}
	return &CheckedAuthorization{Query: c.req.params(), Client: c.client}, nil
}

func (p *Plugin) checkHeadless(ctx context.Context, r *betterauth.Request, params map[string]any) (*checkedRequest, error) {
	req, err := decodeRequest(params)
	if err != nil {
		return nil, direct(err)
	}
	c, err := p.validate(ctx, r, req, true)
	return c, direct(err)
}

func refuseReferences(params map[string]any, description string) error {
	if _, given := params["request_uri"]; given {
		return badRequest(codeInvalidRequest, description)
	}
	if _, given := params["request"]; given {
		return badRequest("request_not_supported", "request object not supported")
	}
	return nil
}

// readDirect authenticates the client that sends an authorization request directly,
// and returns the parameters without its credentials. client_id then is that of the
// client. The proof of the request is left to bindRequest.
func (p *Plugin) readDirect(ctx context.Context, r *betterauth.Request, given map[string]any, noURI string) (map[string]any, error) {
	clientID, ok := given["client_id"].(string)
	if _, sent := given["client_id"]; sent && !ok {
		return nil, badRequest(codeInvalidRequest, "client_id must be a string")
	}
	if proven, ok := r.Value(provenClientKey{}).(provenClient); ok {
		if clientID != "" && clientID != proven.id {
			return nil, invalidClient("client_id does not match the authenticated client", proven.method, "")
		}
		clientID = proven.id
	} else {
		// First, so that an assertion is not used up in vain.
		if err := p.ChallengeNonce(r); err != nil {
			return nil, err
		}
		c, err := p.AuthenticateClient(ctx, r, bodyCredentials(r), ClientAuthOptions{
			ClientID: clientID, GrantType: oauth.GrantAuthorizationCode, AllowPublic: true,
		})
		if err != nil {
			return nil, err
		}
		clientID = c.ClientID
	}
	if err := refuseReferences(given, noURI); err != nil {
		return nil, err
	}
	params := make(map[string]any, len(given))
	for name, v := range given {
		if !isCredential(name) {
			params[name] = v
		}
	}
	params["client_id"] = clientID
	return params, nil
}

// bodyCredentials reads the credentials of a request whose input has no members for
// them.
func bodyCredentials(r *betterauth.Request) ClientCredentials {
	member := func(name string) *string {
		s, _ := r.Body()[name].(string)
		return ptr(s)
	}
	return ClientCredentials{
		ClientID: member("client_id"), ClientSecret: member("client_secret"),
		ClientAssertion: member("client_assertion"), ClientAssertionType: member("client_assertion_type"),
	}
}

// bindRequest binds the code to the key of the DPoP proof, if the request has one
// (RFC 9449 §10). Without a proof a dpop_jkt does that as well.
func (p *Plugin) bindRequest(ctx context.Context, r *betterauth.Request, req *AuthorizationRequest) error {
	thumbprint, verified := r.Value(provenProofKey{}).(string)
	switch {
	case verified && req.DPoPThumbprint != nil && *req.DPoPThumbprint != thumbprint:
		return badRequest(codeInvalidProof, "DPoP proof key does not match dpop_jkt")
	case !verified && dpopProof(r) == "":
		return nil
	case !verified:
		proof, err := p.VerifyProof(ctx, r, ProofOptions{Thumbprint: text(req.DPoPThumbprint)})
		if err != nil {
			return err
		}
		thumbprint = proof.Thumbprint
	}
	req.DPoPThumbprint = &thumbprint
	return nil
}

// checkSignIn checks that the sign-in of the user is good enough for the request, and
// removes the parameters that are satisfied.
func (p *Plugin) checkSignIn(r *betterauth.Request, req *AuthorizationRequest, s *betterauth.SessionUser) error {
	if req.Prompt != nil && slices.ContainsFunc(req.Prompt.list(), func(s string) bool { return s != promptNone && s != promptLogin }) {
		return badRequest(interactionRequired, "the requested prompt needs the authorization endpoint")
	}
	if s.Session.UserID != s.User.ID || !s.Session.ExpiresAt.After(time.Now()) {
		return badRequest(loginRequired, interactionErrors[loginRequired])
	}
	if (req.Prompt.Has(promptLogin) || !req.MaxAge.allows(&s.Session)) && !createdHere(r, s.Session.ID) {
		return badRequest(loginRequired, "the request requires a new sign-in")
	}
	if req.Prompt.Has(promptLogin) {
		req.Prompt = nil
	}
	req.MaxAge = nil
	return nil
}

// agreed returns what the consent of the user is for. It is an error if one of the
// pages would have to be shown.
func (p *Plugin) agreed(ctx context.Context, c *checkedRequest, s *betterauth.SessionUser) (reference string, err error) {
	interaction := func() Interaction {
		return Interaction{User: &s.User, Session: &s.Session, Scopes: slices.Clone(c.scopes), Query: c.req.params()}
	}
	needed := false
	if next := p.config.SignUp.Next; next != nil {
		page, err := next(ctx, interaction())
		if err != nil {
			return "", err
		}
		needed = page != ""
	}
	if !needed && p.config.PostLogin.enabled() {
		if needed, err = p.config.PostLogin.Needed(ctx, interaction()); err != nil {
			return "", err
		}
	}
	if needed {
		return "", badRequest(interactionRequired, interactionErrors[interactionRequired])
	}
	if reference, err = p.consentReference(ctx, interaction()); err != nil {
		return "", err
	}
	ok, err := p.consented(ctx, c, s.User.ID, reference)
	if err == nil && !ok {
		err = badRequest(consentRequired, interactionErrors[consentRequired])
	}
	return reference, err
}

type createdSessionKey struct{ id string }

// sessionCreated remembers that a user has signed in with this request.
func (*Plugin) sessionCreated(ctx context.Context, s *betterauth.Session) error {
	if r, ok := betterauth.RequestFrom(ctx); ok {
		r.SetValue(createdSessionKey{s.ID}, true)
	}
	return nil
}

func createdHere(r *betterauth.Request, sessionID string) bool {
	return r.Value(createdSessionKey{sessionID}) != nil
}

// What a request has proven already is not verified a second time when it issues a
// code: an assertion and a DPoP proof work only once.
type (
	provenClientKey struct{}
	provenProofKey  struct{}
)

type provenClient struct{ id, method string }

func (p *Plugin) rememberClient(r *betterauth.Request, id, method string) {
	if r.Auth() == p.Auth() {
		r.SetValue(provenClientKey{}, provenClient{id, method})
	}
}

func (p *Plugin) rememberProof(r *betterauth.Request, thumbprint string) {
	if r.Auth() == p.Auth() {
		r.SetValue(provenProofKey{}, thumbprint)
	}
}
