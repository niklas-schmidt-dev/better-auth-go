package oauthprovider

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// AuthorizeInput has the parameters of an authorization request, see
// [AuthorizationRequest] for their names. Over HTTP they are in the query of a GET
// or the form of a POST.
type AuthorizeInput struct {
	Parameters map[string]any `query:",embed"`
}

// resumption says how an authorization request continues that had to wait for a
// page of the application. It is absent for a request of the client itself.
type resumption struct {
	postLoginDone     bool // proven by the signature of the query
	postLoginReturned bool // claimed by the browser
}

type resumptionKey struct{}

// resume runs the authorization request again, with all hooks.
func (p *Plugin) resume(ctx context.Context, r *betterauth.Request, q netx.Query, how resumption) (RedirectResult, error) {
	r.SetValue(resumptionKey{}, &how)
	defer r.SetValue(resumptionKey{}, nil)
	return p.API.Authorize.Dispatch(ctx, r, AuthorizeInput{Parameters: input(q)})
}

func (p *Plugin) authorize(ctx context.Context, r *betterauth.Request, in *AuthorizeInput) (RedirectResult, error) {
	how, _ := r.Value(resumptionKey{}).(*resumption)
	r.SetValue(resumptionKey{}, nil)
	if !slices.Contains(p.config.GrantTypes, oauth.GrantAuthorizationCode) {
		return RedirectResult{}, bare(http.StatusNotFound)
	}
	if r.Header == nil {
		return RedirectResult{}, Error(http.StatusUnauthorized, codeInvalidRequest, "request not found")
	}
	params := in.Parameters
	if r.Method == http.MethodPost && how == nil {
		params = r.Body()
	}
	return (&authorizer{p: p, r: r, resumed: how, raw: params}).run(ctx)
}

// authorizer is an authorization request on its way.
type authorizer struct {
	p       *Plugin
	r       *betterauth.Request
	resumed *resumption
	raw     map[string]any // before decoding
	req     *AuthorizationRequest
	client  *Client
	scopes  []string
	claims  *claimsRequest
	session *betterauth.SessionUser
}

func (a *authorizer) param(name string) string { s, _ := a.raw[name].(string); return s }

// invalid answers a request that could not be read completely. The error goes to
// the client if the redirect URI is known to be the client's.
func (a *authorizer) invalid(ctx context.Context, code, description string) (RedirectResult, error) {
	uri := a.p.trustedRedirect(ctx, a.param("client_id"), a.param("redirect_uri"))
	if uri == "" {
		return a.p.errorPage(a.r, code, description)
	}
	state := a.param("state")
	return redirectTo(a.r, errorURL(uri, code, description, &state, a.p.issuer(a.r), a.inFragment()))
}

var implicitType = regexp.MustCompile(`\b(token|id_token)\b`)

// inFragment reports whether the client expects errors in the fragment, which is
// the default for response types that this server does not support (OAuth 2.0
// Multiple Response Type Encoding Practices §5).
func (a *authorizer) inFragment() bool {
	switch a.param("response_mode") {
	case "fragment":
		return true
	case "query":
		return false
	}
	return implicitType.MatchString(a.param("response_type"))
}

// refuse sends an error to the client.
func (a *authorizer) refuse(code, description string) (RedirectResult, error) {
	return redirectTo(a.r, errorURL(text(a.req.RedirectURI), code, description, a.req.State, a.p.issuer(a.r), false))
}

func (a *authorizer) run(ctx context.Context) (RedirectResult, error) {
	if res, err := a.read(ctx); a.req == nil {
		return res, err
	}
	if res, err := a.identify(ctx); a.client == nil {
		return res, err
	}
	if code, description, err := a.check(ctx); err != nil {
		return RedirectResult{}, err
	} else if code != "" {
		return a.refuse(code, description)
	}

	var err error
	if a.session, err = a.r.Authenticate(ctx, betterauth.AuthenticateOptions{}); err != nil {
		return RedirectResult{}, err
	}
	page, code, err := a.interaction(ctx)
	switch {
	case err != nil:
		return RedirectResult{}, err
	case code != "" && a.req.Prompt.Has(promptNone):
		return a.refuse(code, interactionErrors[code])
	case page != "":
		return a.send(page)
	}
	return a.grant(ctx)
}

var authorizeErrors = fieldCodes{fields: map[string]fieldCode{
	"response_type": {unsupported: "unsupported_response_type"},
	"resource":      {unsupported: codeInvalidTarget},
}}

// read decodes the request and, for a request_uri, loads it. It sets req only if
// the request makes sense.
func (a *authorizer) read(ctx context.Context) (RedirectResult, error) {
	_, hasRequest := a.raw["request"].(string)
	requestURI, hasRequestURI := a.raw["request_uri"].(string)
	switch {
	case hasRequest && hasRequestURI:
		return a.invalid(ctx, codeInvalidRequest, "request and request_uri cannot be used together")
	case hasRequest:
		return a.invalid(ctx, "request_not_supported", "request object not supported")
	case hasRequestURI && a.param("client_id") == "":
		return a.invalid(ctx, codeInvalidRequest, "client_id is required")
	case hasRequestURI && a.p.config.ResolveRequestURI == nil:
		return a.invalid(ctx, "request_uri_not_supported", "request_uri not supported")
	case hasRequestURI:
		clientID := a.param("client_id")
		pushed, err := a.p.config.ResolveRequestURI(ctx, RequestURI{URI: requestURI, ClientID: clientID})
		if err != nil {
			return RedirectResult{}, err
		}
		if pushed == nil {
			return a.invalid(ctx, "invalid_request_uri", "request_uri is invalid or expired")
		}
		// Nothing but the client id counts from the URL (RFC 9126 §4).
		a.raw = input(pushed)
		a.raw["client_id"] = clientID
	}
	req, err := authorizationPlan.DecodeValue(a.raw)
	if err != nil {
		invalid, ok := errors.AsType[*bind.Error](err)
		if !ok {
			return RedirectResult{}, err
		}
		code, description := authorizeErrors.translate(invalid)
		return a.invalid(ctx, code, description)
	}
	if req.Claims == nil {
		if v, given := a.raw["claims"]; given {
			req.Claims = v
		}
	}
	a.r.SetValue(flowKey{}, &flow{query: req.params()})
	if req.ResponseType == nil {
		return a.invalid(ctx, codeInvalidRequest, "response_type is required")
	}
	if req.Prompt.Has(promptSelectAccount) && a.p.config.SelectAccount.Page == "" {
		return a.p.errorPage(a.r, "unsupported_prompt_select_account", "unsupported prompt type")
	}
	a.req = req
	return RedirectResult{}, nil
}

// identify finds the client and checks the redirect URI. Until that is done,
// errors stay on this server.
func (a *authorizer) identify(ctx context.Context) (RedirectResult, error) {
	p, uri := a.p, text(a.req.RedirectURI)
	c, err := p.Client(ctx, a.req.ClientID)
	switch {
	case err != nil:
		return RedirectResult{}, err
	case c == nil:
		return p.errorPage(a.r, codeInvalidClient, "client not found")
	case is(c.Disabled):
		return p.errorPage(a.r, "client_disabled", "client is disabled")
	case !c.Allows(oauth.GrantAuthorizationCode):
		return p.errorPage(a.r, codeUnauthorizedClient, "client is not authorized to use the authorization_code grant")
	case uri == "":
		return p.errorPage(a.r, "invalid_redirect", "redirect_uri is required")
	case !p.allowsTransport(ctx, uri, text(c.ApplicationType) == ApplicationWeb):
		return p.errorPage(a.r, codeInvalidRequest, netx.ErrInsecureRedirect.Error())
	case !p.checkRedirect(ctx, c, uri):
		return p.errorPage(a.r, "invalid_redirect", "invalid redirect uri")
	}
	a.client = c
	return RedirectResult{}, nil
}

// check validates everything else. It returns the error for the client.
func (a *authorizer) check(ctx context.Context) (code, description string, err error) {
	allowed := []string(a.client.Scopes)
	if allowed == nil {
		allowed = a.p.config.Scopes
	}
	scopes, given := a.req.scopes()
	if given {
		invalid := slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return slices.Contains(allowed, s) })
		if len(invalid) > 0 {
			return codeInvalidScope, "The following scopes are invalid: " + strings.Join(invalid, ", "), nil
		}
	}
	openID := slices.Contains(scopes, scopeOpenID)
	if a.p.config.RequireOpenID && !openID {
		return codeInvalidScope, "the openid scope is required", nil
	}
	if !given {
		scopes = allowed
		joined := strings.Join(scopes, " ")
		a.req.Scope = &joined
		openID = slices.Contains(scopes, scopeOpenID)
	}
	a.scopes = scopes
	if a.req.Claims != nil {
		if !openID {
			return codeInvalidRequest, "openid scope must be requested when using the claims parameter", nil
		}
		if a.claims = parseClaims(a.req.Claims); a.claims == nil {
			return codeInvalidRequest, "claims must be a valid Claims request object", nil
		}
		if !a.claims.satisfiable(acr) {
			return codeAccessDenied, "essential acr requirement cannot be met", nil
		}
	}
	if len(a.req.Resource) > 0 {
		// Found out now, the user does not have to consent in vain.
		_, err := a.p.policy(ctx, a.r, a.client.ClientID, a.req.Resource.list(), scopes)
		if err != nil && !isAnswer(err) {
			return "", "", err
		}
		if err != nil {
			return ErrorCode(err), errorDescription(err), nil
		}
	}
	challenge, method := text(a.req.CodeChallenge), text(a.req.CodeChallengeMethod)
	reason := pkceReason(a.client, scopes, text(a.req.Nonce))
	switch {
	case reason != "" && (challenge == "" || method == ""):
		return codeInvalidRequest, reason, nil
	case (challenge == "") != (method == ""):
		return codeInvalidRequest, "code_challenge and code_challenge_method must both be provided", nil
	}
	return "", "", nil
}

// Errors for prompt=none, when the user would have to do something (OpenID
// Connect Core §3.1.2.6).
const (
	loginRequired       = "login_required"
	accountRequired     = "account_selection_required"
	interactionRequired = "interaction_required"
	consentRequired     = "consent_required"
)

var interactionErrors = map[string]string{
	loginRequired:       "authentication required",
	accountRequired:     "End-User account selection is required",
	interactionRequired: "End-User interaction is required",
	consentRequired:     "End-User consent is required",
}

// interaction returns the page the user has to visit next, or "" if nothing is
// left to do, with the error that stands for it.
func (a *authorizer) interaction(ctx context.Context) (page, code string, err error) {
	c, prompt := &a.p.config, a.req.Prompt
	signUpPage := c.SignUp.Page
	if signUpPage == "" {
		signUpPage = c.LoginPage
	}
	if prompt.Has(promptCreate) {
		return signUpPage, loginRequired, nil
	}
	if a.session == nil || prompt.Has(promptLogin) || a.tooOld() {
		return c.LoginPage, loginRequired, nil
	}
	a.req.MaxAge = nil // satisfied; the time on a page must not count
	i := Interaction{User: &a.session.User, Session: &a.session.Session, Scopes: a.scopes}

	if a.resumed == nil {
		selectPage := c.SelectAccount.Page
		if selectPage == "" {
			selectPage = c.LoginPage
		}
		if prompt.Has(promptSelectAccount) {
			return selectPage, accountRequired, nil
		}
		if c.SelectAccount.Needed != nil {
			if needed, err := c.SelectAccount.Needed(ctx, i); needed || err != nil {
				return selectPage, accountRequired, err
			}
		}
	}
	if c.SignUp.Next != nil {
		if page, err := c.SignUp.Next(ctx, i); page != "" || err != nil {
			return page, interactionRequired, err
		}
	}
	if c.PostLogin.enabled() && (a.resumed == nil || !a.resumed.postLoginDone) {
		i.Continued = a.resumed != nil && a.resumed.postLoginReturned
		needed, err := c.PostLogin.Needed(ctx, i)
		if needed || err != nil {
			return c.PostLogin.Page, interactionRequired, err
		}
	}
	return "", "", nil
}

// tooOld reports whether the user has signed in too long ago for max_age.
func (a *authorizer) tooOld() bool {
	if a.req.MaxAge == nil {
		return false
	}
	limit := int64(*a.req.MaxAge)
	return limit == 0 || time.Since(a.session.Session.CreatedAt).Milliseconds() > limit*1000
}

// send redirects to a page of the application, with the signed request.
func (a *authorizer) send(page string) (RedirectResult, error) {
	return redirectTo(a.r, page+"?"+a.p.signQuery(a.req.params(), ""))
}

// grant asks for consent if there is none yet, or issues the code.
func (a *authorizer) grant(ctx context.Context) (RedirectResult, error) {
	p, s := a.p, a.session
	askUser := func() (RedirectResult, error) {
		if a.req.Prompt.Has(promptNone) {
			return a.refuse(consentRequired, interactionErrors[consentRequired])
		}
		cleared := ""
		if p.config.PostLogin.enabled() {
			cleared = s.Session.ID
		}
		return redirectTo(a.r, p.config.ConsentPage+"?"+p.signQuery(a.req.params(), cleared))
	}
	if a.req.Prompt.Has(promptConsent) {
		return askUser()
	}
	reference, err := p.consentReference(ctx, Interaction{User: &s.User, Session: &s.Session, Scopes: a.scopes})
	if err != nil {
		return RedirectResult{}, err
	}
	resources := a.req.Resource.list()
	if !is(a.client.SkipConsent) {
		consent, err := p.findConsent(ctx, a.client.ClientID, s.User.ID, reference)
		if err != nil {
			return RedirectResult{}, err
		}
		if consent == nil || !containsAll(consent.Scopes, a.scopes) || !containsAll(consent.Resources, resources) ||
			!containsAll(consent.UserInfo, a.claims.userInfoClaims(p.supportedClaims())) {
			return askUser()
		}
	}
	return a.issueCode(ctx, &CodeGrant{
		Request: *a.req, UserID: s.User.ID, SessionID: s.Session.ID, ReferenceID: reference, Resources: resources,
		AuthTime: s.Session.CreatedAt.UnixMilli(),
	})
}

func (a *authorizer) issueCode(ctx context.Context, g *CodeGrant) (RedirectResult, error) {
	code := secret.RandomStringFrom(32, secret.Alphanumeric)
	id, err := a.p.StoredToken(ctx, Token{KindCode, code})
	if err != nil {
		return RedirectResult{}, err
	}
	value, err := g.encode()
	if err != nil {
		return RedirectResult{}, err
	}
	now := seconds()
	err = a.p.Auth().Verifications.Create(ctx, &betterauth.Verification{
		Identifier: id, Value: value, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(a.p.config.Lifetimes.Code),
	})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return a.refuse(codeServerError, "unable to issue an authorization code")
	}
	if err != nil {
		return RedirectResult{}, err
	}
	u, err := netx.ParseURL(text(a.req.RedirectURI))
	if err != nil {
		return RedirectResult{}, err
	}
	q := netx.ParseQuery(u.Query)
	q.Set("code", code)
	if text(a.req.State) != "" {
		q.Set("state", *a.req.State)
	}
	q.Set("iss", a.p.issuer(a.r))
	return redirectTo(a.r, u.WithQuery(q.String()).String())
}

func (p *Plugin) consentReference(ctx context.Context, i Interaction) (string, error) {
	if p.config.PostLogin.Reference == nil {
		return "", nil
	}
	return p.config.PostLogin.Reference(ctx, i)
}

// findConsent returns the consent for exactly this reference, or nil. An empty
// one was stored as NULL or as an empty string.
func (p *Plugin) findConsent(ctx context.Context, clientID, userID, reference string) (*Consent, error) {
	of := db.Eq("referenceId", reference)
	if reference == "" {
		of = db.Or(db.Eq("referenceId", nil), db.Eq("referenceId", ""))
	}
	c, err := p.Auth().DB().First[Consent](ctx, db.Eq("clientId", clientID), db.Eq("userId", userID), of)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return c, err
}
