package oauthprovider

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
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
	// consent is set only by the request in which the user has accepted. A query that
	// comes back is no consent.
	consent *acceptance
}

// acceptance says what the user has just consented for.
type acceptance struct{ reference string }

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
	if r.Header == nil {
		return RedirectResult{}, Error(http.StatusUnauthorized, codeInvalidRequest, "request not found")
	}
	params := in.Parameters
	if r.Method == http.MethodPost && how == nil {
		params = formParameters(r)
	}
	return (&authorizer{p: p, r: r, resumed: how, raw: params}).run(ctx)
}

// formParameters returns the parameters of a form in the same way as those of a
// query, with all values of one that is repeated. What a hook has replaced stays.
func formParameters(r *betterauth.Request) map[string]any {
	form, ok := rawForm(r)
	if !ok {
		return r.Body()
	}
	params := maps.Clone(r.Body())
	for name, all := range input(form) {
		// The body has the last value.
		if list, repeated := all.([]any); repeated && params[name] == list[len(list)-1] {
			params[name] = list
		}
	}
	return params
}

// authorizer is a request on its way through the pages of the application: an
// authorization request, or another one that a user has to approve.
type authorizer struct {
	p       *Plugin
	r       *betterauth.Request
	resumed *resumption
	raw     map[string]any // before decoding
	checkedRequest
	pushed   bool
	approval *approval // nil for an authorization request
	session  *betterauth.SessionUser
}

func (a *authorizer) param(name string) string { s, _ := a.raw[name].(string); return s }

func (a *authorizer) run(ctx context.Context) (RedirectResult, error) {
	if h, parameter := a.p.approvalHandler(a.raw); h != nil {
		return a.runApproval(ctx, h, parameter)
	}
	if !slices.Contains(a.p.config.GrantTypes, oauth.GrantAuthorizationCode) {
		return RedirectResult{}, bare(http.StatusNotFound)
	}
	err := a.prepare(ctx)
	if refused, ok := errors.AsType[*refusal](err); ok {
		return a.refuse(ctx, refused)
	}
	if err != nil {
		return RedirectResult{}, err
	}
	return a.interact(ctx)
}

// prepare checks the request. Nothing of it depends on what the user does.
func (a *authorizer) prepare(ctx context.Context) error {
	reference, err := a.dereference(ctx)
	if err != nil {
		return err
	}
	if a.req, err = decodeRequest(a.raw); err != nil {
		return err
	}
	a.r.SetValue(flowKey{}, &flow{query: a.req.params()})
	checked, err := a.p.validate(ctx, a.r, a.req, false)
	if err != nil {
		return err
	}
	a.checkedRequest = *checked
	if a.resumed == nil && !reference && (a.p.config.PushedRequests.Required || is(a.client.RequirePushedRequests)) {
		return &refusal{codeInvalidRequest, "pushed authorization request is required", toClient}
	}
	if a.session, err = a.r.Authenticate(ctx, betterauth.AuthenticateOptions{}); err != nil {
		return err
	}
	return a.askPolicy(ctx)
}

// dereference replaces a request_uri by the parameters behind it. It reports whether
// there was one. A request that is resumed has them already.
func (a *authorizer) dereference(ctx context.Context) (bool, error) {
	_, hasObject := a.raw["request"].(string)
	uri, given := a.raw["request_uri"].(string)
	clientID, wrong := a.param("client_id"), func(code, description string) error { return &refusal{code, description, toTrusted} }
	switch {
	case hasObject && given:
		return true, wrong(codeInvalidRequest, "request and request_uri cannot be used together")
	case hasObject:
		return false, wrong("request_not_supported", "request object not supported")
	case !given:
		return false, nil
	case a.resumed != nil:
		a.pushed = true
		return true, nil
	case clientID == "":
		return true, wrong(codeInvalidRequest, "client_id is required")
	case !a.p.pushes() && a.p.config.ResolveRequestURI == nil:
		return true, wrong("request_uri_not_supported", "request_uri not supported")
	}
	params, found, err := a.p.loadPushed(ctx, uri, clientID)
	if err != nil {
		return true, err
	}
	a.pushed = params != nil
	if !found && a.p.config.ResolveRequestURI != nil {
		q, err := a.p.config.ResolveRequestURI(ctx, RequestURI{URI: uri, ClientID: clientID})
		if err != nil {
			return true, err
		}
		if q != nil {
			params = input(q)
		}
	}
	if params == nil {
		return true, wrong(codeInvalidRequestURI, invalidRequestURI)
	}
	// Nothing but the client id counts from the URL (RFC 9126 §4).
	delete(params, "request_uri")
	params["client_id"] = clientID
	if a.pushed {
		params["request_uri"] = uri // which the code uses up
	}
	a.raw = params
	return true, nil
}

// askPolicy runs the hooks that decide about the request.
func (a *authorizer) askPolicy(ctx context.Context) error {
	login, err := a.p.beforeAuthorization(ctx, AuthorizationAttempt{
		Query: a.req.params(), Client: a.client, Session: a.session, Pushed: a.pushed,
	})
	if err != nil || !login {
		return err
	}
	if a.req.Prompt.Has(promptNone) {
		return &refusal{loginRequired, interactionErrors[loginRequired], toClient}
	}
	prompts := []string{promptLogin}
	if a.req.Prompt != nil {
		prompts = unique(append(prompts, a.req.Prompt.list()...))
	}
	a.req.Prompt = new(Prompt(strings.Join(prompts, " ")))
	return nil
}

// beforeAuthorization runs the hooks of the extensions and that of the
// configuration. What they refuse is a *refusal.
func (p *Plugin) beforeAuthorization(ctx context.Context, in AuthorizationAttempt) (login bool, err error) {
	var hooks []func(context.Context, AuthorizationAttempt) (bool, error)
	for _, e := range p.extensions {
		hooks = append(hooks, e.BeforeAuthorization)
	}
	in.Query = withoutCredentials(in.Query)
	in.Query.Del("request")
	in.Query.Del("request_uri")
	for _, hook := range append(hooks, p.config.BeforeAuthorization) {
		if hook == nil {
			continue
		}
		attempt := in
		attempt.Query = slices.Clone(in.Query)
		again, err := hook(ctx, attempt)
		if err != nil {
			code, description := ErrorCode(err), errorDescription(err)
			if code == "" {
				return false, err
			}
			if description == "" {
				description = "the authorization request was refused"
			}
			return false, &refusal{code, description, toClient}
		}
		login = login || again
	}
	return login, nil
}

// refuse sends an error where it belongs.
func (a *authorizer) refuse(ctx context.Context, e *refusal) (RedirectResult, error) {
	if e.to == toClient {
		return a.tell(e.code, e.description)
	}
	uri := ""
	if e.to == toTrusted {
		uri = a.p.trustedRedirect(ctx, a.param("client_id"), a.param("redirect_uri"))
	}
	if uri == "" {
		return a.p.errorPage(a.r, e.code, e.description)
	}
	state := a.param("state")
	return redirectTo(a.r, errorURL(uri, e.code, e.description, &state, a.p.issuer(a.r), a.inFragment()))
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

// tell sends an error to the client, once its redirect URI is known.
func (a *authorizer) tell(code, description string) (RedirectResult, error) {
	uri := text(a.req.RedirectURI)
	if uri == "" {
		return a.p.errorPage(a.r, code, description)
	}
	return redirectTo(a.r, errorURL(uri, code, description, a.req.State, a.p.issuer(a.r), false))
}

// interact sends the user to the next page, or grants the request once none is left.
func (a *authorizer) interact(ctx context.Context) (RedirectResult, error) {
	page, code, err := a.nextPage(ctx)
	switch {
	case err != nil:
		return RedirectResult{}, err
	case code != "" && a.req.Prompt.Has(promptNone):
		return a.tell(code, interactionErrors[code])
	case page != "":
		return a.send(page)
	}
	return a.grant(ctx)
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

// nextPage returns the page the user has to visit next, or "" if nothing is left
// to do, with the error that stands for it.
func (a *authorizer) nextPage(ctx context.Context) (page, code string, err error) {
	c, prompt := &a.p.config, a.req.Prompt
	signUpPage := c.SignUp.Page
	if signUpPage == "" {
		signUpPage = c.LoginPage
	}
	if prompt.Has(promptCreate) {
		return signUpPage, loginRequired, nil
	}
	if a.session == nil || prompt.Has(promptLogin) || !a.req.MaxAge.allows(&a.session.Session) {
		return c.LoginPage, loginRequired, nil
	}
	a.req.MaxAge = nil // satisfied; the time on a page must not count

	if a.resumed == nil {
		selectPage := c.SelectAccount.Page
		if selectPage == "" {
			selectPage = c.LoginPage
		}
		if prompt.Has(promptSelectAccount) {
			return selectPage, accountRequired, nil
		}
		if c.SelectAccount.Needed != nil {
			if needed, err := c.SelectAccount.Needed(ctx, a.interaction()); needed || err != nil {
				return selectPage, accountRequired, err
			}
		}
	}
	if c.SignUp.Next != nil {
		if page, err := c.SignUp.Next(ctx, a.interaction()); page != "" || err != nil {
			return page, interactionRequired, err
		}
	}
	if c.PostLogin.enabled() && (a.resumed == nil || !a.resumed.postLoginDone) {
		i := a.interaction()
		i.Continued = a.resumed != nil && a.resumed.postLoginReturned
		needed, err := c.PostLogin.Needed(ctx, i)
		if needed || err != nil {
			return c.PostLogin.Page, interactionRequired, err
		}
	}
	return "", "", nil
}

// interaction is the input of a callback, with a copy of the request.
func (a *authorizer) interaction() Interaction {
	return Interaction{User: &a.session.User, Session: &a.session.Session, Scopes: slices.Clone(a.scopes), Query: a.req.params()}
}

// allows reports whether the user has signed in recently enough.
func (m *MaxAge) allows(s *betterauth.Session) bool {
	return m == nil || *m > 0 && time.Since(s.CreatedAt).Milliseconds() <= int64(*m)*1000
}

// send redirects to a page of the application, with the signed request.
func (a *authorizer) send(page string) (RedirectResult, error) {
	return redirectTo(a.r, page+"?"+a.p.signQuery(a.req.params(), ""))
}

func (a *authorizer) askConsent() (RedirectResult, error) {
	cleared := ""
	if a.p.config.PostLogin.enabled() {
		cleared = a.session.Session.ID
	}
	return redirectTo(a.r, a.p.config.ConsentPage+"?"+a.p.signQuery(a.req.params(), cleared))
}

// grant asks for consent if there is none yet, or approves the request.
func (a *authorizer) grant(ctx context.Context) (RedirectResult, error) {
	p, s := a.p, a.session
	var accepted *acceptance
	if a.resumed != nil {
		accepted = a.resumed.consent
	}
	if a.req.Prompt.Has(promptConsent) || a.approval != nil && a.approval.RequireConsent && accepted == nil {
		return a.askConsent()
	}
	var reference string
	if accepted != nil {
		reference = accepted.reference
	} else {
		var err error
		if reference, err = p.consentReference(ctx, a.interaction()); err != nil {
			return RedirectResult{}, err
		}
	}
	consented, err := p.consented(ctx, &a.checkedRequest, s.User.ID, reference)
	switch {
	case err != nil:
		return RedirectResult{}, err
	case !consented && a.req.Prompt.Has(promptNone):
		return a.tell(consentRequired, interactionErrors[consentRequired])
	case !consented:
		return a.askConsent()
	}
	judged, err := p.authContext(ctx, AuthContextInput{User: &s.User, Session: &s.Session, Client: a.client, Scopes: a.scopes}, &a.checkedRequest)
	if err != nil {
		return a.unjudged(ctx, err)
	}
	if !a.claims.satisfiable(judged.acr()) {
		return a.tell(essentialACR().code, essentialACR().description)
	}
	if a.approval != nil {
		return a.approve(ctx, Approval{
			Query: a.req.params(), UserID: s.User.ID, SessionID: s.Session.ID, ReferenceID: reference, AuthTime: s.Session.CreatedAt, AuthContext: judged,
		})
	}
	return a.issueCode(ctx, &CodeGrant{
		Request: *a.req, UserID: s.User.ID, SessionID: s.Session.ID, ReferenceID: reference, Resources: a.req.Resource.list(),
		AuthTime: s.Session.CreatedAt.UnixMilli(), AuthContext: judged,
	})
}

// unjudged reports that Config.AuthContext has failed.
func (a *authorizer) unjudged(ctx context.Context, err error) (RedirectResult, error) {
	if !isAnswer(err) {
		return RedirectResult{}, err
	}
	if a.approval != nil {
		return a.failApproval(ctx, err)
	}
	code, description := ErrorCode(err), errorDescription(err)
	if code == "" {
		code = codeServerError
	}
	if description == "" {
		description = "authentication context unavailable"
	}
	return a.tell(code, description)
}

// consented reports whether the user has agreed to everything in the request, or
// does not have to.
func (p *Plugin) consented(ctx context.Context, c *checkedRequest, userID, reference string) (bool, error) {
	if is(c.client.SkipConsent) {
		return true, nil
	}
	consent, err := p.findConsent(ctx, c.client.ClientID, userID, reference)
	if err != nil || consent == nil {
		return false, err
	}
	return consent.covers(c.scopes, c.req.Resource.list(), c.claims.userInfoClaims(p.supportedClaims())), nil
}

func (a *authorizer) issueCode(ctx context.Context, g *CodeGrant) (RedirectResult, error) {
	code, err := a.p.storeCode(ctx, g)
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return a.tell(codeServerError, notStored)
	}
	if err != nil {
		return RedirectResult{}, err
	}
	if a.req.RequestURI != nil {
		// The code comes first: if it cannot be stored, the client can come again. It
		// is not delivered if another request has used the request_uri.
		first, err := a.p.usePushed(ctx, *a.req.RequestURI)
		if !first {
			err = errors.Join(err, a.p.Auth().Verifications.Delete(context.WithoutCancel(ctx), code.id))
		}
		if err != nil {
			return RedirectResult{}, err
		}
		if !first {
			return a.tell(codeInvalidRequestURI, invalidRequestURI)
		}
	}
	u, err := a.p.codeURL(a.r, text(a.req.RedirectURI), text(a.req.State), code.plain)
	if err != nil {
		return RedirectResult{}, err
	}
	return redirectTo(a.r, u)
}

const notStored = "unable to issue an authorization code"

type newCode struct {
	plain, id string
	expiresAt time.Time
}

// storeCode creates an authorization code. The error is betterauth.ErrCancelWrite if
// a hook has kept it from being stored.
func (p *Plugin) storeCode(ctx context.Context, g *CodeGrant) (*newCode, error) {
	now := seconds()
	c := &newCode{plain: secret.RandomStringFrom(32, secret.Alphanumeric), expiresAt: now.Add(p.config.Lifetimes.Code)}
	var err error
	if c.id, err = p.StoredToken(ctx, Token{KindCode, c.plain}); err != nil {
		return nil, err
	}
	value, err := g.encode()
	if err != nil {
		return nil, err
	}
	return c, p.Auth().Verifications.Create(ctx, &betterauth.Verification{
		Identifier: c.id, Value: value, CreatedAt: now, UpdatedAt: now, ExpiresAt: c.expiresAt,
	})
}

// codeURL is the redirect URI of a client with a code (RFC 6749 §4.1.2, RFC 9207).
func (p *Plugin) codeURL(r *betterauth.Request, redirectURI, state, code string) (string, error) {
	u, err := netx.ParseURL(redirectURI)
	if err != nil {
		return "", err
	}
	q := netx.ParseQuery(u.Query)
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", p.issuer(r))
	return u.WithQuery(q.String()).String(), nil
}

func (p *Plugin) consentReference(ctx context.Context, i Interaction) (string, error) {
	if p.config.PostLogin.Reference == nil {
		return "", nil
	}
	return p.config.PostLogin.Reference(ctx, i)
}
