package oauthprovider

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// ConsentInput is the decision of the user on the consent page.
type ConsentInput struct {
	Accept bool `json:"accept" doc:"Accept or deny user consent for a set of scopes"`
	// Scope and Claims limit the consent to a part of the request.
	Scope  *string      `json:"scope" doc:"List of accept of accepted space-separated scopes. If none is provided, then all originally requested scopes are accepted."`
	Claims *ClaimsParam `json:"claims" doc:"Accepted OIDC claims request object. If none is provided, then all originally requested claims are accepted."`
	// ReferenceID is what the user has chosen to consent for. PostLogin.Reference
	// decides about it.
	ReferenceID *string `json:"reference_id" check:"min=1" doc:"The reference the user chose for this consent, such as an organization ID. postLogin.consentReferenceId receives it and decides whether to accept it."`
	Query       *string `json:"oauth_query" doc:"The redirected page's query parameters"`
}

// ClaimsParam is a claims parameter (OpenID Connect Core §5.5): a string with
// JSON, or an object.
type ClaimsParam struct{ Value any }

// UnmarshalValue implements bind.Unmarshaler.
func (c *ClaimsParam) UnmarshalValue(v any) error {
	switch v.(type) {
	case string, map[string]any:
	default:
		return errors.New("Invalid input")
	}
	if parseClaims(v) == nil {
		return errors.New("claims must be a valid Claims request object")
	}
	c.Value = v
	return nil
}

// MarshalJSON implements json.Marshaler.
func (c ClaimsParam) MarshalJSON() ([]byte, error) { return jsonx.Marshal(c.Value) }

// JSONSchema implements bind.Schemaer.
func (ClaimsParam) JSONSchema() *bind.Schema {
	return &bind.Schema{AnyOf: []*bind.Schema{
		{Type: bind.Types{"string"}},
		{Type: bind.Types{"object"}, PropertyNames: &bind.Schema{Type: bind.Types{"string"}}, AdditionalProperties: &bind.Schema{}},
	}}
}

func missingQuery() error { return badRequest(codeInvalidRequest, "missing oauth query") }

// consent stores the user's decision and continues the authorization request.
func (p *Plugin) consent(ctx context.Context, r *betterauth.Request, in *ConsentInput) (RedirectResult, error) {
	f := flowOf(r)
	if f == nil || len(f.query) == 0 {
		return RedirectResult{}, missingQuery()
	}
	q := f.query
	get := func(name string) string { v, _ := q.Get(name); return v }
	clientID := get("client_id")
	if clientID == "" {
		return RedirectResult{}, badRequest(codeInvalidClient, "client_id is required")
	}
	offered := consentParts{scopes: scopeList(get("scope")), resources: values(q, "resource")}
	approved := offered
	if in.Scope != nil {
		if approved.scopes = scopeList(*in.Scope); !containsAll(offered.scopes, approved.scopes) {
			return RedirectResult{}, badRequest(codeInvalidRequest, "Scope not originally requested")
		}
	}
	supported := p.supportedClaims()
	wanted := parseClaims(get("claims"))
	offered.claims = wanted.userInfoClaims(supported)
	approved.claims = offered.claims
	if in.Claims != nil {
		approved.claims = parseClaims(in.Claims.Value).userInfoClaims(supported)
		if !containsAll(offered.claims, approved.claims) {
			return RedirectResult{}, badRequest(codeInvalidRequest, "Claim not originally requested")
		}
	}
	s := r.Session() // see betterauth.NeedSession
	if h, parameter := p.approvalHandler(input(q)); h != nil {
		// What the extension records must not come from a session that was revoked.
		var err error
		if s, err = r.AuthenticateStored(ctx); err != nil {
			return RedirectResult{}, err
		}
		if s == nil {
			return p.approvalProblem(ctx, r, h, get(parameter), sessionGone())
		}
		if !in.Accept {
			target, err := h.Deny(ctx, get(parameter), s.User.ID)
			if err != nil {
				return p.approvalProblem(ctx, r, h, get(parameter), err)
			}
			return RedirectResult{Redirect: true, URL: target}, nil
		}
	}
	if !in.Accept {
		return p.denied(ctx, r, clientID, q)
	}
	if in.ReferenceID != nil && p.config.PostLogin.Reference == nil {
		// The user would believe to have consented for it.
		return RedirectResult{}, badRequest(codeInvalidRequest, "reference_id requires postLogin.consentReferenceId")
	}

	loggedIn := false
	if prompt := Prompt(get("prompt")); prompt.Has(promptLogin) {
		// The page must not be opened without the login that was asked for.
		if loggedIn = f.signedInSince(&s.Session); !loggedIn {
			answerJSON(r)
			return p.resume(ctx, r, q, resumption{})
		}
	}
	reference, err := p.consentReference(ctx, Interaction{
		User: &s.User, Session: &s.Session, Scopes: slices.Clone(approved.scopes), Query: slices.Clone(q),
		Consent: &ConsentChoice{ReferenceID: text(in.ReferenceID)},
	})
	if err != nil {
		return RedirectResult{}, err
	}
	if err := p.saveConsent(ctx, consentKey{clientID, s.User.ID, reference}, offered, approved); err != nil {
		return RedirectResult{}, err
	}

	q = withoutPrompt(q, promptConsent)
	if in.Scope != nil {
		q.Set("scope", strings.Join(approved.scopes, " "))
	}
	if in.Claims != nil {
		rest, err := wanted.restricted(approved.claims)
		if err != nil {
			return RedirectResult{}, err
		}
		if q.Del("claims"); rest != "" {
			q.Set("claims", rest)
		}
	}
	if loggedIn {
		q = withoutMaxAge(withoutPrompt(q, promptLogin))
	}
	answerJSON(r)
	return p.resume(ctx, r, q, resumption{
		postLoginDone: f.postLogin != "" && f.postLogin == s.Session.ID, consent: &acceptance{reference},
	})
}

func (p *Plugin) approvalProblem(ctx context.Context, r *betterauth.Request, h *ApprovalHandler, id string, problem error) (RedirectResult, error) {
	target, err := p.approvalError(ctx, r, h, id, problem)
	return RedirectResult{Redirect: true, URL: target}, err
}

func (p *Plugin) denied(ctx context.Context, r *betterauth.Request, clientID string, q netx.Query) (RedirectResult, error) {
	const description = "User denied access"
	uri, _ := q.Get("redirect_uri")
	if uri = p.trustedRedirect(ctx, clientID, uri); uri == "" {
		answerJSON(r)
		return p.errorPage(r, codeAccessDenied, description)
	}
	state, _ := q.Get("state")
	return RedirectResult{Redirect: true, URL: errorURL(uri, codeAccessDenied, description, &state, p.issuer(r), false)}, nil
}

// ContinueInput takes an authorization request up again. One of the three says which page
// the user returns from.
type ContinueInput struct {
	Selected  *bool   `json:"selected" doc:"Confirms an account has been selected and authorization can proceed."`
	Created   *bool   `json:"created" doc:"Confirms an account was registered"`
	PostLogin *bool   `json:"postLogin" doc:"Resumes after the post login page, which is asked again whether anything is left to do."`
	Query     *string `json:"oauth_query" doc:"The redirected page's query parameters"`
}

// proceed continues an authorization request after a page of the application.
func (p *Plugin) proceed(ctx context.Context, r *betterauth.Request, in *ContinueInput) (RedirectResult, error) {
	if !is(in.Selected) && !is(in.Created) && !is(in.PostLogin) {
		return RedirectResult{}, badRequest(codeInvalidRequest, "Missing parameters")
	}
	f := flowOf(r)
	if f == nil || len(f.query) == 0 {
		return RedirectResult{}, missingQuery()
	}
	answerJSON(r)
	switch {
	case is(in.Selected):
		return p.resume(ctx, r, withoutPrompt(f.query, promptSelectAccount), resumption{})
	case is(in.Created):
		return p.resume(ctx, r, withoutPrompt(f.query, promptCreate), resumption{})
	}
	// The browser only claims that the step is done. The signature on the way to
	// the consent page proves it, for this session.
	return p.resume(ctx, r, f.query, resumption{postLoginReturned: true, postLoginDone: f.postLogin != "" && f.postLogin == r.Session().Session.ID})
}

// Names under which the request survives the way through another identity
// provider, in OAuthState.ServerData.
const (
	stateQuery    = "query"
	stateIssuedAt = "signedQueryIssuedAtMs"
)

// receiveQuery is a before hook for requests from a page that carry the signed
// authorization request.
func (p *Plugin) receiveQuery(_ context.Context, r *betterauth.Request) error {
	given, _ := r.Body()["oauth_query"].(string)
	q := netx.ParseQuery(given)
	if !verifyQuery(p.Auth().Keys(), q) {
		e := Error(http.StatusBadRequest, "invalid_signature", "")
		return e
	}
	f := parseFlow(q)
	r.SetValue(flowKey{}, f)
	if r.Path == "/sign-in/social" || r.Path == "/sign-in/sso" {
		r.OAuth().AddData(stateQuery, f.query.String())
		if !f.issuedAt.IsZero() {
			r.OAuth().AddData(stateIssuedAt, f.issuedAt.UnixMilli())
		}
	}
	return nil
}

func carriesQuery(r *betterauth.Request) bool { return js.Bool(r.Body()["oauth_query"]) }

// signedIn matches requests that have created a session. The endpoints of the
// flow itself are left out: they only extend one, and continue by themselves.
func (p *Plugin) signedIn(r *betterauth.Request) bool {
	return r.NewSession() != nil && !slices.Contains([]string{pathAuthorize, pathConsent, pathContinue}, r.Path)
}

// submitsForm reports whether the browser has left the page for the response, as
// opposed to a script that waits for it.
func submitsForm(h http.Header) bool {
	accept := strings.ToLower(h.Get("Accept"))
	mode := strings.ToLower(h.Get("Sec-Fetch-Mode"))
	return mode == "navigate" || mode == "" && (strings.Contains(accept, "text/html") || strings.Contains(accept, "application/xhtml+xml"))
}

// continueAfterSignIn is an after hook that takes the user back to the
// authorization request which the sign-in was for.
func (p *Plugin) continueAfterSignIn(ctx context.Context, r *betterauth.Request) error {
	f := flowOf(r)
	if f == nil {
		st := r.OAuth().State()
		if st == nil {
			return nil
		}
		query, _ := st.ServerData[stateQuery].(string)
		if query == "" {
			return nil
		}
		f = &flow{query: netx.ParseQuery(query), issuedAt: millis(js.Number(st.ServerData[stateIssuedAt]))}
	}
	s, err := p.Auth().Sessions.Get(ctx, r.NewSession().Session.Token)
	if errors.Is(err, db.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	r.SetSession(s)
	if !submitsForm(r.Header) {
		answerJSON(r)
	}
	q := withoutPrompt(f.query, promptLogin)
	if f.signedInSince(&s.Session) {
		q = withoutMaxAge(q)
	}
	res, err := p.resume(ctx, r, q, resumption{})
	if err != nil {
		return err
	}
	r.SetResult(res)
	return nil
}
