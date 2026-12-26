package oauthprovider

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// approval is a request of an extension that waits for the user.
type approval struct {
	*ApprovalRequest
	handler *ApprovalHandler
	id      string
}

// approvalHandler returns the handler for a request to /oauth2/authorize that is no
// authorization request, and the parameter with its id, or nil.
func (p *Plugin) approvalHandler(params map[string]any) (h *ApprovalHandler, parameter string) {
	for _, name := range []string{"response_type", "request_uri"} {
		if _, given := params[name]; given {
			return nil, ""
		}
	}
	for _, e := range p.extensions {
		for _, name := range slices.Sorted(maps.Keys(e.Approvals)) {
			if id, _ := params[name].(string); id != "" {
				return e.Approvals[name], name
			}
		}
	}
	return nil, ""
}

// runApproval sends the user through the same pages as an authorization request.
func (a *authorizer) runApproval(ctx context.Context, h *ApprovalHandler, parameter string) (RedirectResult, error) {
	a.approval = &approval{handler: h, id: a.param(parameter)}
	var err error
	if a.session, err = a.r.Authenticate(ctx, betterauth.AuthenticateOptions{}); err != nil {
		return RedirectResult{}, err
	}
	in := ApprovalInput{ID: a.approval.id, Session: a.session}
	if a.resumed != nil {
		in.Signed = output(a.raw)
	} else if a.session == nil {
		// Whoever has not signed in learns nothing about the request, not even
		// whether there is one.
		return redirectTo(a.r, a.p.config.LoginPage+"?"+a.p.signQuery(netx.Params(parameter, a.approval.id), ""))
	}
	request, err := h.Load(ctx, in)
	if err == nil && is(request.Client.Disabled) {
		err = clientDisabled().answer()
	}
	if err != nil {
		return a.failApproval(ctx, err)
	}
	a.approval.ApprovalRequest = request
	if a.req, err = decodeRequest(input(request.Query)); err != nil {
		return RedirectResult{}, err
	}
	a.client, a.claims = request.Client, parseClaims(a.req.Claims)
	a.scopes, _ = a.req.scopes()
	return a.interact(ctx)
}

// approve tells the extension that the user has approved the request.
func (a *authorizer) approve(ctx context.Context, in Approval) (RedirectResult, error) {
	// The session may come from the cookie cache and be revoked by now.
	s, err := a.p.Auth().Sessions.Get(ctx, a.session.Session.Token)
	if errors.Is(err, db.ErrNotFound) || err == nil && (s.Session.ID != in.SessionID || !s.Session.ExpiresAt.After(time.Now())) {
		return a.failApproval(ctx, sessionGone())
	}
	if err != nil {
		return RedirectResult{}, err
	}
	target, err := a.approval.Approve(ctx, in)
	if err != nil {
		return a.failApproval(ctx, err)
	}
	return redirectTo(a.r, target)
}

func (a *authorizer) failApproval(ctx context.Context, err error) (RedirectResult, error) {
	target, err := a.p.approvalError(ctx, a.r, a.approval.handler, a.approval.id, err)
	if err != nil {
		return RedirectResult{}, err
	}
	return redirectTo(a.r, target)
}

func sessionGone() error {
	return Error(http.StatusUnauthorized, codeAccessDenied, "session is no longer active")
}

// approvalError returns the page that tells the user about an [Error]. Other errors
// are returned.
func (p *Plugin) approvalError(ctx context.Context, r *betterauth.Request, h *ApprovalHandler, id string, err error) (string, error) {
	if !isAnswer(err) {
		return "", err
	}
	target := ""
	if h.ErrorPage != nil {
		target = h.ErrorPage(ctx, id)
	}
	if target == "" {
		target = p.errorPageURL(r)
	}
	return errorURL(target, cmp.Or(ErrorCode(err), codeInvalidRequest), cmp.Or(errorDescription(err), "invalid request"), nil, "", false), nil
}

// output is the inverse of input, except for the order of the names.
func output(params map[string]any) netx.Query {
	q := netx.Query{}
	for _, name := range slices.Sorted(maps.Keys(params)) {
		if list, ok := params[name].([]any); ok {
			for _, v := range list {
				q.Add(name, js.String(v))
			}
			continue
		}
		q.Add(name, js.String(params[name]))
	}
	return q
}

func checkApprovals(e *Extension) error {
	for name, h := range e.Approvals {
		switch {
		case strings.TrimSpace(name) == "":
			return errors.New("oauthprovider: extension with an empty parameter in Approvals")
		case h == nil || h.Load == nil || h.Deny == nil:
			return errors.New("oauthprovider: the ApprovalHandler of " + name + " needs Load and Deny")
		}
	}
	return nil
}
