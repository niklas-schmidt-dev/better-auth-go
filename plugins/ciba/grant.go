package ciba

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const scopeOffline = "offline_access"

// redeem is the grant of the token endpoint (CIBA §10.1, §11). An approved request is used
// up only when everything else is right, so that the client can try again.
func (p *Plugin) redeem(ctx context.Context, g *oauthprovider.Grant) (none oauthprovider.TokenResponse, err error) {
	id, _ := g.Input.Extra["auth_req_id"].(string)
	if id == "" {
		return none, oauthprovider.Error(400, codeInvalidRequest, "auth_req_id is required")
	}
	client, err := g.AuthenticateClient(ctx, oauthprovider.ClientAuthOptions{})
	if err != nil {
		return none, err
	}
	row, err := p.approved(ctx, id, client.ClientID)
	if err != nil {
		return none, err
	}
	if _, given := g.Input.Extra["authorization_details"]; given {
		return none, refuse(codeInvalidDetails, ErrDetailsOnPoll)
	}
	issue := oauthprovider.Issue{
		Client: client.Client, Actor: row.Actor, ReferenceID: value(row.ReferenceID), AuthTime: value(row.AuthTime),
		AuthContext: oauthprovider.AuthContext{ACR: value(row.ACR), AMR: filled(row.AMR)}, Request: row,
	}
	if issue.Details, err = row.details(); err != nil {
		return none, err
	}
	if err := checkActor(row.Actor); err != nil {
		return none, err
	}
	issue.Scopes = strings.Fields(row.Scope)
	if len(issue.Details) > 0 || issue.Actor != nil { // for which there are no refresh tokens
		issue.Scopes = slices.DeleteFunc(issue.Scopes, func(s string) bool { return s == scopeOffline })
	}
	if err := client.CheckScopes(issue.Scopes); err != nil {
		return none, err
	}
	issue.GrantedResources = filled(row.Resources)
	issue.Resources = issue.GrantedResources
	if len(g.Input.Resource) > 0 { // a part of what was approved (RFC 8707 §2.2)
		issue.Resources = nil
		for _, uri := range g.Input.Resource {
			if !slices.Contains(issue.GrantedResources, string(uri)) {
				return none, refuse("invalid_target", ErrUnapprovedResource)
			}
			issue.Resources = append(issue.Resources, string(uri))
		}
	}
	r, _ := betterauth.RequestFrom(ctx)
	allowed, err := p.provider.AllowedScopes(ctx, r, client.ClientID, issue.Resources, issue.Scopes)
	if err != nil {
		return none, err
	}
	if !slices.Contains(allowed, scopeOpenID) {
		return none, refuse(codeInvalidScope, ErrResourceDropsOpenID)
	}
	issue.User, err = p.Auth().Users.Get(ctx, row.UserID)
	if errors.Is(err, db.ErrNotFound) {
		return none, serverError(ErrUserNotFound)
	} else if err != nil {
		return none, err
	}
	if granted, ok := row.viaConsent(); ok {
		issue.Recheck = func(ctx context.Context) error { return p.provider.RecheckConsent(ctx, client.Client, granted) }
		if err := issue.Recheck(ctx); err != nil {
			return none, err
		}
	}
	issue.Confirmation, err = p.provider.ResolveConfirmation(ctx, r, oauthprovider.ConfirmationRequest{
		Client: client.Client, Scopes: issue.Scopes, Resources: issue.Resources, Confirmation: client.Confirmation,
	})
	if err != nil {
		return none, err
	}
	issue.Consume = func(ctx context.Context) error { return p.take(ctx, row) }
	return g.Issue(ctx, issue)
}

// approved returns the request behind an auth_req_id. One of another client looks like one
// that does not exist.
func (p *Plugin) approved(ctx context.Context, authReqID, clientID string) (*Request, error) {
	stored, err := p.stored(ctx, authReqID)
	if err != nil {
		return nil, err
	}
	row, err := p.find(ctx, db.Eq("authReqId", stored))
	switch {
	case err != nil:
		return nil, err
	case row == nil || row.ClientID != clientID:
		return nil, refuse("invalid_grant", ErrInvalidAuthReqID)
	case row.expired():
		return nil, p.end(ctx, row, refuse("expired_token", ErrExpiredAuthReqID))
	case row.Status == Denied:
		return nil, p.end(ctx, row, refuse("access_denied", ErrAccessDenied))
	case row.Status == Approved:
		return row, nil
	}
	now := time.Now()
	if row.LastPolledAt != nil && now.Sub(*row.LastPolledAt) < p.config.Interval {
		return nil, refuse("slow_down", ErrPollingTooFrequently)
	}
	_, err = p.Auth().DB().UpdateAll[Request](ctx, db.Patch{"lastPolledAt": now}, db.Eq("id", row.ID))
	if err == nil {
		err = refuse("authorization_pending", ErrAuthorizationPending)
	}
	return nil, err
}

// end deletes a request that will not lead to tokens any more.
func (p *Plugin) end(ctx context.Context, row *Request, reason error) error {
	if _, err := p.Auth().DB().Delete[Request](ctx, db.Eq("id", row.ID)); err != nil {
		return err
	}
	return reason
}

// take uses an approved request up. Of polls at the same time one succeeds.
func (p *Plugin) take(ctx context.Context, row *Request) error {
	_, err := p.Auth().DB().Take[Request](ctx, db.Eq("id", row.ID), db.Eq("status", Approved), db.Gt("expiresAt", time.Now()))
	switch {
	case !errors.Is(err, db.ErrNotFound):
		return err
	case row.expired():
		return refuse("expired_token", ErrExpiredAuthReqID)
	}
	return refuse("invalid_grant", ErrInvalidAuthReqID)
}
