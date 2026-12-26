package oauthprovider

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// ConsentQuery names a consent.
type ConsentQuery struct {
	ID string `query:"id"`
}

// UpdateConsentInput changes a consent of the signed-in user.
type UpdateConsentInput struct {
	ID     string        `json:"id"`
	Update ConsentUpdate `json:"update"`
}

// ConsentUpdate holds the scopes a user grants from now on.
type ConsentUpdate struct {
	Scopes []string `json:"scopes"`
}

// DeleteConsentInput names a consent of the signed-in user.
type DeleteConsentInput struct {
	ID string `json:"id"`
}

func notFound(description string) error {
	return Error(http.StatusNotFound, codeNotFound, description)
}

// ownConsent returns a consent of the current user.
func (p *Plugin) ownConsent(ctx context.Context, r *betterauth.Request, id string) (*Consent, error) {
	if id == "" {
		return nil, notFound("missing id parameter")
	}
	c, err := p.Auth().DB().First[Consent](ctx, db.Eq("id", id))
	if errors.Is(err, db.ErrNotFound) {
		return nil, notFound("no consent")
	}
	if err != nil {
		return nil, err
	}
	if text(c.UserID) != r.Session().User.ID {
		return nil, bare(http.StatusUnauthorized)
	}
	return c, nil
}

func (p *Plugin) getConsent(ctx context.Context, r *betterauth.Request, in *ConsentQuery) (Consent, error) {
	c, err := p.ownConsent(ctx, r, in.ID)
	if err != nil {
		return Consent{}, err
	}
	return *c, nil
}

func (p *Plugin) listConsents(ctx context.Context, r *betterauth.Request, _ *betterauth.None) ([]Consent, error) {
	return p.Auth().DB().Find[Consent](ctx, db.Eq("userId", r.Session().User.ID))
}

func (p *Plugin) updateConsent(ctx context.Context, r *betterauth.Request, in *UpdateConsentInput) (Consent, error) {
	c, err := p.ownConsent(ctx, r, in.ID)
	if err != nil {
		return Consent{}, err
	}
	client, err := p.Client(ctx, c.ClientID)
	if err != nil {
		return Consent{}, err
	}
	if client == nil {
		return Consent{}, notFound("client not found")
	}
	allowed := []string(client.Scopes)
	if allowed == nil {
		allowed = p.config.Scopes
	}
	if !containsAll(allowed, in.Update.Scopes) {
		owner := text(client.ReferenceID)
		if client.ReferenceID == nil {
			if owner = text(client.UserID); client.UserID == nil {
				owner = "null"
			}
		}
		return Consent{}, badRequest(codeInvalidRequest, "unable to provide scopes to "+owner)
	}
	c, err = p.Auth().DB().Update[Consent](ctx, db.Patch{"scopes": in.Update.Scopes, "updatedAt": seconds()}, db.Eq("id", c.ID))
	if err != nil {
		return Consent{}, err
	}
	return *c, nil
}

func (p *Plugin) deleteConsent(ctx context.Context, r *betterauth.Request, in *DeleteConsentInput) (none betterauth.None, err error) {
	c, err := p.ownConsent(ctx, r, in.ID)
	if err != nil {
		return none, err
	}
	_, err = p.Auth().DB().Delete[Consent](ctx, db.Eq("id", c.ID))
	return none, err
}
