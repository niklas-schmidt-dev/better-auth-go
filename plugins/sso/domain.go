package sso

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// DomainToken proves who controls a domain. It goes into a
// TXT record for the name "_<prefix>-<provider id>" below every domain, alone or
// as "<name>=<token>".
type DomainToken struct {
	Token string `json:"domainVerificationToken"`
}

// maxLabel is the longest part of a domain name.
const maxLabel = 63

// verificationName is the first label of the DNS record and the identifier of the
// token.
func (p *Plugin) verificationName(providerID string) string {
	return "_" + p.config.DomainVerification.TokenPrefix + "-" + providerID
}

// pendingVerification returns the token that was issued and is still valid, or "".
func (p *Plugin) pendingVerification(ctx context.Context, name string) (string, error) {
	v, err := p.Auth().Verifications.Get(ctx, name)
	if isMissing(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !v.ExpiresAt.After(time.Now()) {
		return "", nil
	}
	return v.Value, nil
}

func (p *Plugin) requestDomainVerification(ctx context.Context, r *betterauth.Request, in *ProviderInput) (DomainToken, error) {
	provider, err := p.managed(ctx, r, in.ProviderID)
	if err != nil {
		return DomainToken{}, err
	}
	if provider.DomainVerified() {
		return DomainToken{}, ErrDomainVerified
	}
	name := p.verificationName(provider.ProviderID)
	token, err := p.pendingVerification(ctx, name)
	if err != nil {
		return DomainToken{}, err
	}
	if token == "" {
		token = secret.RandomString(24)
		err := p.Auth().Verifications.Create(ctx, &betterauth.Verification{Identifier: name, Value: token, ExpiresAt: time.Now().Add(domainTokenTTL)})
		if err != nil {
			return DomainToken{}, vetoed(err)
		}
	}
	r.SetStatus(http.StatusCreated)
	return DomainToken{token}, nil
}

func (p *Plugin) verifyDomain(ctx context.Context, r *betterauth.Request, in *ProviderInput) (betterauth.None, error) {
	none := betterauth.None{}
	provider, err := p.managed(ctx, r, in.ProviderID)
	if err != nil {
		return none, err
	}
	if provider.DomainVerified() {
		return none, ErrDomainVerified
	}
	name := p.verificationName(provider.ProviderID)
	if len(name) > maxLabel {
		return none, ErrIdentifierTooLong
	}
	token, err := p.pendingVerification(ctx, name)
	if err != nil {
		return none, err
	}
	if token == "" {
		return none, ErrNoPendingVerification
	}
	all := domains(provider.Domain)
	if all == nil {
		return none, ErrInvalidDomain
	}
	for _, domain := range all {
		if !p.published(ctx, name, domain, token) {
			return none, ErrDomainVerificationFailed.WithMessage(fmt.Sprintf("Unable to verify domain ownership for %s. Try again later", domain))
		}
	}
	// The condition ties the proof to the domains that were looked up: the
	// provider may have been given another one in the meantime.
	_, err = p.Auth().DB().Update[Provider](ctx, db.Patch{verifiedColumn: true}, db.Eq("id", provider.ID), db.Eq("domain", provider.Domain))
	if errors.Is(err, db.ErrNotFound) {
		return none, ErrProviderChanged.WithMessage("SSO provider changed while domain verification was in progress. Reload the provider and try again")
	}
	if err != nil {
		return none, err
	}
	r.SetStatus(http.StatusNoContent)
	return none, nil
}

// published reports whether the domain has the record.
func (p *Plugin) published(ctx context.Context, name, domain, token string) bool {
	lookup := p.config.DomainVerification.LookupTXT
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	records, err := lookup(ctx, name+"."+domain)
	if err != nil {
		p.Auth().Logger().WarnContext(ctx, "DNS resolution failure while validating domain ownership", "domain", domain, "error", err)
		return false
	}
	return slices.ContainsFunc(records, func(record string) bool {
		record = strings.TrimSpace(record)
		return record == token || record == name+"="+token
	})
}
