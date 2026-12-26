package sso

import (
	"context"
	"errors"
	"maps"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Identity is a user as an identity provider has authenticated it.
type Identity struct {
	// Protocol is "oidc" or "saml".
	Protocol   string
	ProviderID string
	// Account identifies the user for good, unlike an address.
	Account IdentityKey
	// Profile is what the provider says about the user, after the mapping. It is as
	// trustworthy as the provider.
	Profile oauth.Profile
	// Claims are those of the userinfo endpoint, or of the ID token if there is
	// none, and IDTokenClaims those of the verified ID token.
	Claims        map[string]any
	IDTokenClaims map[string]any
	// Attributes are those of a SAML assertion.
	Attributes map[string][]string
	Reference  Reference
}

// IdentityKey is the name of a user at an identity provider.
type IdentityKey struct {
	// Issuer is the iss claim or the entity id.
	Issuer string
	// AccountID is the sub claim or the NameID.
	AccountID string
}

// Resolution is the decision of Config.ResolveUser. The zero value looks for the
// user as usual.
type Resolution struct {
	// UserID is the user to sign in. The identity is linked to it if it is new,
	// and must not belong to somebody else.
	UserID string
	// UpdateUser overwrites the user with the profile.
	UpdateUser bool
	// Refusal ends the sign-in.
	Refusal *Refusal
}

// Refusal is shown to the application as the error of the flow.
type Refusal struct {
	Code    string
	Message string
}

// authentication is a verified identity on its way to a session.
type authentication struct {
	protocol  protocol
	provider  *Provider
	reference *Reference
	signIn    betterauth.ExternalSignIn
	identity  Identity
}

// authenticate finds or creates the user and stores a session, in a transaction
// that also makes sure that the provider is still what it was when it vouched for
// the user. Without that, somebody could change or delete the provider while the
// answer is on its way, and the account would be linked nevertheless.
func (p *Plugin) authenticate(ctx context.Context, r *betterauth.Request, a *authentication) (*betterauth.ExternalSession, error) {
	provider, profile := a.provider, &a.signIn.Identity.Profile
	a.signIn.Trusted = provider.DomainVerified() && ownsAddress(profile.Email, provider.Domain)
	// Users choose the ids of their providers, so the list of trusted ones in the
	// configuration does not mean them.
	a.signIn.IgnoreTrustedProviders = true
	a.identity.ProviderID, a.identity.Profile, a.identity.Reference = provider.ProviderID, *profile, *a.reference
	a.identity.Protocol = "oidc"
	if a.protocol == protocolSAML {
		a.identity.Protocol = "saml"
	}
	resolve := p.config.ResolveUser
	if c := p.Auth().Config(); resolve != nil && c.SecondaryStorage != nil && (!c.Session.StoreInDatabase || c.Session.PreserveInDatabase) {
		return nil, ErrResolutionNeedsSessions
	}

	var s *betterauth.ExternalSession
	var refused error
	run := func() error {
		return p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
			s, refused = nil, nil
			if resolve != nil && !db.CanRollBack(ctx) {
				return ErrResolutionNeedsTransaction
			}
			if err := p.confirm(ctx, a); err != nil {
				return err
			}
			in := a.signIn
			if resolve != nil {
				if err := p.resolve(ctx, a, &in); err != nil {
					return err
				}
			}
			var err error
			s, err = r.OAuth().SignIn(ctx, in)
			if _, ok := errors.AsType[*betterauth.OAuthError](err); ok && resolve == nil {
				// What was stored on the way to a refusal stays, such as a new user
				// whose address has to be verified first.
				refused = err
				return nil
			}
			return err
		}, db.OnAfterCommitError(func(err error) {
			p.Auth().Logger().ErrorContext(ctx, "a hook after an SSO sign-in failed", "error", err)
		}))
	}
	err := run()
	if errors.Is(err, db.ErrUnique) {
		// Another request has just created this user.
		err = run()
	}
	if err != nil {
		return nil, err
	}
	return s, refused
}

// confirm locks the provider for the rest of the transaction and compares it with
// the state it had when the flow began.
func (p *Plugin) confirm(ctx context.Context, a *authentication) error {
	current := a.provider
	if a.provider.ID != "" {
		var err error
		if current, err = p.lock(ctx, a.provider.ID, a.provider.ProviderID); err != nil {
			return err
		}
		if current == nil {
			return ErrProviderChanged
		}
	}
	ok, err := p.current(current, a.reference)
	if err != nil {
		return err
	}
	if !ok {
		return ErrProviderChanged
	}
	return nil
}

// lock returns the stored provider and keeps others from changing it until the
// transaction ends, or nil if it is gone.
func (p *Plugin) lock(ctx context.Context, id, providerID string) (*Provider, error) {
	provider, err := p.Auth().DB().Update[Provider](ctx, db.Patch{"providerId": providerID}, db.Eq("id", id), db.Eq("providerId", providerID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return provider, err
}

// resolve asks the application which user it is. What goes wrong inside the
// callback is neither shown nor logged, since its errors may contain the data of
// the user.
func (p *Plugin) resolve(ctx context.Context, a *authentication, in *betterauth.ExternalSignIn) error {
	id := a.identity
	id.Claims, id.IDTokenClaims = maps.Clone(id.Claims), maps.Clone(id.IDTokenClaims)
	decision, err := p.config.ResolveUser(ctx, &id)
	log := p.Auth().Logger()
	if err != nil {
		log.ErrorContext(ctx, "SSO user resolution failed")
		return ErrResolutionFailed
	}
	if no := decision.Refusal; no != nil {
		if no.Code == "" || decision.UserID != "" {
			log.ErrorContext(ctx, "SSO user resolver returned an invalid decision")
			return ErrResolutionFailed
		}
		return newError(http.StatusForbidden, no.Code, no.Message)
	}
	in.ExactBinding = true
	if decision.UserID != "" {
		in.UserID, in.UpdateUserInfo = decision.UserID, decision.UpdateUser
	}
	return nil
}
