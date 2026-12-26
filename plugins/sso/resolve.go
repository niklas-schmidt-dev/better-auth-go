package sso

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Identity is a user as an identity provider has authenticated it.
type Identity struct {
	Protocol   Protocol
	ProviderID string
	// Account identifies the user for good, unlike an address.
	Account IdentityKey
	// Profile is what the provider says about the user, after the mapping. It is as
	// trustworthy as the provider. For Config.ResolveUser it is the result of
	// Config.MapProfile.
	Profile oauth.Profile
	// Claims are those of the userinfo endpoint, or of the ID token if there is
	// none, and IDTokenClaims those of the verified ID token.
	Claims        map[string]any
	IDTokenClaims map[string]any
	// Attributes are those of a SAML assertion, and NameIDFormat says what kind of
	// name Account.AccountID is. It may be empty.
	Attributes   map[string][]string
	NameIDFormat string
	Reference    Reference
}

// clone returns a copy for a callback, which may keep or change it.
func (id Identity) clone() Identity {
	id.Claims, id.IDTokenClaims = cloneJSON(id.Claims), cloneJSON(id.IDTokenClaims)
	id.Profile.Raw, id.Profile.Extra = cloneJSON(id.Profile.Raw), cloneJSON(id.Profile.Extra)
	id.Attributes = maps.Clone(id.Attributes)
	for name, values := range id.Attributes {
		id.Attributes[name] = slices.Clone(values)
	}
	return id
}

func cloneJSON(m map[string]any) map[string]any {
	out := maps.Clone(m)
	for name, v := range out {
		out[name] = cloneValue(v)
	}
	return out
}

func cloneValue(v any) any {
	switch v := v.(type) {
	case map[string]any:
		return cloneJSON(v)
	case []any:
		out := slices.Clone(v)
		for i := range out {
			out[i] = cloneValue(out[i])
		}
		return out
	case []string:
		return slices.Clone(v)
	}
	return v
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
	// UpdateUserInfo overwrites the user with the profile.
	UpdateUserInfo bool
	// Refusal ends the sign-in.
	Refusal *Refusal
}

// Refusal is shown to the application as the error of the flow.
type Refusal struct {
	Code    string
	Message string
}

// mapProfile returns the profile of an identity after Config.MapProfile.
func (p *Plugin) mapProfile(ctx context.Context, id Identity) (oauth.Profile, error) {
	profile := id.Profile
	if p.config.MapProfile == nil {
		return profile, nil
	}
	log := p.Auth().Logger().With("provider", id.ProviderID, "protocol", string(id.Protocol))
	mapped := id.clone()
	if err := p.config.MapProfile(ctx, &mapped); err != nil {
		log.ErrorContext(ctx, "SSO profile mapping failed", "error", err)
		return profile, ErrMappingFailed
	}
	sent := profile.Email
	profile.Email, profile.Name, profile.Image = mapped.Profile.Email, mapped.Profile.Name, mapped.Profile.Image
	if js.ToLower(profile.Email) == js.ToLower(sent) {
		return profile, nil
	}
	if profile.Email != "" && !netx.IsEmail(profile.Email) {
		log.ErrorContext(ctx, "Config.MapProfile returned an invalid address")
		return profile, ErrMappingFailed
	}
	// The provider has only verified the address it sent.
	profile.EmailVerified = false
	return profile, nil
}

// authentication is a verified identity on its way to a session.
type authentication struct {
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
	a.identity.Profile = *profile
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
	decision, err := p.config.ResolveUser(ctx, a.identity.clone())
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
		in.UserID, in.UpdateUserInfo = decision.UserID, decision.UpdateUserInfo
	}
	return nil
}
