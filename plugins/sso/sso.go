// Package sso signs users in with the identity providers of their employers, over
// OpenID Connect or SAML 2.0. Providers are registered at run time by users or
// organizations, or configured in code.
//
//	enterprise := sso.New(sso.Config{
//		DomainVerification: sso.DomainVerification{Enabled: true},
//	})
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{enterprise},
//		...
//	})
//
// A provider is registered with POST /sso/register or from Go:
//
//	p, err := enterprise.API.RegisterProvider.Call(ctx, sso.RegisterInput{
//		ProviderID: "acme",
//		Issuer:     "https://login.acme.com",
//		Domain:     "acme.com",
//		OIDC:       &sso.OIDCInput{ClientID: id, ClientSecret: &secret},
//	}, betterauth.WithRequest(req))
//
// Users then sign in with POST /sign-in/sso and their email address, the id of
// the provider or the slug of its organization.
//
// Users need an email address. Config.MapProfile finds one for those whose
// provider sends none.
//
// Whoever can register a provider decides whom it signs in. Three rules keep that
// from reaching the accounts of others: a provider only links to an existing user
// if its domain is verified and the address belongs to it, it cannot take the id
// of another provider, and requests to its endpoints cannot reach internal
// addresses. An identity provider in a private network needs its origin in
// Config.TrustedOrigins of the server.
package sso

import (
	"context"
	"net/http"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// API holds the endpoints of the plugin.
type API struct {
	// RegisterProvider, UpdateProvider and the others manage the providers a user
	// has registered, and those of organizations the user is an owner or admin of.
	RegisterProvider *betterauth.Endpoint[RegisterInput, RegisteredProvider]
	UpdateProvider   *betterauth.Endpoint[UpdateInput, ProviderInfo]
	DeleteProvider   *betterauth.Endpoint[ProviderInput, betterauth.SuccessResult]
	GetProvider      *betterauth.Endpoint[ProviderQuery, ProviderInfo]
	ListProviders    *betterauth.Endpoint[betterauth.None, ProviderList]

	// RequestDomainVerification and VerifyDomain exist with
	// Config.DomainVerification.
	RequestDomainVerification *betterauth.Endpoint[ProviderInput, DomainToken]
	VerifyDomain              *betterauth.Endpoint[ProviderInput, betterauth.None]

	SignIn *betterauth.Endpoint[SignInInput, SignInResult]
	// Callback and SharedCallback receive users from OpenID Connect providers.
	Callback       *betterauth.Endpoint[ProviderCallbackInput, betterauth.None]
	SharedCallback *betterauth.Endpoint[CallbackInput, betterauth.None]
	// Metadata returns the document a SAML provider is configured with, ConsumeSAML
	// receives its responses and SingleLogout its logout messages.
	Metadata     *betterauth.Endpoint[ProviderQuery, *betterauth.Response]
	ConsumeSAML  *betterauth.Endpoint[ACSInput, betterauth.None]
	SingleLogout *betterauth.Endpoint[SLOInput, *betterauth.Response]
	// StartLogout signs the user out here and at the SAML provider.
	StartLogout *betterauth.Endpoint[LogoutInput, betterauth.None]
}

// Plugin is the sso plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
	fetch  *fetcher
	keys   keySets
	// organizations is false without the organization plugin.
	organizations bool
}

// New returns the plugin. Mistakes in the configuration are reported by
// betterauth.New.
func New(c Config) *Plugin {
	c.applyDefaults()
	p := &Plugin{config: c}
	p.addEndpoints()
	return p
}

// ID implements betterauth.Plugin.
func (p *Plugin) ID() string { return "sso" }

var (
	formOrJSON = []string{"application/x-www-form-urlencoded", "application/json"}
	signedIn   = []betterauth.Middleware{betterauth.NeedSession}
)

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if err := p.config.check(); err != nil {
		return err
	}

	table := db.TableOf[Provider]()
	if p.config.DomainVerification.Enabled {
		table.Set(&db.Column{Name: verifiedColumn, Kind: db.KindBool, Nullable: true})
	}
	reg.Tables(table)
	reg.TableOptions(table.Key, p.config.Table)

	reg.Endpoints(&p.API)

	// Identity providers post to these from their own origin. What they send is
	// signed or, for logout, can be required to be.
	reg.Errors(ErrProviderChanged, ErrMutationRejected, ErrMutationNeedsTransaction, ErrResolutionFailed,
		ErrResolutionNeedsTransaction, ErrResolutionNeedsSessions, ErrMappingFailed, ErrMissingUserInfo, ErrDomainVerified, ErrIdentifierTooLong,
		ErrNoPendingVerification, ErrInvalidDomain, ErrDomainVerificationFailed, ErrSingleLogoutDisabled, ErrInvalidLogoutResponse,
		ErrInvalidLogoutRequest, ErrSingleLogoutNotOffered, ErrSAMLProviderNotFound, ErrCertificateMissing, ErrInvalidSPMetadata,
		ErrSPMetadataMismatch)
	c := reg.Config()
	c.Advanced.OriginCheckExempt = append(slices.Clip(c.Advanced.OriginCheckExempt), "/sso/saml2/sp/acs/**", "/sso/saml2/sp/slo/**")

	if p.config.SAML.SingleLogout {
		reg.Before(betterauth.Paths("/sign-out"), p.forgetSAMLSession)
		reg.DatabaseHooks(betterauth.DatabaseHooks{Session: betterauth.Hooks[betterauth.Session]{AfterUpdate: p.extendSAMLSession}})
	}
	reg.After(func(r *betterauth.Request) bool { return strings.HasPrefix(r.Path, "/callback/") }, p.joinByDomain)
	reg.OnInit(func(ctx context.Context) error {
		if c := &p.config.SAML; c.SingleLogout && !c.RequireSignedLogoutRequests {
			p.Auth().Logger().WarnContext(ctx, "SAML single logout accepts requests without a signature, so anybody who knows the name of a user can end the session; set SAML.RequireSignedLogoutRequests of the sso plugin if the providers sign them")
		}
		p.organizations = p.Auth().Schema().Table("member") != nil && p.Auth().Schema().Table("organization") != nil
		p.fetch = newFetcher(p.Auth().HTTPClient(), p.Auth().Config().LookupHost)
		return nil
	})
	reg.OnClose(func(context.Context) error { p.fetch.close(); return nil })
	return nil
}

func (p *Plugin) addEndpoints() {
	post, get := []string{http.MethodPost}, []string{http.MethodGet}
	either := []string{http.MethodGet, http.MethodPost}
	hidden := func(id string) betterauth.Doc { return betterauth.Doc{OperationID: id, Hidden: true} }
	accessErrors := map[int]string{http.StatusNotFound: "Provider not found", http.StatusForbidden: "Access denied"}
	extra := p.config.Table.Extra

	p.API.RegisterProvider = betterauth.NewEndpoint(betterauth.Spec{
		Name: "registerSSOProvider", Methods: post, Path: "/sso/register", Use: signedIn,
		Columns: []betterauth.InputColumns{{Columns: extra}},
		Doc:     betterauth.Doc{Description: "Register an OIDC or SAML provider and link it to an organization"},
	}, p.registerProvider)
	p.API.UpdateProvider = betterauth.NewEndpoint(betterauth.Spec{
		Name: "updateSSOProvider", Methods: post, Path: "/sso/update-provider", Use: signedIn,
		Columns: []betterauth.InputColumns{{Columns: extra, Partial: true}},
		Doc:     betterauth.Doc{Description: "Partially update an SSO provider. A supplied OIDC or SAML mapping replaces the entire previous mapping. If the domain changes, domainVerified is reset to false.", Errors: accessErrors},
	}, p.updateProvider)
	p.API.DeleteProvider = betterauth.NewEndpoint(betterauth.Spec{
		Name: "deleteSSOProvider", Methods: post, Path: "/sso/delete-provider", Use: signedIn,
		Doc: betterauth.Doc{Description: "Deletes an SSO provider", Errors: accessErrors},
	}, p.deleteProvider)
	p.API.GetProvider = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getSSOProvider", Methods: get, Path: "/sso/get-provider", Use: signedIn,
		Doc: betterauth.Doc{Description: "Returns sanitized details for a specific SSO provider", Errors: accessErrors},
	}, p.getProvider)
	p.API.ListProviders = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listSSOProviders", Methods: get, Path: "/sso/providers", Use: signedIn,
		Doc: betterauth.Doc{Description: "Returns a list of SSO providers the user has access to"},
	}, p.listProviders)

	p.API.SignIn = betterauth.NewEndpoint(betterauth.Spec{
		Name: "signInSSO", Methods: post, Path: "/sign-in/sso",
		Doc: betterauth.Doc{OperationID: "signInWithSSO", Description: "This endpoint is used to sign in with an SSO provider. It redirects to the provider's authorization URL"},
	}, p.signIn)
	p.API.Callback = betterauth.NewEndpoint(betterauth.Spec{
		Name: "callbackSSO", Methods: get, Path: "/sso/callback/{providerId}", MediaTypes: formOrJSON, Doc: hidden("handleSSOCallback"),
	}, p.callback)
	p.API.SharedCallback = betterauth.NewEndpoint(betterauth.Spec{
		Name: "callbackSSOShared", Methods: get, Path: "/sso/callback", MediaTypes: formOrJSON, Doc: hidden("handleSSOCallbackShared"),
	}, p.sharedCallback)
	p.API.Metadata = betterauth.NewEndpoint(betterauth.Spec{
		Name: "spMetadata", Methods: get, Path: "/sso/saml2/sp/metadata",
		Doc: betterauth.Doc{OperationID: "getSSOServiceProviderMetadata", Description: "Returns the SAML metadata for the Service Provider"},
	}, p.metadata)
	p.API.ConsumeSAML = betterauth.NewEndpoint(betterauth.Spec{
		Name: "acsEndpoint", Methods: either, Path: "/sso/saml2/sp/acs/{providerId}", MediaTypes: formOrJSON, Doc: hidden("handleSAMLAssertionConsumerService"),
	}, p.consumeSAML)
	p.API.SingleLogout = betterauth.NewEndpoint(betterauth.Spec{
		Name: "sloEndpoint", Methods: either, Path: "/sso/saml2/sp/slo/{providerId}", MediaTypes: formOrJSON, Doc: betterauth.Doc{Hidden: true},
	}, p.singleLogout)
	p.API.StartLogout = betterauth.NewEndpoint(betterauth.Spec{
		Name: "initiateSLO", Methods: post, Path: "/sso/saml2/logout/{providerId}", Use: signedIn, Doc: betterauth.Doc{Hidden: true},
	}, p.startLogout)

	if !p.config.DomainVerification.Enabled {
		return
	}
	p.API.RequestDomainVerification = betterauth.NewEndpoint(betterauth.Spec{
		Name: "requestDomainVerification", Methods: post, Path: "/sso/request-domain-verification", Use: signedIn,
		Doc: betterauth.Doc{Description: "Request a domain verification for the given SSO provider", Errors: map[int]string{
			http.StatusNotFound: "Provider not found", http.StatusConflict: "Domain has already been verified",
		}},
	}, p.requestDomainVerification)
	p.API.VerifyDomain = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyDomain", Methods: post, Path: "/sso/verify-domain", Use: signedIn,
		Doc: betterauth.Doc{Description: "Verify the provider domain ownership via DNS records", Errors: map[int]string{
			http.StatusNotFound:   "Provider not found",
			http.StatusConflict:   "Domain has already been verified, or the provider changed while verification was in progress",
			http.StatusBadGateway: "Unable to verify domain ownership due to upstream validator error",
		}},
	}, p.verifyDomain)
}
