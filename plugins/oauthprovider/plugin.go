// Package oauthprovider turns the server into an OAuth 2.1 authorization server
// and OpenID Connect provider, so that other applications can sign users in and
// get tokens for APIs.
//
//	provider := oauthprovider.New(oauthprovider.Config{
//		LoginPage:   "/login",
//		ConsentPage: "/consent",
//		Resources:   []oauthprovider.ResourceConfig{{Identifier: "https://api.example.com"}},
//	})
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{jwt.New(jwt.Config{DisableSessionHeader: true}), provider},
//		...
//	})
//	mux.Handle("/api/auth/", auth)
//	mux.Handle("/.well-known/", auth) // discovery documents
//
// The login and consent pages belong to the application. They get the signed
// authorization request in their query and pass it on as oauth_query, which the
// JavaScript client does by itself. Signing in then continues the request.
//
// Clients are created with API.CreateClient and API.AdminCreateClient, by
// themselves with Config.Registration, or by an [Extension] that finds them. An
// API that receives the tokens checks them with oauth.AccessTokenVerifier.
//
// With Config.PushedRequests a client can send its request to /oauth2/par first, and
// the browser only carries a reference. [Plugin.IssueCode] issues codes without any
// redirect, for apps of the operator that sign users in at an endpoint of a plugin.
//
// When a session ends, the clients that were used in it are told at their logout URIs,
// see [ClientMetadata]. A client may end a session itself at /oauth2/end-session if an
// administrator or Registration.AllowEndSession lets it.
//
// Codes and tokens are stored as hashes. A code works once, and every use of a
// refresh token replaces it; a second use ends the grant.
package oauthprovider

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
)

const (
	pathAuthorize         = "/oauth2/authorize"
	pathConsent           = "/oauth2/consent"
	pathContinue          = "/oauth2/continue"
	pathToken             = "/oauth2/token"
	pathIntrospect        = "/oauth2/introspect"
	pathRevoke            = "/oauth2/revoke"
	pathUserInfo          = "/oauth2/userinfo"
	pathEndSession        = "/oauth2/end-session"
	pathConfirmEndSession = "/oauth2/end-session/confirm"
	pathRegister          = "/oauth2/register"
	pathRotateKeys        = "/oauth2/client/rotate-keys"
)

// Plugin is the OAuth provider. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config     Config
	jwt        *jwt.Plugin // nil with Config.OpaqueTokens
	extensions []*Extension

	resources resourceStore
	trusted   clientCache
	keys      keyCache
	pruneAt   atomic.Int64
	ending    sync.Map // sessions that are being deleted outside of a request
	warned    sync.Map // each metadataWarning that is in the log
}

// API are the endpoints of the provider.
type API struct {
	// ServerMetadata and OpenIDMetadata return the discovery documents.
	ServerMetadata *betterauth.Endpoint[betterauth.None, ServerMetadata]
	OpenIDMetadata *betterauth.Endpoint[betterauth.None, ServerMetadata]

	Authorize *betterauth.Endpoint[AuthorizeInput, RedirectResult]
	// Push stores an authorization request of a client (RFC 9126).
	Push *betterauth.Endpoint[PushInput, PushResult]
	// Consent and Continue are called by the pages of the application.
	Consent  *betterauth.Endpoint[ConsentInput, RedirectResult]
	Continue *betterauth.Endpoint[ContinueInput, RedirectResult]

	Token      *betterauth.Endpoint[TokenInput, TokenResponse]
	Introspect *betterauth.Endpoint[TokenActionInput, Introspection]
	// Revoke has no result.
	Revoke   *betterauth.Endpoint[TokenActionInput, any]
	UserInfo *betterauth.Endpoint[UserInfoRequest, map[string]any]

	// EndSession signs the user out on request of a client. The result is a
	// *RedirectResult, a page, or nil.
	EndSession        *betterauth.Endpoint[EndSessionInput, any]
	ConfirmEndSession *betterauth.Endpoint[ConfirmEndSessionInput, any]

	// Register is dynamic client registration.
	Register *betterauth.Endpoint[RegisterInput, ClientInfo]

	// Users manage their own clients, or those of their organization. The Admin
	// operations are not reachable over HTTP and accept settings a user must not
	// choose, but still act for the user of the session.
	CreateClient      *betterauth.Endpoint[CreateClientInput, ClientInfo]
	AdminCreateClient *betterauth.Endpoint[AdminCreateClientInput, ClientInfo]
	GetClient         *betterauth.Endpoint[ClientQuery, ClientInfo]
	ListClients       *betterauth.Endpoint[betterauth.None, []ClientInfo]
	UpdateClient      *betterauth.Endpoint[UpdateClientInput, ClientInfo]
	AdminUpdateClient *betterauth.Endpoint[AdminUpdateClientInput, ClientInfo]
	RotateSecret      *betterauth.Endpoint[ClientIDInput, ClientInfo]
	DeleteClient      *betterauth.Endpoint[ClientIDInput, betterauth.None]
	// RotateKeys is called by clients with private_key_jwt themselves.
	RotateKeys *betterauth.Endpoint[RotateKeysInput, RotateKeysResult]
	// GetPublicClient returns what the login and consent pages show.
	// GetClientPrelogin does so before the user has signed in.
	GetPublicClient   *betterauth.Endpoint[ClientQuery, ClientInfo]
	GetClientPrelogin *betterauth.Endpoint[PreloginInput, ClientInfo]

	GetConsent    *betterauth.Endpoint[ConsentQuery, Consent]
	ListConsents  *betterauth.Endpoint[betterauth.None, []Consent]
	UpdateConsent *betterauth.Endpoint[UpdateConsentInput, Consent]
	DeleteConsent *betterauth.Endpoint[DeleteConsentInput, betterauth.None]

	// Resources are managed from Go only.
	CreateResource *betterauth.Endpoint[ResourceInput, Resource]
	ListResources  *betterauth.Endpoint[betterauth.None, []Resource]
	GetResource    *betterauth.Endpoint[ResourcePath, Resource]
	UpdateResource *betterauth.Endpoint[UpdateResourceInput, Resource]
	DeleteResource *betterauth.Endpoint[ResourcePath, DeleteResourceResult]
	LinkResource   *betterauth.Endpoint[ResourceClientPath, LinkResult]
	UnlinkResource *betterauth.Endpoint[ResourceClientPath, UnlinkResult]
}

// New returns the plugin. Mistakes in the configuration are reported by
// betterauth.New.
func New(c Config) *Plugin {
	c.applyDefaults()
	p := &Plugin{config: c}
	p.resources.p = p
	p.addEndpoints()
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "oauth-provider" }

// Config returns a copy of the configuration with defaults filled in.
func (p *Plugin) Config() Config { return p.config }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	c := reg.Config()
	if err := p.config.check(); err != nil {
		return err
	}
	if c.SecondaryStorage != nil && !c.Session.StoreInDatabase {
		return errors.New("Session.StoreInDatabase is required with SecondaryStorage, since tokens refer to sessions by id")
	}
	if p.config.AllowKeyRotation && c.Advanced.IDs.Serial() {
		return errors.New("AllowKeyRotation needs client assertions that work once, which db.SerialIDs cannot guarantee")
	}
	for _, e := range p.config.Extensions {
		if err := p.Extend(e); err != nil {
			return err
		}
	}
	reg.Tables(tables()...)
	t := &p.config.Tables
	for key, o := range map[string]db.TableOptions{
		Client{}.TableKey(): t.Client, Resource{}.TableKey(): t.Resource, ClientResource{}.TableKey(): t.ClientResource,
		RefreshToken{}.TableKey(): t.RefreshToken, AccessToken{}.TableKey(): t.AccessToken, Consent{}.TableKey(): t.Consent,
		usedAssertion{}.TableKey(): t.ClientAssertion,
	} {
		reg.TableOptions(key, o)
	}
	reg.Endpoints(&p.API)
	p.addLimits(reg)
	reg.Wrap(p.serveMetadata)
	reg.Before(carriesQuery, p.receiveQuery)
	reg.Before(hasFormRules, func(_ context.Context, r *betterauth.Request) error { return readForm(r, formRules[r.Path]) })
	reg.After(p.signedIn, p.continueAfterSignIn)
	reg.DatabaseHooks(betterauth.DatabaseHooks{Session: betterauth.Hooks[betterauth.Session]{
		AfterCreate: p.sessionCreated, BeforeDelete: p.sessionEnding, AfterDelete: p.sessionEnded,
	}})
	reg.OnClaim(p.forgetGrants)
	if c.EmailPassword.RevokeSessionsOnReset && !p.config.DisableRevokeOnPasswordReset {
		reg.OnPasswordReset(p.revokeUser)
	}
	reg.OnInit(p.start)
	return nil
}

func (p *Plugin) start(ctx context.Context) error {
	if !p.config.OpaqueTokens {
		var ok bool
		if p.jwt, ok = p.Auth().Plugin[*jwt.Plugin](); !ok {
			return errors.New("oauthprovider: the jwt plugin is required, or set OpaqueTokens")
		}
		if issuer := p.jwt.Config().Issuer; issuer != "" {
			if _, err := netx.ParseURL(issuer); err != nil {
				return errors.New("oauthprovider: the Issuer of the jwt plugin must be a URL")
			}
		}
		if p.jwt.Config().Signer != nil {
			p.Auth().Logger().WarnContext(ctx, "the Signer of the jwt plugin has to put SignRequest.Type into the header of the tokens: access tokens without the type "+accessTokenType+" are not accepted")
		}
	}
	p.Auth().Logger().DebugContext(ctx, "OAuth clients are restricted to the resources they are linked to", "restricted", !p.config.AnyClientResource)
	// Not fatal: the tables may not exist yet, and the first lookup tries again.
	if err := p.resources.seed(ctx); err != nil {
		if errors.Is(err, db.ErrNoTable) {
			p.Auth().Logger().DebugContext(ctx, "the OAuth resources are created once the tables exist")
		} else {
			p.Auth().Logger().ErrorContext(ctx, "failed to create the configured OAuth resources, which is tried again on their first use", "error", err)
		}
	}
	return nil
}

var formOnly = []string{"application/x-www-form-urlencoded"}

func (p *Plugin) addEndpoints() {
	get, post := []string{http.MethodGet}, []string{http.MethodPost}
	both := []string{http.MethodGet, http.MethodPost}
	signedIn := []betterauth.Middleware{betterauth.NeedSession}
	doc := func(text string) betterauth.Doc { return betterauth.Doc{Description: text} }
	type spec = betterauth.Spec
	requestErrors := fieldCodes{}.answer

	p.API = API{
		ServerMetadata: betterauth.NewEndpoint(spec{Name: "getOAuthServerConfig", Methods: get, Path: pathServerMetadata, ServerOnly: true}, p.serverConfig),
		OpenIDMetadata: betterauth.NewEndpoint(spec{Name: "getOpenIdConfig", Methods: get, Path: pathOpenIDConfig, ServerOnly: true}, p.openIDConfig),

		Authorize: betterauth.NewEndpoint(spec{
			Name: "oauth2Authorize", Methods: both, Path: pathAuthorize, MediaTypes: formOnly,
			Doc: doc("Authorize an OAuth 2.1 request from query parameters or an application/x-www-form-urlencoded POST body"),
		}, p.authorize),
		Push: betterauth.NewEndpoint(spec{
			Name: "oauth2PushedAuthorizationRequest", Methods: post, Path: pathPush, MediaTypes: formOnly, NoStore: true, OnInvalid: requestErrors,
			Doc: doc("Push an OAuth2 authorization request and receive a request_uri (RFC 9126)"),
		}, p.push),
		Consent: betterauth.NewEndpoint(spec{
			Name: "oauth2Consent", Methods: post, Path: pathConsent, Use: signedIn, Doc: doc("Handle OAuth2 consent"),
		}, p.consent),
		Continue: betterauth.NewEndpoint(spec{
			Name: "oauth2Continue", Methods: post, Path: pathContinue, Use: signedIn, Doc: doc("Continues OAuth2 authorization flow"),
		}, p.proceed),
		Token: betterauth.NewEndpoint(spec{
			Name: "oauth2Token", Methods: post, Path: pathToken, MediaTypes: formOnly, NoStore: true, OnInvalid: invalidTokenRequest,
			Doc: doc("Obtain an OAuth2.1 access token"),
		}, p.token),
		Introspect: betterauth.NewEndpoint(spec{
			Name: "oauth2Introspect", Methods: post, Path: pathIntrospect, MediaTypes: formOnly, NoStore: true, OnInvalid: requestErrors,
			Doc: doc("Introspect an OAuth2 access or refresh token"),
		}, p.introspect),
		Revoke: betterauth.NewEndpoint(spec{
			Name: "oauth2Revoke", Methods: post, Path: pathRevoke, MediaTypes: formOnly, OnInvalid: requestErrors,
			Doc: doc("Revoke an OAuth2 access or refresh token"),
		}, p.revoke),
		UserInfo: betterauth.NewEndpoint(spec{
			Name: "oauth2UserInfo", Methods: both, Path: pathUserInfo, MediaTypes: formOnly, NoStore: true,
			Doc: doc("Get OpenID Connect user information (UserInfo endpoint)"),
		}, p.userInfo),
		EndSession: betterauth.NewEndpoint(spec{
			Name: "oauth2EndSession", Methods: both, Path: pathEndSession, NoStore: true, OnInvalid: requestErrors,
			MediaTypes: append(formOnly[:1:1], "application/json"),
			Doc:        doc("RP-Initiated Logout endpoint. Requests without a usable id_token_hint may require explicit OP confirmation."),
		}, p.endSession),
		ConfirmEndSession: betterauth.NewEndpoint(spec{
			Name: "oauth2EndSessionConfirmation", Methods: post, Path: pathConfirmEndSession, MediaTypes: formOnly, NoStore: true, OnInvalid: requestErrors,
		}, p.confirmEndSession),
		Register: betterauth.NewEndpoint(spec{
			Name: "registerOAuthClient", Methods: post, Path: pathRegister, NoStore: true, OnInvalid: registerErrors.answer,
			Doc: doc("Register an OAuth2 application"),
		}, p.register),

		CreateClient: betterauth.NewEndpoint(spec{
			Name: "createOAuthClient", Methods: post, Path: "/oauth2/create-client", Use: signedIn, NoStore: true, Doc: doc("Register an OAuth2 application"),
		}, p.createClient),
		AdminCreateClient: betterauth.NewEndpoint(spec{
			Name: "adminCreateOAuthClient", Methods: post, Path: "/admin/oauth2/create-client", ServerOnly: true, NoStore: true, Doc: doc("Register an OAuth2 application"),
		}, p.adminCreateClient),
		GetClient: betterauth.NewEndpoint(spec{
			Name: "getOAuthClient", Methods: get, Path: "/oauth2/get-client", Use: signedIn, Doc: doc("Get OAuth2 formatted client details"),
		}, p.getClient),
		ListClients: betterauth.NewEndpoint(spec{
			Name: "getOAuthClients", Methods: get, Path: "/oauth2/get-clients", Use: signedIn, Doc: doc("Get OAuth2 formatted client details for a user or organization"),
		}, p.listClients),
		UpdateClient: betterauth.NewEndpoint(spec{
			Name: "updateOAuthClient", Methods: post, Path: "/oauth2/update-client", Use: signedIn, Doc: doc("Updates OAuth2 formatted client details."),
		}, p.updateClient),
		AdminUpdateClient: betterauth.NewEndpoint(spec{
			Name: "adminUpdateOAuthClient", Methods: []string{http.MethodPatch}, Path: "/admin/oauth2/update-client", ServerOnly: true, Doc: doc("Updates OAuth2 formatted client details."),
		}, p.adminUpdateClient),
		RotateSecret: betterauth.NewEndpoint(spec{
			Name: "rotateClientSecret", Methods: post, Path: "/oauth2/client/rotate-secret", Use: signedIn, NoStore: true, Doc: doc("Rotates a confidential client's secret"),
		}, p.rotateSecret),
		DeleteClient: betterauth.NewEndpoint(spec{
			Name: "deleteOAuthClient", Methods: post, Path: "/oauth2/delete-client", Use: signedIn, Doc: doc("Deletes an oauth client"),
		}, p.deleteClient),
		RotateKeys: betterauth.NewEndpoint(spec{
			Name: "rotateClientKeys", Methods: post, Path: pathRotateKeys, NoStore: true, OnInvalid: rotateKeysErrors.answer,
			Doc: doc("Replaces the signing keys of a private_key_jwt client. The request is authenticated by a client assertion signed with one of the client's current keys and addressed to this endpoint. Keys left out of the new set stop verifying at once."),
		}, p.rotateKeys),
		GetPublicClient: betterauth.NewEndpoint(spec{
			Name: "getOAuthClientPublic", Methods: get, Path: "/oauth2/public-client", Use: signedIn, Doc: doc("Gets publicly available client fields"),
		}, p.getPublicClient),
		GetClientPrelogin: betterauth.NewEndpoint(spec{
			Name: "getOAuthClientPublicPrelogin", Methods: post, Path: "/oauth2/public-client-prelogin", Doc: doc("Gets publicly available client fields (prior to login)"),
		}, p.getClientPrelogin),

		GetConsent: betterauth.NewEndpoint(spec{
			Name: "getOAuthConsent", Methods: get, Path: "/oauth2/get-consent", Use: signedIn, Doc: doc("Gets details of a specific OAuth2 consent for a user"),
		}, p.getConsent),
		ListConsents: betterauth.NewEndpoint(spec{
			Name: "getOAuthConsents", Methods: get, Path: "/oauth2/get-consents", Use: signedIn, Doc: doc("Gets all available OAuth2 consents for a user"),
		}, p.listConsents),
		UpdateConsent: betterauth.NewEndpoint(spec{
			Name: "updateOAuthConsent", Methods: post, Path: "/oauth2/update-consent", Use: signedIn, Doc: doc("Updates consent granted to a client."),
		}, p.updateConsent),
		DeleteConsent: betterauth.NewEndpoint(spec{
			Name: "deleteOAuthConsent", Methods: post, Path: "/oauth2/delete-consent", Use: signedIn, Doc: doc("Deletes consent granted to a client"),
		}, p.deleteConsent),

		CreateResource: betterauth.NewEndpoint(spec{Name: "adminCreateOAuthResource", Methods: post, Path: pathResources, ServerOnly: true}, p.createResource),
		ListResources:  betterauth.NewEndpoint(spec{Name: "adminListOAuthResources", Methods: get, Path: pathResources, ServerOnly: true}, p.listResources),
		GetResource:    betterauth.NewEndpoint(spec{Name: "adminGetOAuthResource", Methods: get, Path: pathResource, ServerOnly: true}, p.getResource),
		UpdateResource: betterauth.NewEndpoint(spec{Name: "adminUpdateOAuthResource", Methods: []string{http.MethodPatch}, Path: pathResource, ServerOnly: true}, p.updateResource),
		DeleteResource: betterauth.NewEndpoint(spec{Name: "adminDeleteOAuthResource", Methods: []string{http.MethodDelete}, Path: pathResource, ServerOnly: true}, p.deleteResource),
		LinkResource:   betterauth.NewEndpoint(spec{Name: "adminLinkClientResource", Methods: post, Path: pathResourceClient, ServerOnly: true}, p.linkResource),
		UnlinkResource: betterauth.NewEndpoint(spec{Name: "adminUnlinkClientResource", Methods: []string{http.MethodDelete}, Path: pathResourceClient, ServerOnly: true}, p.unlinkResource),
	}
}

const (
	pathResources      = "/admin/oauth2/resources"
	pathResource       = pathResources + "/{identifier}"
	pathResourceClient = pathResource + "/clients/{client_id}"
)

func (p *Plugin) addLimits(reg *betterauth.Registry) {
	l := &p.config.RateLimits
	type limited struct {
		rule betterauth.RateLimitRule
		max  int
	}
	limits := map[string]limited{
		pathToken: {l.Token, 20}, pathAuthorize: {l.Authorize, 30}, pathIntrospect: {l.Introspect, 100}, pathRevoke: {l.Revoke, 30},
		pathRegister: {l.Register, 5}, pathRotateKeys: {l.RotateKeys, 5}, pathUserInfo: {l.UserInfo, 60},
	}
	if p.pushes() {
		limits[pathPush] = limited{l.Push, 20}
	}
	for path, limit := range limits {
		if limit.rule.Max < 0 {
			continue // the limit of the server is left
		}
		limit.rule.Window, limit.rule.Max = cmp.Or(limit.rule.Window, time.Minute), cmp.Or(limit.rule.Max, limit.max)
		reg.RateLimit(betterauth.Paths(path), limit.rule)
	}
}

// baseURL is the public URL of the server without a trailing slash.
func baseURL(r *betterauth.Request) string { return strings.TrimRight(r.BaseURL(), "/") }

func endpointURL(r *betterauth.Request, path string) string { return baseURL(r) + path }

// userInfoURL is an audience that every token with the scope openid may have.
func (p *Plugin) userInfoURL(r *betterauth.Request) string {
	if r == nil {
		return strings.TrimRight(p.Auth().BaseURL(), "/") + pathUserInfo
	}
	return endpointURL(r, pathUserInfo)
}

// configuredIssuer is the issuer as the configuration has it. Without a request it is
// empty if the base URL depends on one.
func (p *Plugin) configuredIssuer(r *betterauth.Request) string {
	switch {
	case p.jwt != nil && p.jwt.Config().Issuer != "":
		return p.jwt.Config().Issuer
	case r == nil:
		return p.Auth().BaseURL()
	}
	return r.BaseURL()
}

// issuer is the published identifier, which must not have a query or fragment
// (RFC 8414 §2). Everything that the server issues has it.
func (p *Plugin) issuer(r *betterauth.Request) string { return cleanIssuer(p.configuredIssuer(r)) }

// Issuer returns the issuer identifier for a request, as in the discovery
// documents and the iss parameter of redirects. Without a request it is empty on a
// server whose base URL depends on it.
func (p *Plugin) Issuer(r *betterauth.Request) string { return p.issuer(r) }

func cleanIssuer(issuer string) string {
	u, err := netx.ParseURL(issuer)
	if err != nil {
		return issuer
	}
	c := *u.WithQuery("")
	c.Fragment = ""
	return strings.TrimSuffix(strings.TrimRight(c.String(), "?#"), "/")
}

// acceptedIssuers are the iss claims the server's own tokens may have. Those of older
// versions have the issuer as it is configured.
func (p *Plugin) acceptedIssuers(r *betterauth.Request) []string {
	configured, clean := p.configuredIssuer(r), p.issuer(r)
	if configured == clean {
		return []string{clean}
	}
	return []string{clean, configured}
}
