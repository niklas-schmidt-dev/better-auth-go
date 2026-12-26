// Package ciba lets an application ask a user for permission who is not in front of it,
// such as an agent on the phone or a program that works in the background. The user
// approves on a device of their own (OpenID Connect Client-Initiated Backchannel
// Authentication).
//
//	Plugins: []betterauth.Plugin{
//		jwt.New(jwt.Config{}),
//		oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}),
//		ciba.New(ciba.Config{
//			ResultPage: "/approved",
//			Notify: func(ctx context.Context, n ciba.Notification) error {
//				return mail(ctx, n.User.Email, n.ClientName+" asks for your permission", n.URL)
//			},
//		}),
//	}
//
// The client is one of the OAuth provider with a secret or keys, the grant type
// [GrantType] and the metadata backchannel_token_delivery_mode, see [Mode]. It posts to
// /oauth2/bc-authorize whom it means in login_hint and what it wants in scope:
//
//	scope=openid&login_hint=ada@example.com&binding_message=Code 4821
//
// and gets an auth_req_id, with which it asks /oauth2/token for tokens until the user has
// decided. The user gets the link of the [Notification], signs in, and approves on the
// consent page of the provider, which should show the parameters binding_message and
// authorization_details of its query. Then the browser goes to Config.ResultPage with
// status=approved or status=denied, or with error and error_description.
//
// An application that asks the user in its own way, such as in an app, sets
// Config.ApprovalPage or Config.DisableApprovalLink. It reads requests with
// API.GetRequest, and records the answer with API.Decide.
package ciba

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// GrantType is the grant type of requests for the tokens.
const GrantType = "urn:openid:params:grant-type:ciba"

const (
	pathAuthorize = "/oauth2/bc-authorize"
	pathApprove   = "/oauth2/authorize"
	// parameter names a request at pathApprove and on Config.ApprovalPage.
	parameter = "ciba_request_id"
)

// Mode is how a client learns that the user has decided. It registers one as
// backchannel_token_delivery_mode.
type Mode string

const (
	// Poll clients ask the token endpoint again and again.
	Poll Mode = "poll"
	// Ping clients register a backchannel_client_notification_endpoint, which gets a
	// request once the user has decided, with the client_notification_token that the
	// client has sent. Then they ask for the tokens.
	Ping Mode = "ping"
)

// Config configures the plugin. Notify is required, and exactly one of ResultPage,
// ApprovalPage and DisableApprovalLink.
type Config struct {
	// Notify tells the user about a request, in a way that the user trusts. An error is
	// logged. The client does not learn about it.
	Notify func(ctx context.Context, n Notification) error

	// ResultPage is where the user ends up after the pages of the provider: a URL, or a
	// path of the server's origin.
	ResultPage string
	// ApprovalPage is a page of the application that asks the user instead of the
	// provider. It gets the parameter ciba_request_id.
	ApprovalPage string
	// DisableApprovalLink sends no link, since the application shows the request itself.
	DisableApprovalLink bool

	// FindUser returns the user that a login_hint means, or nil. The default looks for
	// the e-mail address. A client can find out who has an account, so where everybody
	// may register one, accept only what the client knows already, such as the sub of
	// its ID tokens.
	FindUser func(ctx context.Context, h Hint) (*betterauth.User, error)
	// Actor names who will act for the user, for the claim act of the access token. nil
	// is nobody. Return only somebody whose identity is proven, such as the client. There
	// is no refresh token then.
	Actor func(ctx context.Context, in ActorInput) (*oauthprovider.Actor, error)
	// Details are the types of authorization_details that clients may send (RFC 9396),
	// such as a payment. Each function reports whether a detail is right: it has to know
	// all its members and refuse others. They end up in the tokens, without a refresh
	// token.
	Details map[string]func(ctx context.Context, d DetailInput) (bool, error)

	// Modes are those clients may register, [Poll] by default.
	Modes []Mode
	// ExpiresIn is how long the user has time, 5 minutes by default. A client can ask for
	// less.
	ExpiresIn time.Duration
	// Interval is how long a client has to wait between two polls, 5 seconds by default. A
	// negative value lets it poll at any time.
	Interval time.Duration
	// RateLimit is that for new requests, since each of them bothers a user. The default
	// is 10 per minute.
	RateLimit betterauth.RateLimitRule
	// Table renames the table cibaRequest and its columns or adds some.
	Table db.TableOptions
}

// Hint is a login_hint of a client.
type Hint struct {
	Value  string
	Client *oauthprovider.Client
}

// ActorInput is a request that somebody may act for.
type ActorInput struct {
	Client *oauthprovider.Client
	User   *betterauth.User
	Scopes []string
}

// DetailInput is a detail to check, of a request or of a [Decision].
type DetailInput struct {
	Detail oauthprovider.Detail
	Client *oauthprovider.Client
}

// Notification tells a user about a request.
type Notification struct {
	Pending
	User *betterauth.User
	// URL is where the user decides. It is empty with Config.DisableApprovalLink.
	URL string
}

// Pending is a request that waits for the decision of the user, who should see all of it.
type Pending struct {
	// RequestID is for API.GetRequest and API.Decide. The client does not know it.
	RequestID string `json:"requestId"`
	ClientID  string `json:"clientId"`
	// ClientName is what the client calls itself. It may be empty.
	ClientName string   `json:"clientName,omitzero"`
	Scopes     []string `json:"scopes"`
	// Resources are the APIs that the token is for.
	Resources []string `json:"resources,omitzero"`
	// BindingMessage is a text that the client shows as well, so that the user can compare.
	BindingMessage string `json:"bindingMessage,omitzero"`
	// ACRValues say how strong the client would like the sign-in to be, the best first.
	ACRValues []string               `json:"acrValues,omitzero"`
	Details   []oauthprovider.Detail `json:"authorizationDetails,omitzero"`
	// Actor will act for the user, see Config.Actor.
	Actor     *oauthprovider.Actor `json:"actor,omitzero"`
	ExpiresAt time.Time            `json:"expiresAt"`
}

// The reasons for refusing something. In responses their messages are the member
// error_description, next to an error code of OAuth. In Go they are the cause of the
// error, so errors.Is finds them.
var (
	ErrInvalidScope              = betterauth.NewError("INVALID_SCOPE", "The requested scope must include 'openid'")
	ErrResourceDropsOpenID       = betterauth.NewError("RESOURCE_DROPS_OPENID", "The requested resources do not allow the 'openid' scope")
	ErrUnapprovedResource        = betterauth.NewError("UNAPPROVED_RESOURCE", "The requested resource was not approved for this request")
	ErrInvalidBindingMessage     = betterauth.NewError("INVALID_BINDING_MESSAGE", "The binding_message must be plain text")
	ErrUnknownUser               = betterauth.NewError("UNKNOWN_USER_ID", "The user identified by the hint could not be found")
	ErrExactlyOneHint            = betterauth.NewError("EXACTLY_ONE_HINT", "Exactly one of login_hint, id_token_hint, or login_hint_token is required")
	ErrUnsupportedHint           = betterauth.NewError("UNSUPPORTED_HINT", "Only login_hint is supported")
	ErrUnsupportedMode           = betterauth.NewError("UNSUPPORTED_DELIVERY_MODE", "The client is not registered for a delivery mode this server supports")
	ErrNotificationTokenRequired = betterauth.NewError("NOTIFICATION_TOKEN_REQUIRED", "client_notification_token is required for ping delivery")
	ErrInvalidAuthReqID          = betterauth.NewError("INVALID_AUTH_REQ_ID", "The auth_req_id is invalid or has already been used")
	ErrExpiredAuthReqID          = betterauth.NewError("EXPIRED_AUTH_REQ_ID", "The auth_req_id has expired")
	ErrAuthorizationPending      = betterauth.NewError("AUTHORIZATION_PENDING", "The user has not yet approved or denied the request")
	ErrPollingTooFrequently      = betterauth.NewError("POLLING_TOO_FREQUENTLY", "Polling too frequently")
	ErrAccessDenied              = betterauth.NewError("ACCESS_DENIED", "The user denied the request")
	ErrUserNotFound              = betterauth.NewError("USER_NOT_FOUND", "The user who approved the request no longer exists")
	ErrUnknownRequest            = betterauth.NewError("UNKNOWN_REQUEST", "This sign-in request is invalid, has expired, or was sent to another account")
	ErrScopeNotRequested         = betterauth.NewError("SCOPE_NOT_REQUESTED", "The approved scopes must be among the requested scopes")
	ErrInvalidDetails            = betterauth.NewError("INVALID_AUTHORIZATION_DETAILS", "The authorization_details are malformed, of an unsupported type, or invalid for their type")
	ErrDetailsOnPoll             = betterauth.NewError("AUTHORIZATION_DETAILS_ON_POLL", "authorization_details is not accepted when polling the token endpoint")
	ErrInvalidActor              = betterauth.NewError("INVALID_ACTOR", "The actor for this request is not a valid RFC 8693 act claim")
	ErrUnsupportedACR            = betterauth.NewError("UNSUPPORTED_ACR", `The acr, or "0" when none is stated, is not in the provider's acrValuesSupported`)
)

// refuse returns an error in the format of OAuth.
func refuse(code string, reason *betterauth.Error) error {
	return oauthprovider.Error(http.StatusBadRequest, code, reason.Message).Because(reason)
}

func serverError(reason *betterauth.Error) error {
	return oauthprovider.Error(http.StatusInternalServerError, "server_error", reason.Message).Because(reason)
}

// Plugin is the ciba plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config   Config
	provider *oauthprovider.Plugin
}

// API holds the endpoints of the plugin.
type API struct {
	// Authorize begins a request, at /oauth2/bc-authorize.
	Authorize *betterauth.Endpoint[AuthorizeInput, AuthorizeResult]
	// GetRequest returns what a page or an app of your own has to show, or nil if the user
	// cannot decide: the request does not exist, is for somebody else, is decided, or has
	// expired. It can only be called from Go.
	GetRequest *betterauth.Endpoint[RequestInput, *Pending]
	// Decide records what the user has decided there. It can only be called from Go, and
	// believes what it is told: ask only a user who has signed in.
	Decide *betterauth.Endpoint[Decision, betterauth.StatusResult]
}

// New returns the plugin. Mistakes in the configuration are reported by betterauth.New.
func New(c Config) *Plugin {
	if c.Modes == nil {
		c.Modes = []Mode{Poll}
	}
	c.ExpiresIn = cmp.Or(c.ExpiresIn, 5*time.Minute)
	c.Interval = max(cmp.Or(c.Interval, 5*time.Second), 0)
	c.RateLimit.Window, c.RateLimit.Max = cmp.Or(c.RateLimit.Window, time.Minute), cmp.Or(c.RateLimit.Max, 10)
	p := &Plugin{config: c}
	post := []string{http.MethodPost}
	p.API = API{
		Authorize: betterauth.NewEndpoint(betterauth.Spec{
			Name: "bcAuthorize", Methods: post, Path: pathAuthorize, MediaTypes: []string{"application/x-www-form-urlencoded"}, NoStore: true,
			OnInvalid: oauthprovider.InvalidForm(map[string]string{
				"binding_message": codeInvalidMessage, "authorization_details": codeInvalidDetails,
			}),
			Doc: betterauth.Doc{Description: "Start a CIBA backchannel authentication request"},
		}, p.authorize),
		GetRequest: betterauth.NewEndpoint(betterauth.Spec{Name: "getCibaRequest", Methods: post}, p.getRequest),
		Decide:     betterauth.NewEndpoint(betterauth.Spec{Name: "completeCibaRequest", Methods: post}, p.decide),
	}
	return p
}

func (c *Config) check() error {
	ways := 0
	for _, set := range []bool{c.ResultPage != "", c.ApprovalPage != "", c.DisableApprovalLink} {
		if set {
			ways++
		}
	}
	switch {
	case c.Notify == nil:
		return errors.New("Notify is required")
	case ways != 1:
		return errors.New("exactly one of ResultPage, ApprovalPage and DisableApprovalLink is required")
	case len(c.Modes) == 0:
		return errors.New("Modes must not be empty")
	case c.ExpiresIn < time.Second:
		return errors.New("ExpiresIn must be at least a second")
	}
	for _, m := range c.Modes {
		if m != Poll && m != Ping {
			return fmt.Errorf("Modes: %q must be poll or ping", m)
		}
	}
	for name, check := range c.Details {
		if name == "" || check == nil {
			return fmt.Errorf("Details: the type %q needs a name and a function", name)
		}
	}
	return nil
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "ciba" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if err := p.config.check(); err != nil {
		return err
	}
	reg.Tables(db.TableOf[Request]())
	reg.TableOptions(Request{}.TableKey(), p.config.Table)
	reg.Endpoints(&p.API)
	reg.Before(betterauth.Paths(pathAuthorize), oauthprovider.ReadForm("resource"))
	reg.RateLimit(betterauth.Paths(pathAuthorize), p.config.RateLimit)
	reg.Errors(ErrInvalidScope, ErrResourceDropsOpenID, ErrUnapprovedResource, ErrInvalidBindingMessage, ErrUnknownUser, ErrExactlyOneHint,
		ErrUnsupportedHint, ErrUnsupportedMode, ErrNotificationTokenRequired, ErrInvalidAuthReqID, ErrExpiredAuthReqID, ErrAuthorizationPending,
		ErrPollingTooFrequently, ErrAccessDenied, ErrUserNotFound, ErrUnknownRequest, ErrScopeNotRequested, ErrInvalidDetails, ErrDetailsOnPoll,
		ErrInvalidActor, ErrUnsupportedACR)
	reg.OnClaim(p.forget)
	reg.OnInit(func(context.Context) error {
		var ok bool
		if p.provider, ok = p.Auth().Plugin[*oauthprovider.Plugin](); !ok {
			return errors.New("ciba: the oauthprovider or the mcp plugin is required")
		}
		return p.provider.Extend(p.extension())
	})
	return nil
}

func (p *Plugin) extension() *oauthprovider.Extension {
	e := &oauthprovider.Extension{
		Name:           p.ID(),
		Grants:         map[string]oauthprovider.GrantHandler{GrantType: p.redeem},
		ClientMetadata: &oauthprovider.ClientMetadataExtension{Fields: []string{memberMode, memberEndpoint, memberDetails}, Check: p.checkClient},
		Metadata: func(ctx context.Context, _ oauthprovider.MetadataInput) (map[string]any, error) {
			r, _ := betterauth.RequestFrom(ctx)
			m := map[string]any{
				"backchannel_authentication_endpoint":        endpointURL(r, pathAuthorize),
				"backchannel_token_delivery_modes_supported": p.config.Modes,
				"backchannel_user_code_parameter_supported":  false,
			}
			if len(p.config.Details) > 0 {
				m["authorization_details_types_supported"] = slices.Sorted(maps.Keys(p.config.Details))
			}
			return m, nil
		},
	}
	// Only one way may lead to an approval. With a page of the application, the consent
	// page would go around what that one checks.
	if p.config.ResultPage != "" {
		e.Approvals = map[string]*oauthprovider.ApprovalHandler{parameter: {
			Load: p.loadApproval, Deny: p.deny,
			ErrorPage: func(ctx context.Context, _ string) string { u, _ := p.resultURL(ctx, ""); return u },
		}}
	}
	return e
}

func endpointURL(r *betterauth.Request, path string) string {
	return strings.TrimRight(r.BaseURL(), "/") + path
}

// pageURL returns the address of a page of the application.
func pageURL(ctx context.Context, page string) (*netx.URL, error) {
	if u, err := netx.ParseURL(page); err == nil {
		return u, nil
	}
	r, _ := betterauth.RequestFrom(ctx)
	base, err := netx.ParseURL(r.BaseURL())
	if err != nil {
		return nil, err
	}
	return base.Resolve(page)
}
