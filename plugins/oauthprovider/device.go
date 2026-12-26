package oauthprovider

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/deviceauthorization"
)

const pathDeviceCode = "/device/code"

// Columns the grant adds to the table deviceCode.
const (
	columnDeviceClient    = "oauthClientId"
	columnDeviceResources = "resources"
	columnDeviceReference = "referenceId"
	columnDeviceAuthTime  = "authTime"
	columnDeviceACR       = "acr"
	columnDeviceAMR       = "amr"
)

// DeviceAuthorization is the device authorization plugin with tokens of the
// provider (RFC 8628). Create it with [NewDeviceAuthorization].
type DeviceAuthorization struct {
	*deviceauthorization.Plugin
	// API holds the endpoints, for calls from Go.
	API DeviceAPI

	provider *Plugin
}

// DeviceAPI holds the endpoints of [DeviceAuthorization].
type DeviceAPI struct {
	deviceauthorization.API
	// RequestCode replaces the endpoint of the embedded plugin with one that also
	// accepts client credentials and resources.
	RequestCode *betterauth.Endpoint[DeviceCodeInput, deviceauthorization.CodeResult]
}

// NewDeviceAuthorization lets registered clients sign users in on devices
// without a browser. Use it instead of the deviceauthorization plugin, next to
// the provider:
//
//	Plugins: []betterauth.Plugin{
//		jwt.New(jwt.Config{}), provider, oauthprovider.NewDeviceAuthorization(deviceauthorization.Config{}),
//	}
//
// The device asks for codes at /device/code and polls /oauth2/token. The page at
// c.VerificationURI sends the browser to
//
//	/oauth2/authorize?user_code=<code>
//
// where the user signs in and approves the code on the pages of the provider. The
// consent page is always shown. Then the browser returns with the parameters user_code
// and status, "approved" or "denied", or with error and error_description.
//
// Clients that are not registered with the provider are refused, unless
// c.ValidateClient accepts them. Their codes are approved as described in package
// deviceauthorization, and they get sessions at /device/token.
//
// c.Grant is replaced.
func NewDeviceAuthorization(c deviceauthorization.Config) *DeviceAuthorization {
	d := &DeviceAuthorization{}
	c.Grant = &deviceauthorization.Grant{
		Columns: []*db.Column{
			{Name: columnDeviceResources, Kind: db.KindStrings, Nullable: true, Optional: true},
			{Name: columnDeviceClient, Kind: db.KindString, Nullable: true, Optional: true},
			{Name: columnDeviceReference, Kind: db.KindString, Nullable: true, Optional: true},
			{Name: columnDeviceAuthTime, Kind: db.KindTime, Nullable: true, Optional: true},
			{Name: columnDeviceACR, Kind: db.KindString, Nullable: true, Optional: true},
			{Name: columnDeviceAMR, Kind: db.KindStrings, Nullable: true, Optional: true},
		},
		AuthorizeRequest: d.authorizeRequest, CheckSession: d.checkSession, CheckApproval: d.checkApproval,
		Errors: deviceErrors,
	}
	d.Plugin = deviceauthorization.New(c)
	d.API.API = d.Plugin.API
	d.API.RequestCode = betterauth.NewEndpoint(betterauth.Spec{
		Name: "deviceCode", Methods: []string{http.MethodPost}, Path: pathDeviceCode, NoStore: true, OnInvalid: invalidDeviceRequest,
		MediaTypes: []string{"application/json", formOnly[0]}, Optional: []string{"client_id"},
		Doc: betterauth.Doc{
			Description: "Request a device and user code\n\nFollow [rfc8628#section-3.2](https://datatracker.ietf.org/doc/html/rfc8628#section-3.2)",
			Errors: map[int]string{
				http.StatusBadRequest: "Error response", http.StatusInternalServerError: "Server error",
				http.StatusUnauthorized: deviceErrors[http.StatusUnauthorized],
			},
		},
	}, d.issueCode)
	return d
}

var deviceErrors = map[int]string{http.StatusUnauthorized: "Invalid Basic client authentication"}

// Unwrap returns the plugin inside, which betterauth.Auth.Plugin finds with it.
func (d *DeviceAuthorization) Unwrap() betterauth.Plugin { return d.Plugin }

// Register implements betterauth.Plugin.
func (d *DeviceAuthorization) Register(reg *betterauth.Registry) error {
	if err := d.Plugin.Register(reg); err != nil {
		return err
	}
	reg.Endpoint(d.API.RequestCode) // instead of the one with the same name
	auth := reg.Auth()
	reg.OnInit(func(context.Context) error {
		p, ok := auth.Plugin[*Plugin]()
		if !ok {
			return errors.New("the oauth-provider plugin is required")
		}
		d.provider = p
		return p.Extend(&Extension{
			Name:      d.ID(),
			Grants:    map[string]GrantHandler{deviceauthorization.GrantType: d.exchange},
			Approvals: map[string]*ApprovalHandler{"user_code": {Load: d.loadApproval, Deny: d.deny, ErrorPage: d.page}},
			Metadata: func(ctx context.Context, _ MetadataInput) (map[string]any, error) {
				r, _ := betterauth.RequestFrom(ctx)
				return map[string]any{"device_authorization_endpoint": endpointURL(r, pathDeviceCode)}, nil
			},
		})
	})
	return nil
}

// DeviceCodeInput is a request for codes. A confidential client authenticates as
// at the token endpoint.
type DeviceCodeInput struct {
	ClientID string `json:"client_id" doc:"The client ID of the application"`
	// UserID ties the code to a user from the start.
	UserID              string  `json:"user_id" check:"optional" doc:"The user ID to which the device code should be pre-bound."`
	Scope               string  `json:"scope" check:"optional" doc:"Space-separated list of scopes"`
	ClientSecret        *string `json:"client_secret" doc:"OAuth client secret"`
	ClientAssertion     *string `json:"client_assertion" doc:"OAuth client assertion"`
	ClientAssertionType *string `json:"client_assertion_type" doc:"OAuth client assertion type"`
	// Resources limit the tokens. The user sees them.
	Resources DeviceResources `json:"resource" check:"optional" doc:"RFC 8707 resource indicator(s) to bind to this authorization request"`
}

// DeviceResources is a list of resources. In JSON and forms a single one may
// stand for itself, and an empty string is none.
type DeviceResources []string

// UnmarshalValue implements bind.Unmarshaler.
func (l *DeviceResources) UnmarshalValue(v any) error {
	if v == "" {
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	for _, v := range list {
		if s, ok := v.(string); ok && ResourceURI(s).Validate() == nil {
			*l = append(*l, s)
		}
	}
	if len(*l) == 0 || len(*l) != len(list) {
		return errors.New("Invalid input")
	}
	return nil
}

// JSONSchema implements bind.Schemaer.
func (DeviceResources) JSONSchema() *bind.Schema {
	uri := &bind.Schema{Type: bind.Types{"string"}}
	return &bind.Schema{AnyOf: []*bind.Schema{uri, {Type: bind.Types{"array"}, Items: uri}}}
}

func invalidResource() error { return badRequest(codeInvalidTarget, "Invalid resource indicator") }

func invalidDeviceRequest(ctx context.Context, r *betterauth.Request, invalid *bind.Error) error {
	for _, issue := range invalid.Issues {
		if issue.Path.Field() != "resource" {
			return deviceauthorization.InvalidRequest(ctx, r, invalid)
		}
	}
	return invalidResource()
}

type deviceInputKey struct{}

func (d *DeviceAuthorization) issueCode(ctx context.Context, r *betterauth.Request, in *DeviceCodeInput) (deviceauthorization.CodeResult, error) {
	r.SetValue(deviceInputKey{}, in) // for authorizeRequest
	return d.IssueCode(ctx, r, &deviceauthorization.CodeInput{ClientID: in.ClientID, UserID: in.UserID, Scope: in.Scope})
}

// authorizeRequest checks everything about a request for codes that the token
// endpoint will check. It leaves clients the provider does not know to the
// configuration of the plugin.
func (d *DeviceAuthorization) authorizeRequest(ctx context.Context, base *deviceauthorization.CodeInput) (*deviceauthorization.Authorization, error) {
	r, _ := betterauth.RequestFrom(ctx)
	in, _ := r.Value(deviceInputKey{}).(*DeviceCodeInput)
	if in == nil {
		return nil, errors.New("oauthprovider: the endpoint for device codes was replaced")
	}
	given := ClientCredentials{ClientID: ptr(base.ClientID), ClientSecret: in.ClientSecret, ClientAssertion: in.ClientAssertion, ClientAssertionType: in.ClientAssertionType}
	detected, err := given.normalize(r)
	if err != nil {
		return nil, err
	}
	resources, err := in.resources(r)
	if err != nil {
		return nil, err
	}
	scopes := strings.Fields(base.Scope)
	base.Scope = strings.Join(scopes, " ")

	clientID := text(given.ClientID)
	if clientID == "" && !detected {
		return nil, badRequest(codeInvalidRequest, "client_id is required")
	}
	if clientID != "" && !detected {
		if c, err := d.provider.Client(ctx, clientID); c == nil || err != nil {
			return nil, err
		}
	}
	client, err := d.provider.AuthenticateClient(ctx, r, given, ClientAuthOptions{Scopes: scopes, GrantType: deviceauthorization.GrantType, AllowPublic: true})
	if err != nil {
		return nil, err
	}
	if clientID != "" && client.ClientID != clientID {
		return nil, badRequest(codeInvalidClient, "Client ID mismatch")
	}
	if _, err := d.provider.policy(ctx, r, client.ClientID, resources, scopes); err != nil {
		return nil, err
	}
	fields := db.Values{columnDeviceClient: client.ClientID}
	if resources != nil {
		fields[columnDeviceResources] = resources
	}
	return &deviceauthorization.Authorization{ClientID: client.ClientID, Fields: fields}, nil
}

// resources returns all resources of a form, of which the decoded input has the
// last one.
func (in *DeviceCodeInput) resources(r *betterauth.Request) ([]string, error) {
	form, ok := rawForm(r)
	if !ok {
		return in.Resources, nil
	}
	var list []string
	for _, s := range values(form, "resource") {
		if s == "" {
			continue
		}
		if ResourceURI(s).Validate() != nil {
			return nil, invalidResource()
		}
		list = append(list, s)
	}
	return list, nil
}

// deviceGrant reads the columns of the grant. The client is empty for a code of
// a client that is not registered with the provider.
func deviceGrant(code *deviceauthorization.DeviceCode) (clientID string, resources []string) {
	clientID = deviceText(code, columnDeviceClient)
	resources = deviceValue[[]string](code, columnDeviceResources)
	if len(resources) == 0 { // some databases have no NULL for lists
		resources = nil
	}
	return clientID, resources
}

func deviceText(code *deviceauthorization.DeviceCode, column string) string {
	return deviceValue[string](code, column)
}

// deviceValue returns the zero value for NULL.
func deviceValue[T any](code *deviceauthorization.DeviceCode, column string) T {
	switch v := code.Extra[column].(type) {
	case T:
		return v
	case *T:
		if v != nil {
			return *v
		}
	}
	return *new(T)
}

// checkSession keeps codes of registered clients from becoming sessions, also
// when the client has been deleted.
func (d *DeviceAuthorization) checkSession(_ context.Context, code *deviceauthorization.DeviceCode) error {
	if clientID, _ := deviceGrant(code); clientID == "" {
		return nil
	}
	return badRequest(codeInvalidGrant, "This device code must be exchanged at the OAuth token endpoint (/oauth2/token).")
}

// checkApproval keeps codes of registered clients away from the endpoints that know
// nothing about consent.
func (d *DeviceAuthorization) checkApproval(_ context.Context, code *deviceauthorization.DeviceCode) error {
	if clientID, _ := deviceGrant(code); clientID == "" {
		return nil
	}
	return badRequest(codeInvalidRequest, "Approve this device code through the OAuth provider: send the user to /oauth2/authorize?user_code="+
		netx.EscapeComponent(code.UserCode)+".")
}

// registeredCode returns the code of a registered client.
func (d *DeviceAuthorization) registeredCode(ctx context.Context, userCode string) (code *deviceauthorization.DeviceCode, clientID string, err error) {
	if code, err = d.FindByUserCode(ctx, userCode); err != nil {
		return nil, "", err
	}
	if clientID, _ = deviceGrant(code); clientID == "" {
		return nil, "", badRequest(codeInvalidRequest, deviceauthorization.ErrInvalidUserCode.Message)
	}
	return code, clientID, nil
}

// loadApproval lets the user approve a code on the pages of the provider. The code is
// tied to the user only at the end, since the account may still change on the way.
func (d *DeviceAuthorization) loadApproval(ctx context.Context, in ApprovalInput) (*ApprovalRequest, error) {
	code, clientID, err := d.registeredCode(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	if err := code.CheckPending(); err != nil {
		return nil, err
	}
	client, err := d.provider.Client(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, badRequest(codeInvalidClient, "client_id is required")
	}
	scope := text(code.Scope)
	if narrowed, given := in.Signed.Get("scope"); given {
		scope = narrowed
	}
	_, resources := deviceGrant(code)
	q := netx.Params("user_code", code.UserCode, "client_id", client.ClientID, "scope", strings.Join(scopeList(scope), " "))
	for _, uri := range resources {
		q.Add("resource", uri)
	}
	return &ApprovalRequest{
		Query: q, Client: client,
		RequireConsent: true, // so that the user sees who asks (RFC 8628 §5.4)
		Approve: func(ctx context.Context, a Approval) (string, error) {
			granted, _ := a.Query.Get("scope")
			err := d.Decide(ctx, code, deviceauthorization.Decision{Status: deviceauthorization.Approved, UserID: a.UserID, Fields: db.Patch{
				"scope": granted, columnDeviceReference: ptr(a.ReferenceID), columnDeviceAuthTime: a.AuthTime,
				columnDeviceACR: ptr(a.AuthContext.ACR), columnDeviceAMR: nullable(a.AuthContext.AMR),
			}})
			if err != nil {
				return "", err
			}
			return d.outcome(ctx, code, deviceauthorization.Approved)
		},
	}, nil
}

func (d *DeviceAuthorization) deny(ctx context.Context, userCode, userID string) (string, error) {
	code, _, err := d.registeredCode(ctx, userCode)
	if err != nil {
		return "", err
	}
	if err := d.Decide(ctx, code, deviceauthorization.Decision{Status: deviceauthorization.Denied, UserID: userID}); err != nil {
		return "", err
	}
	return d.outcome(ctx, code, deviceauthorization.Denied)
}

// page is where the user has entered the code. It shows the outcome as well.
func (d *DeviceAuthorization) page(ctx context.Context, userCode string) string {
	r, _ := betterauth.RequestFrom(ctx)
	u, err := d.VerificationURI(r, userCode)
	if err != nil {
		return "" // the error page of the provider
	}
	return u
}

func (d *DeviceAuthorization) outcome(ctx context.Context, code *deviceauthorization.DeviceCode, status deviceauthorization.Status) (string, error) {
	return netx.AppendQuery(d.page(ctx, code.UserCode), netx.Params("status", string(status)))
}

// exchange is the grant of the token endpoint.
func (d *DeviceAuthorization) exchange(ctx context.Context, g *Grant) (TokenResponse, error) {
	deviceCode, _ := g.Input.Extra["device_code"].(string)
	if deviceCode == "" {
		return TokenResponse{}, badRequest(codeInvalidRequest, "device_code is required")
	}
	// Before the code, so that somebody who is no client learns nothing about it.
	client, err := g.AuthenticateClient(ctx, ClientAuthOptions{AllowPublic: true})
	if err != nil {
		return TokenResponse{}, err
	}
	var scopes, bound []string
	redemption, err := d.PrepareRedemption(ctx, deviceCode, func(_ context.Context, code *deviceauthorization.DeviceCode) (db.Query, error) {
		owned := db.Eq(columnDeviceClient, client.ClientID)
		var clientID string
		if clientID, bound = deviceGrant(code); clientID == "" {
			return owned, badRequest(codeInvalidGrant, "invalid device code")
		}
		// First, since the error about scopes names one of the request.
		if clientID != client.ClientID {
			return owned, badRequest(codeInvalidGrant, "Client ID mismatch")
		}
		scopes = strings.Fields(text(code.Scope))
		return owned, client.allowScopes(scopes)
	})
	if err != nil {
		return TokenResponse{}, err
	}
	resources := g.Input.Resource.list()
	if resources == nil {
		resources = bound
	} else if bound == nil || !containsAll(bound, resources) {
		return TokenResponse{}, badRequest(codeInvalidTarget, "Requested resource was not authorized by the user")
	}
	policy, err := g.p.policy(ctx, g.r, client.ClientID, resources, scopes)
	if err != nil {
		return TokenResponse{}, err
	}
	code, user := &redemption.Code, redemption.User
	reference := deviceText(code, columnDeviceReference)
	valid := func(ctx context.Context) error {
		return g.p.checkConsent(ctx, client.Client, approved{userID: user.ID, reference: reference, scopes: scopes, resources: bound})
	}
	if err := valid(ctx); err != nil {
		return TokenResponse{}, err
	}
	confirmation := client.Confirmation
	if confirmation == nil {
		if confirmation, err = g.p.bindToProof(ctx, g.r, bindingRequest{client: client.Client, required: policy.dpopRequired}); err != nil {
			return TokenResponse{}, err
		}
	}
	return g.Issue(ctx, Issue{
		Client: client.Client, User: user, Scopes: scopes, Resources: resources, GrantedResources: bound, ReferenceID: reference,
		AuthTime:    deviceValue[time.Time](code, columnDeviceAuthTime),
		AuthContext: AuthContext{ACR: deviceText(code, columnDeviceACR), AMR: deviceValue[[]string](code, columnDeviceAMR)}, Confirmation: confirmation,
		Request: code, Consume: redemption.Claim, Recheck: valid, policy: policy,
	})
}
