// Package deviceauthorization signs in devices without a browser or a keyboard,
// such as televisions and command line tools (RFC 8628).
//
//	betterauth.Config{
//		Plugins: []betterauth.Plugin{
//			deviceauthorization.New(deviceauthorization.Config{
//				VerificationURI: "/device",
//				ValidateClient: func(ctx context.Context, clientID string) (bool, error) {
//					return clientID == "my-cli", nil
//				},
//			}),
//			bearer.New(bearer.Config{}),
//		},
//		...
//	}
//
// The device gets a pair of codes from POST /device/code and shows the user code
// with the address of the application's page. There the user signs in, the page
// looks the code up with GET /device, which ties it to the user, and posts to
// /device/approve or /device/deny. Meanwhile the device polls /device/token
// until it gets a session token, which it sends as a bearer token.
//
// The OAuth provider plugin issues its own tokens for these codes with a [Grant], and
// has pages of its own for the user.
package deviceauthorization

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"time"
	"unicode/utf8"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// GrantType is the grant type of requests for a token.
const GrantType = "urn:ietf:params:oauth:grant-type:device_code"

// MaxCodeLength is the number of characters a code may have.
const MaxCodeLength = 191

// Config configures the plugin.
type Config struct {
	// ExpiresIn is the lifetime of both codes, 30 minutes by default.
	ExpiresIn time.Duration
	// Interval is how long a device has to wait between two polls, 5 seconds by
	// default. A negative value lets it poll at any time.
	Interval time.Duration

	DeviceCodeLength int // default 40
	UserCodeLength   int // default 8
	// GenerateDeviceCode and GenerateUserCode replace the random codes. If a code
	// is in use they are asked again. A user code of letters and digits may be
	// typed with punctuation and in lower case, unless it contains I, O, 0 or 1.
	GenerateDeviceCode func(ctx context.Context) (string, error)
	GenerateUserCode   func(ctx context.Context) (string, error)

	// ValidateClient reports whether the client may use the flow. Without it
	// every client may.
	ValidateClient func(ctx context.Context, clientID string) (bool, error)
	// OnRequest runs before codes are issued. An error refuses the request.
	OnRequest func(ctx context.Context, req CodeRequest) error

	// VerificationURI is the page where users enter the code: a URL or a path of
	// the server's origin. The default is "/device".
	VerificationURI string

	// RateLimit is the limit for looking up user codes. They are short, so guessing
	// has to be slow: the default is 5 requests per ExpiresIn.
	RateLimit betterauth.RateLimitRule

	// Table renames the table deviceCode and its columns or adds some.
	Table db.TableOptions
	// Grant lets another plugin issue tokens for codes.
	Grant *Grant
}

// CodeRequest is a request for codes to decide about.
type CodeRequest struct {
	ClientID string
	// Scope is what the device asks for. It may be empty.
	Scope string
}

// Grant connects the flow with another issuer of tokens. Codes and polling stay with
// this plugin, see [Plugin.PrepareRedemption]. A grant that asks users itself records
// the answer with [Plugin.Decide].
type Grant struct {
	// Columns are added to the table deviceCode. [DeviceCode.Extra] has their
	// values.
	Columns []*db.Column
	// AuthorizeRequest checks a request for codes and may change it. Members
	// that this plugin does not know are in in.Extra. A nil result leaves the
	// request to Config.ValidateClient, without which it is refused.
	AuthorizeRequest func(ctx context.Context, in *CodeInput) (*Authorization, error)
	// CheckSession returns an error for a code that must not become a session,
	// because the grant issues the tokens for it. It may be nil.
	CheckSession func(ctx context.Context, code *DeviceCode) error
	// CheckApproval returns an error for a code that users must not look up, approve
	// or deny at the endpoints of this plugin, because the grant asks them itself. The
	// message should say where. It may be nil.
	CheckApproval func(ctx context.Context, code *DeviceCode) error
	// Errors describes further refusals of a request for codes by status, for the
	// OpenAPI document.
	Errors map[int]string
}

// Authorization says to which client codes belong.
type Authorization struct {
	ClientID string
	// Fields are values for the columns of the grant.
	Fields db.Values
}

// Status is the state of a request.
type Status string

// The states of a request.
const (
	Pending  Status = "pending"
	Approved Status = "approved"
	Denied   Status = "denied"
)

// DeviceCode is a request of a device.
type DeviceCode struct {
	ID         string `db:"id" json:"id"`
	DeviceCode string `db:"deviceCode" json:"deviceCode"`
	UserCode   string `db:"userCode" json:"userCode"`
	// UserID is nil until a user has looked the code up.
	UserID       *string    `db:"userId" json:"userId"`
	ExpiresAt    time.Time  `db:"expiresAt" json:"expiresAt"`
	Status       Status     `db:"status" json:"status"`
	LastPolledAt *time.Time `db:"lastPolledAt" json:"lastPolledAt"`
	// PollingInterval is in milliseconds.
	PollingInterval *int64    `db:"pollingInterval" json:"pollingInterval"`
	ClientID        *string   `db:"clientId" json:"clientId"`
	Scope           *string   `db:"scope" json:"scope"`
	Extra           db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (DeviceCode) TableKey() string { return "deviceCode" }

func (c *DeviceCode) ownedBy(userID string) bool { return c.UserID != nil && *c.UserID == userID }

func (c *DeviceCode) claimed() bool { return c.UserID != nil && *c.UserID != "" }

// The reasons for refusing a request. In responses their messages are the member
// error_description, next to an error of RFC 6749 or RFC 8628. In Go they are the
// cause of the error, so errors.Is finds them.
var (
	ErrInvalidDeviceCode    = betterauth.NewError("INVALID_DEVICE_CODE", "Invalid device code")
	ErrExpiredDeviceCode    = betterauth.NewError("EXPIRED_DEVICE_CODE", "Device code has expired")
	ErrExpiredUserCode      = betterauth.NewError("EXPIRED_USER_CODE", "User code has expired")
	ErrAuthorizationPending = betterauth.NewError("AUTHORIZATION_PENDING", "Authorization pending")
	ErrAccessDenied         = betterauth.NewError("ACCESS_DENIED", "Access denied")
	ErrInvalidUserCode      = betterauth.NewError("INVALID_USER_CODE", "Invalid user code")
	ErrAlreadyProcessed     = betterauth.NewError("DEVICE_CODE_ALREADY_PROCESSED", "Device code already processed")
	ErrNotClaimed           = betterauth.NewError("DEVICE_CODE_NOT_CLAIMED", "Device code has not been claimed by a verifying session; call `GET /device` with the `user_code` while signed in before approving or denying")
	ErrPollingTooFrequently = betterauth.NewError("POLLING_TOO_FREQUENTLY", "Polling too frequently")
	ErrInvalidStatus        = betterauth.NewError("INVALID_DEVICE_CODE_STATUS", "Invalid device code status")
	ErrNotAuthenticated     = betterauth.NewError("AUTHENTICATION_REQUIRED", "Authentication required")
)

// protocolError returns an error in the format of OAuth.
func protocolError(status int, code, description string) *betterauth.Error {
	return &betterauth.Error{Status: status, Extra: map[string]any{"error": code, "error_description": description}}
}

func badRequest(code string, reason *betterauth.Error) error {
	return protocolError(http.StatusBadRequest, code, reason.Message).Because(reason)
}

func serverError(reason *betterauth.Error) error {
	return protocolError(http.StatusInternalServerError, "server_error", reason.Message).Because(reason)
}

// API holds the endpoints of the plugin.
type API struct {
	// RequestCode issues a pair of codes to a device.
	RequestCode *betterauth.Endpoint[CodeInput, CodeResult]
	// Token returns a session for an approved code.
	Token *betterauth.Endpoint[TokenInput, TokenResult]
	// Lookup finds the request with a user code and ties it to the signed-in user.
	Lookup *betterauth.Endpoint[LookupInput, LookupResult]
	// Approve and Deny decide about a request the user has looked up.
	Approve *betterauth.Endpoint[DecisionInput, betterauth.SuccessResult]
	Deny    *betterauth.Endpoint[DecisionInput, betterauth.SuccessResult]
}

// Plugin is the device-authorization plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
}

// New returns the plugin.
func New(c Config) *Plugin {
	c.applyDefaults()
	p := &Plugin{config: c}
	p.addEndpoints()
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "device-authorization" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	c := &p.config
	if err := c.check(); err != nil {
		return err
	}
	table := db.TableOf[DeviceCode]()
	if c.Grant != nil {
		for _, column := range c.Grant.Columns {
			if table.Column(column.Name) != nil {
				return fmt.Errorf("Grant.Columns must not redefine the column %s", column.Name)
			}
		}
		table.Columns = append(table.Columns, c.Grant.Columns...)
	}
	table.Indexes = append(table.Indexes, db.Index{Columns: []string{"deviceCode"}, Unique: true}, db.Index{Columns: []string{"userCode"}, Unique: true})
	reg.Tables(table)
	reg.TableOptions(table.Key, c.Table)
	reg.Endpoints(&p.API)
	reg.Errors(ErrInvalidDeviceCode, ErrExpiredDeviceCode, ErrExpiredUserCode, ErrAuthorizationPending, ErrAccessDenied, ErrInvalidUserCode,
		ErrAlreadyProcessed, ErrNotClaimed, ErrPollingTooFrequently, betterauth.ErrUserNotFound, betterauth.ErrFailedToCreateSession, ErrInvalidStatus, ErrNotAuthenticated)
	reg.RateLimit(betterauth.Paths("/device"), c.RateLimit)
	reg.OnClaim(p.forgetCodes)
	return nil
}

// forgetCodes removes the codes that whoever has registered a user with the address
// of somebody else has approved.
func (p *Plugin) forgetCodes(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
	user, err := u.Load(ctx)
	if err != nil {
		return err
	}
	_, err = p.Auth().DB().Delete[DeviceCode](ctx, db.Eq("userId", user.ID))
	return err
}

func (c *Config) applyDefaults() {
	c.ExpiresIn = cmp.Or(c.ExpiresIn, 30*time.Minute)
	c.Interval = max(cmp.Or(c.Interval, 5*time.Second), 0)
	c.DeviceCodeLength = cmp.Or(c.DeviceCodeLength, 40)
	c.UserCodeLength = cmp.Or(c.UserCodeLength, 8)
	c.VerificationURI = cmp.Or(c.VerificationURI, "/device")
	c.RateLimit.Window, c.RateLimit.Max = cmp.Or(c.RateLimit.Window, c.ExpiresIn), cmp.Or(c.RateLimit.Max, 5)
	if n := c.DeviceCodeLength; c.GenerateDeviceCode == nil {
		c.GenerateDeviceCode = func(context.Context) (string, error) { return secret.RandomStringFrom(n, secret.Alphanumeric), nil }
	}
	if n := c.UserCodeLength; c.GenerateUserCode == nil {
		c.GenerateUserCode = func(context.Context) (string, error) { return secret.RandomStringFrom(n, userCodeLetters), nil }
	}
}

func (c *Config) check() error {
	if c.ExpiresIn < 0 {
		return errors.New("ExpiresIn must not be negative")
	}
	if c.DeviceCodeLength < 0 || c.DeviceCodeLength > MaxCodeLength {
		return fmt.Errorf("DeviceCodeLength must be between 1 and %d", MaxCodeLength)
	}
	if c.UserCodeLength < 0 || c.UserCodeLength > MaxCodeLength {
		return fmt.Errorf("UserCodeLength must be between 1 and %d", MaxCodeLength)
	}
	if c.Grant != nil && c.Grant.AuthorizeRequest == nil {
		return errors.New("Grant.AuthorizeRequest is required")
	}
	return nil
}

func (p *Plugin) addEndpoints() {
	code := betterauth.Spec{
		Name: "deviceCode", Methods: []string{http.MethodPost}, Path: "/device/code", NoStore: true,
		MediaTypes: []string{"application/json", "application/x-www-form-urlencoded"}, OnInvalid: InvalidRequest,
		Doc: betterauth.Doc{
			Description: "Request a device and user code\n\nFollow [rfc8628#section-3.2](https://datatracker.ietf.org/doc/html/rfc8628#section-3.2)",
			Errors:      map[int]string{http.StatusBadRequest: "Error response", http.StatusInternalServerError: "Server error"},
		},
	}
	if p.config.Grant != nil {
		// Credentials in a header may name the client.
		code.Optional = []string{"client_id"}
		maps.Copy(code.Doc.Errors, p.config.Grant.Errors)
	}
	p.API.RequestCode = betterauth.NewEndpoint(code, p.IssueCode)
	p.API.Token = betterauth.NewEndpoint(betterauth.Spec{
		Name: "deviceToken", Methods: []string{http.MethodPost}, Path: "/device/token", NoStore: true,
		Doc: betterauth.Doc{
			Description: "Exchange device code for access token\n\nFollow [rfc8628#section-3.4](https://datatracker.ietf.org/doc/html/rfc8628#section-3.4)",
			Errors:      map[int]string{http.StatusBadRequest: "Error response"},
		},
	}, p.token)
	p.API.Lookup = betterauth.NewEndpoint(betterauth.Spec{
		Name: "deviceVerify", Methods: []string{http.MethodGet}, Path: "/device",
		Doc: betterauth.Doc{Description: "Verify user code and get device authorization status"},
	}, p.lookup)
	decision := func(name, path, description string, status Status) *betterauth.Endpoint[DecisionInput, betterauth.SuccessResult] {
		return betterauth.NewEndpoint(betterauth.Spec{
			Name: name, Methods: []string{http.MethodPost}, Path: path, NeedsHeader: true, Doc: betterauth.Doc{Description: description},
		}, func(ctx context.Context, r *betterauth.Request, in *DecisionInput) (betterauth.SuccessResult, error) {
			err := p.decide(ctx, r, in.UserCode, status)
			return betterauth.SuccessResult{Success: err == nil}, err
		})
	}
	p.API.Approve = decision("deviceApprove", "/device/approve", "Approve device authorization", Approved)
	p.API.Deny = decision("deviceDeny", "/device/deny", "Deny device authorization", Denied)
}

// InvalidRequest answers input that does not fit in the format of OAuth. A plugin
// that replaces the endpoint for codes sets it as Spec.OnInvalid, too.
func InvalidRequest(_ context.Context, _ *betterauth.Request, invalid *bind.Error) error {
	return protocolError(http.StatusBadRequest, "invalid_request", invalid.Error())
}

// CodeInput is a request for codes.
type CodeInput struct {
	ClientID string `json:"client_id" doc:"The client ID of the application"`
	// UserID ties the code to a user from the start.
	UserID string `json:"user_id" check:"optional" doc:"The user ID to which the device code should be pre-bound."`
	Scope  string `json:"scope" check:"optional" doc:"Space-separated list of scopes"`
	// Extra holds all other members, for a [Grant].
	Extra map[string]any `json:",embed"`
}

// CodeResult holds the codes for a device.
type CodeResult struct {
	DeviceCode string `json:"device_code" doc:"The device verification code"`
	UserCode   string `json:"user_code" doc:"The user code to display"`
	// VerificationURI is where the user enters the code. The complete one
	// contains it, for a QR code.
	VerificationURI         string `json:"verification_uri" doc:"The URL for user verification. Defaults to /device if not configured."`
	VerificationURIComplete string `json:"verification_uri_complete" doc:"The complete URL with user code as query parameter."`
	ExpiresIn               int    `json:"expires_in" doc:"Lifetime in seconds of the device code"`
	Interval                int    `json:"interval" doc:"Minimum polling interval in seconds"`
}

const maxAttempts = 3

// IssueCode is the handler of API.RequestCode. A plugin that replaces the endpoint
// with one that has more input calls it.
func (p *Plugin) IssueCode(ctx context.Context, r *betterauth.Request, in *CodeInput) (CodeResult, error) {
	c := &p.config
	if err := in.readForm(r); err != nil {
		return CodeResult{}, err
	}
	var fields db.Values
	clientID, authorized := in.ClientID, false
	if c.Grant != nil {
		a, err := c.Grant.AuthorizeRequest(ctx, in)
		if err != nil {
			return CodeResult{}, err
		}
		if a != nil {
			clientID, fields, authorized = a.ClientID, a.Fields, true
		}
	}
	if clientID == "" {
		return CodeResult{}, protocolError(http.StatusBadRequest, "invalid_request", "client_id is required")
	}
	if !authorized {
		if c.Grant != nil && c.ValidateClient == nil {
			return CodeResult{}, errInvalidClient()
		}
		if err := p.validateClient(ctx, clientID); err != nil {
			return CodeResult{}, err
		}
	}
	if c.OnRequest != nil {
		if err := c.OnRequest(ctx, CodeRequest{clientID, in.Scope}); err != nil {
			return CodeResult{}, err
		}
	}

	row := DeviceCode{
		UserID: optional(in.UserID), ExpiresAt: js.Now().Add(c.ExpiresIn), Status: Pending,
		PollingInterval: new(c.Interval.Milliseconds()), ClientID: &clientID, Scope: optional(in.Scope), Extra: fields,
	}
	for range maxAttempts {
		var err error
		if row.DeviceCode, err = generate(ctx, "device", c.GenerateDeviceCode); err != nil {
			return CodeResult{}, err
		}
		if row.UserCode, err = generate(ctx, "user", c.GenerateUserCode); err != nil {
			return CodeResult{}, err
		}
		stored := row
		if err := p.Auth().DB().Insert(ctx, &stored); errors.Is(err, db.ErrUnique) {
			continue
		} else if err != nil {
			return CodeResult{}, err
		}
		uri, complete, err := verificationURIs(c.VerificationURI, r.BaseURL(), row.UserCode)
		if err != nil {
			return CodeResult{}, err
		}
		return CodeResult{
			DeviceCode: row.DeviceCode, UserCode: row.UserCode, VerificationURI: uri, VerificationURIComplete: complete,
			ExpiresIn: int(c.ExpiresIn / time.Second), Interval: int(c.Interval / time.Second),
		}, nil
	}
	return CodeResult{}, protocolError(http.StatusInternalServerError, "server_error", "Failed to generate a unique device code")
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// readForm refuses repeated parameters of a form. Empty ones do not count.
func (in *CodeInput) readForm(r *betterauth.Request) error {
	if r.HTTP == nil || len(r.RawBody()) == 0 || !isForm(r.HTTP) {
		return nil
	}
	form := netx.ParseQuery(string(r.RawBody())).Values()
	for _, field := range []struct {
		name string
		to   *string
	}{{"client_id", &in.ClientID}, {"user_id", &in.UserID}, {"scope", &in.Scope}} {
		*field.to = ""
		for _, value := range form[field.name] {
			if value == "" {
				continue
			}
			if *field.to != "" {
				return protocolError(http.StatusBadRequest, "invalid_request", field.name+" must not be repeated")
			}
			*field.to = value
		}
	}
	return nil
}

func errInvalidClient() error {
	return protocolError(http.StatusBadRequest, "invalid_client", "Invalid client ID")
}

func (p *Plugin) validateClient(ctx context.Context, clientID string) error {
	if p.config.ValidateClient == nil {
		return nil
	}
	ok, err := p.config.ValidateClient(ctx, clientID)
	if err == nil && !ok {
		err = errInvalidClient()
	}
	return err
}

func generate(ctx context.Context, kind string, f func(context.Context) (string, error)) (string, error) {
	code, err := f(ctx)
	if err != nil {
		return "", err
	}
	if code == "" {
		return "", fmt.Errorf("deviceauthorization: the generated %s code is empty", kind)
	}
	if utf8.RuneCountInString(code) > MaxCodeLength {
		return "", protocolError(http.StatusBadRequest, "invalid_request", fmt.Sprintf("Generated %s code must be at most %d characters", kind, MaxCodeLength))
	}
	return code, nil
}

// VerificationURI returns the address of the page where users enter codes, with the
// code filled in.
func (p *Plugin) VerificationURI(r *betterauth.Request, userCode string) (string, error) {
	_, complete, err := verificationURIs(p.config.VerificationURI, r.BaseURL(), userCode)
	return complete, err
}

func verificationURIs(uri, baseURL, userCode string) (plain, complete string, err error) {
	u, err := netx.ParseURL(uri)
	if err != nil {
		base, baseErr := netx.ParseURL(baseURL)
		if baseErr != nil {
			return "", "", baseErr
		}
		if u, err = base.Resolve(uri); err != nil {
			return "", "", err
		}
	}
	query := netx.ParseQuery(u.Query)
	query.Set("user_code", userCode)
	return u.String(), u.WithQuery(query.String()).String(), nil
}
