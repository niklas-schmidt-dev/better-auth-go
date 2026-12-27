// Package passkey signs users in with passkeys (WebAuthn).
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		AppName: "Example",
//		BaseURL: "https://example.com",
//		Plugins: []betterauth.Plugin{passkey.New(passkey.Config{RPID: "example.com"})},
//		...
//	})
//
// A ceremony has two requests. The client asks for options, which hold a
// challenge, lets the authenticator sign it, and sends the result to be verified.
// Every challenge belongs to one browser and one kind of ceremony and is used up
// by the first attempt, right or wrong.
//
// Options for signing in name no user unless one is signed in, so that the
// browser can offer all passkeys of the site, also in the autofill of a form
// field.
//
// Passkeys are removed when the owner of an address takes over an account that
// somebody else may have registered, see betterauth.Users.ClaimEmail.
package passkey

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Config configures the plugin.
type Config struct {
	// RPID is the domain that passkeys belong to: that of the application or one
	// above it, so that subdomains share them. It cannot be changed later without
	// losing all passkeys. The default is the host of the base URL.
	RPID string
	// RPName is shown by some browsers. The default is betterauth.Config.AppName.
	RPName string
	// Origins are the pages that may use passkeys, such as
	// "https://app.example.com". By default these are the origin of the base URL
	// and those that TrustedOrigins lists by name. If a wildcard of
	// DynamicBaseURL.AllowedHosts covers RPID, only origins that are listed by
	// name count, since any tenant could otherwise act for the others.
	Origins []string

	// Selection says which authenticators can be registered.
	Selection      Selection
	Registration   Registration
	Authentication Authentication

	// CookieName is that of the cookie that ties a challenge to the browser, after
	// the prefix of all cookies. The default is "better-auth-passkey".
	CookieName string
	// Table renames the table passkey and its columns or adds some.
	Table db.TableOptions
}

// Selection are the requirements for authenticators.
type Selection struct {
	// Attachment limits the choice to authenticators of one kind. Clients can set
	// it per request.
	Attachment Attachment `json:"authenticatorAttachment,omitzero"`
	// ResidentKey says whether the authenticator has to store the credential,
	// which sign-in without a username needs. The default is Preferred.
	ResidentKey Requirement `json:"residentKey"`
	// UserVerification says whether the user has to enter a PIN or use
	// biometrics, also to sign in. The default is Preferred. With Required, a
	// response without it is refused.
	UserVerification Requirement `json:"userVerification"`
}

// Attachment is a kind of authenticator.
type Attachment string

const (
	// Platform is an authenticator that is part of the device.
	Platform Attachment = "platform"
	// CrossPlatform is one that is not, such as a security key or a phone.
	CrossPlatform Attachment = "cross-platform"
)

// Requirement is the strength of a wish.
type Requirement string

const (
	Required    Requirement = "required"
	Preferred   Requirement = "preferred"
	Discouraged Requirement = "discouraged"
)

// Extensions are inputs for WebAuthn extensions, such as {"largeBlob": ...}.
type Extensions map[string]any

// Registration configures how passkeys are added.
type Registration struct {
	// Algorithms are offered to authenticators, the preferred one first, and a
	// key of any other is refused. The default is EdDSA, ES256, ES384 and RS256, after
	// MLDSA44 if the binary can verify it. Passkeys that exist already can be used
	// whatever the list says.
	Algorithms []Algorithm

	// AllowSignedOut lets users register a passkey without a session, to sign up
	// with it. A registration that begins with a session still needs that one
	// until its end.
	AllowSignedOut bool
	// ResolveUser returns the user for a registration without a session. context
	// is what the client passed along, such as a signed invitation, or "". The
	// user need not exist yet, see AfterVerify.
	ResolveUser func(ctx context.Context, context string) (User, error)

	// UniqueCredentials refuses a credential id that is stored already, for any
	// user, with [ErrPreviouslyRegistered]. By default it is stored once more.
	//
	// The id of the row then follows from that of the credential, so that only one of
	// several registrations at the same time succeeds. With db.SerialIDs, or next to a
	// server without this setting, that is only certain for one after the other.
	UniqueCredentials bool

	// AfterVerify runs when the response of the authenticator is valid and before
	// the passkey is stored. It may create the user, or label the passkey with
	// [AuthenticatorName]. It runs in the transaction that stores the passkey,
	// and may run again if that conflicts with another one.
	AfterVerify func(ctx context.Context, v VerifiedRegistration) (Assignment, error)

	// Extensions are sent with the options. ExtensionsFunc replaces them.
	Extensions     Extensions
	ExtensionsFunc func(ctx context.Context) (Extensions, error)
}

// User is the account a passkey is registered for.
type User struct {
	ID string `json:"id"`
	// Name tells accounts apart in the list of the authenticator, for example the
	// email address.
	Name        string `json:"name,omitzero"`
	DisplayName string `json:"displayName,omitzero"` // default Name
}

// VerifiedRegistration is a new passkey before it is stored.
type VerifiedRegistration struct {
	// User is the one the registration began with, and Context what the client
	// passed to the options.
	User    User
	Context string
	// Passkey is what will be stored.
	Passkey Passkey
	// UserVerified is set if the authenticator has checked a PIN or biometrics.
	UserVerified bool
	// AttestationFormat is "none" for most authenticators.
	AttestationFormat string
	// Response is what the client sent, including clientExtensionResults.
	Response map[string]any
}

// Assignment is the decision of Registration.AfterVerify. The zero value keeps
// everything as it is.
type Assignment struct {
	// UserID gives the passkey to another user. It must not differ from a user who
	// is signed in.
	UserID string
	// Name labels the passkey if the client sent no name.
	Name string
}

// Authentication configures signing in.
type Authentication struct {
	// AfterVerify runs when the response of the authenticator is valid and before
	// the session is created. An error refuses the sign-in.
	AfterVerify func(ctx context.Context, v VerifiedAuthentication) error

	// Extensions are sent with the options. ExtensionsFunc replaces them.
	Extensions     Extensions
	ExtensionsFunc func(ctx context.Context) (Extensions, error)
}

// VerifiedAuthentication is a proof that the user has the passkey.
type VerifiedAuthentication struct {
	// Passkey is the stored one, before its counter is updated.
	Passkey Passkey
	// Counter is the new value of the signature counter.
	Counter      uint32
	UserVerified bool
	// Response is what the client sent, including clientExtensionResults.
	Response map[string]any
}

// Passkey is a registered credential. All members are public: the key only
// verifies signatures.
type Passkey struct {
	ID     string  `db:"id" json:"id"`
	Name   *string `db:"name" json:"name"`
	UserID string  `db:"userId,index,ref=user.id" json:"userId"`
	// PublicKey is a COSE key in Base64.
	PublicKey string `db:"publicKey" json:"publicKey"`
	// CredentialID is the id the authenticator gave it, in unpadded Base64URL.
	CredentialID string `db:"credentialID,index" json:"credentialID"`
	// Counter is the number of signatures, or 0 for authenticators that do not
	// count.
	Counter int64 `db:"counter" json:"counter"`
	// DeviceType is "singleDevice", or "multiDevice" if the passkey can be copied
	// to others, and BackedUp says that it was.
	DeviceType string `db:"deviceType" json:"deviceType"`
	BackedUp   bool   `db:"backedUp" json:"backedUp"`
	// Transports is a list like "internal,hybrid".
	Transports *string    `db:"transports" json:"transports"`
	CreatedAt  *time.Time `db:"createdAt" json:"createdAt"`
	// AAGUID identifies the model of the authenticator, see [AuthenticatorName].
	AAGUID *string   `db:"aaguid" json:"aaguid"`
	Extra  db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Passkey) TableKey() string { return "passkey" }

// The error codes of the plugin.
var (
	ErrOriginNotConfigured   = betterauth.NewError("ORIGIN_NOT_CONFIGURED", "Passkey origin is not configured. Set the `origin` option of the passkey plugin or configure `baseURL`.")
	ErrChallengeNotFound     = betterauth.NewError("CHALLENGE_NOT_FOUND", "Challenge not found")
	ErrNotAllowed            = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_REGISTER_THIS_PASSKEY", "You are not allowed to register this passkey")
	ErrRegistrationFailed    = betterauth.NewError("FAILED_TO_VERIFY_REGISTRATION", "Failed to verify registration")
	ErrNotFound              = betterauth.NewError("PASSKEY_NOT_FOUND", "Passkey not found")
	ErrAuthenticationFailed  = betterauth.NewError("AUTHENTICATION_FAILED", "Authentication failed")
	ErrFailedToCreateSession = betterauth.NewError("UNABLE_TO_CREATE_SESSION", "Unable to create session")
	ErrUpdateFailed          = betterauth.NewError("FAILED_TO_UPDATE_PASSKEY", "Failed to update passkey")
	ErrSessionRequired       = betterauth.NewError("SESSION_REQUIRED", "Passkey registration requires an authenticated session")
	ErrResolveUserRequired   = betterauth.NewError("RESOLVE_USER_REQUIRED", "Passkey registration requires either an authenticated session or a resolveUser callback when requireSession is false")
	ErrResolvedUserInvalid   = betterauth.NewError("RESOLVED_USER_INVALID", "Resolved user is invalid")
	// ErrPreviouslyRegistered needs Registration.UniqueCredentials.
	ErrPreviouslyRegistered = betterauth.NewError("PREVIOUSLY_REGISTERED", "Previously registered")
)

// API holds the endpoints of the plugin.
type API struct {
	RegistrationOptions   *betterauth.Endpoint[RegistrationOptionsInput, CreationOptions]
	VerifyRegistration    *betterauth.Endpoint[VerifyRegistrationInput, RegistrationResult]
	AuthenticationOptions *betterauth.Endpoint[betterauth.None, RequestOptions]
	VerifyAuthentication  *betterauth.Endpoint[VerifyAuthenticationInput, betterauth.GetSessionResult]
	// List, Delete and Update are about the passkeys of the signed-in user.
	List   *betterauth.Endpoint[betterauth.None, []Passkey]
	Delete *betterauth.Endpoint[DeleteInput, betterauth.StatusResult]
	Update *betterauth.Endpoint[UpdateInput, UpdateResult]
}

// Plugin is the passkey plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
	// ownOrigins is false if the base URL can be that of any tenant, see
	// Config.Origins.
	ownOrigins bool
	extra      []*db.Column // of the table, without a field in Passkey
}

// New returns the plugin, which belongs to one server. Mistakes in the
// configuration are reported by betterauth.New.
func New(c Config) *Plugin {
	c.CookieName = cmp.Or(c.CookieName, "better-auth-passkey")
	c.Selection.ResidentKey = cmp.Or(c.Selection.ResidentKey, Preferred)
	c.Selection.UserVerification = cmp.Or(c.Selection.UserVerification, Preferred)
	p := &Plugin{config: c}
	p.addEndpoints()
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "passkey" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	c := &p.config
	if c.RPName == "" {
		c.RPName = p.Auth().Config().AppName
	}
	if err := c.check(); err != nil {
		return err
	}
	p.ownOrigins = !covers(p.Auth().Config().DynamicBaseURL, c.RPID)

	reg.Tables(db.TableOf[Passkey]())
	reg.TableOptions(Passkey{}.TableKey(), c.Table)
	reg.Errors(ErrOriginNotConfigured, ErrChallengeNotFound, ErrNotAllowed, ErrRegistrationFailed, ErrNotFound,
		ErrAuthenticationFailed, ErrFailedToCreateSession, betterauth.ErrUserNotFound, ErrUpdateFailed, ErrSessionRequired, ErrResolveUserRequired,
		ErrResolvedUserInvalid, ErrPreviouslyRegistered,
		// These only occur in the JavaScript client.
		betterauth.NewError("REGISTRATION_CANCELLED", "Registration cancelled"),
		betterauth.NewError("AUTH_CANCELLED", "Auth cancelled"), betterauth.NewError("UNKNOWN_ERROR", "Unknown error"))
	reg.DatabaseHooks(betterauth.DatabaseHooks{User: betterauth.Hooks[betterauth.User]{AfterDelete: p.forgetUser}})
	reg.OnClaim(func(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
		user, err := u.Load(ctx)
		if err != nil {
			return err
		}
		return p.forgetUser(ctx, user)
	})
	reg.OnInit(func(context.Context) (err error) {
		p.extra, err = p.Auth().DB().ExtraColumns[Passkey]()
		return err
	})
	reg.Endpoints(&p.API)
	return nil
}

func (c *Config) check() error {
	var errs []error
	if postQuantum := verifiesMLDSA(); c.Registration.Algorithms == nil {
		c.Registration.Algorithms = defaultAlgorithms(postQuantum)
	} else {
		errs = append(errs, checkAlgorithms(c.Registration.Algorithms, postQuantum))
	}
	if c.Registration.ResolveUser != nil && !c.Registration.AllowSignedOut {
		errs = append(errs, errors.New("Registration.ResolveUser needs AllowSignedOut"))
	}
	for name, r := range map[string]Requirement{"ResidentKey": c.Selection.ResidentKey, "UserVerification": c.Selection.UserVerification} {
		if r != Required && r != Preferred && r != Discouraged {
			errs = append(errs, fmt.Errorf("Selection.%s is %q", name, r))
		}
	}
	if a := c.Selection.Attachment; a != "" && a != Platform && a != CrossPlatform {
		errs = append(errs, fmt.Errorf("Selection.Attachment is %q", a))
	}
	for _, origin := range c.Origins {
		if strings.HasSuffix(origin, "/") {
			errs = append(errs, fmt.Errorf("Origins: %q must not end with a slash", origin))
		}
	}
	c.Origins = slices.DeleteFunc(slices.Clone(c.Origins), func(o string) bool { return o == "" })
	return errors.Join(errs...)
}

func (p *Plugin) addEndpoints() {
	get, post := []string{http.MethodGet}, []string{http.MethodPost}
	signedIn := []betterauth.Middleware{betterauth.NeedSession}
	recently := []betterauth.Middleware{betterauth.NeedStoredSession, betterauth.NeedFreshSession}
	if p.config.Registration.AllowSignedOut {
		recently = nil
	}
	p.API.RegistrationOptions = betterauth.NewEndpoint(betterauth.Spec{
		Name: "generatePasskeyRegistrationOptions", Methods: get, Path: "/passkey/generate-register-options", Use: recently,
		Doc: betterauth.Doc{Description: "Generate registration options for a new passkey"},
	}, p.registrationOptions)
	p.API.AuthenticationOptions = betterauth.NewEndpoint(betterauth.Spec{
		Name: "generatePasskeyAuthenticationOptions", Methods: get, Path: "/passkey/generate-authenticate-options",
		Doc: betterauth.Doc{OperationID: "passkeyGenerateAuthenticateOptions", Description: "Generate authentication options for a passkey"},
	}, p.authenticationOptions)
	p.API.VerifyRegistration = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyPasskeyRegistration", Methods: post, Path: "/passkey/verify-registration", Use: recently,
		Doc: betterauth.Doc{
			OperationID: "passkeyVerifyRegistration", Description: "Verify registration of a new passkey",
			Errors: map[int]string{http.StatusBadRequest: "Bad request"},
		},
	}, p.verifyRegistration)
	p.API.VerifyAuthentication = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyPasskeyAuthentication", Methods: post, Path: "/passkey/verify-authentication",
		Doc: betterauth.Doc{OperationID: "passkeyVerifyAuthentication", Description: "Verify authentication of a passkey"},
	}, p.verifyAuthentication)
	p.API.List = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listPasskeys", Methods: get, Path: "/passkey/list-user-passkeys", Use: signedIn,
		Doc: betterauth.Doc{Description: "List all passkeys for the authenticated user"},
	}, p.list)
	p.API.Delete = betterauth.NewEndpoint(betterauth.Spec{
		Name: "deletePasskey", Methods: post, Path: "/passkey/delete-passkey", Use: signedIn,
		Doc: betterauth.Doc{Description: "Delete a specific passkey"},
	}, p.delete)
	p.API.Update = betterauth.NewEndpoint(betterauth.Spec{
		Name: "updatePasskey", Methods: post, Path: "/passkey/update-passkey", Use: signedIn,
		Doc: betterauth.Doc{Description: "Update a specific passkey's name"},
	}, p.update)
}

// forgetUser removes what a database without foreign keys leaves behind.
func (p *Plugin) forgetUser(ctx context.Context, u *betterauth.User) error {
	_, err := p.Auth().DB().Delete[Passkey](ctx, db.Eq("userId", u.ID))
	return err
}

func (p *Plugin) passkeysOf(ctx context.Context, userID string) ([]Passkey, error) {
	return p.Auth().DB().Find[Passkey](ctx, db.Eq("userId", userID))
}

// public returns a passkey for a response, without hidden columns.
func (p *Plugin) public(pk Passkey) Passkey {
	pk.Extra = db.Visible(p.extra, pk.Extra)
	return pk
}

func (p *Plugin) list(ctx context.Context, r *betterauth.Request, _ *betterauth.None) ([]Passkey, error) {
	passkeys, err := p.passkeysOf(ctx, r.Session().User.ID)
	for i := range passkeys {
		passkeys[i] = p.public(passkeys[i])
	}
	return passkeys, err
}

// owned loads a passkey of the signed-in user.
func owned(ctx context.Context, r *betterauth.Request, id string, forbidden *betterauth.Error) (*Passkey, error) {
	if id == "" {
		return nil, betterauth.StatusError(http.StatusBadRequest, "Missing required parameter: id")
	}
	pk, err := r.Owned(ctx, id, func(pk *Passkey) string { return pk.UserID })
	if e, ok := errors.AsType[*betterauth.Error](err); ok {
		switch e.Status {
		case http.StatusNotFound:
			return nil, ErrNotFound.WithStatus(http.StatusNotFound)
		case http.StatusForbidden:
			return nil, forbidden.WithStatus(http.StatusUnauthorized)
		}
	}
	return pk, err
}

// DeleteInput is the input of [API.Delete].
type DeleteInput struct {
	ID string `json:"id" doc:"The ID of the passkey to delete. Eg: \"some-passkey-id\""`
}

func (p *Plugin) delete(ctx context.Context, r *betterauth.Request, in *DeleteInput) (betterauth.StatusResult, error) {
	pk, err := owned(ctx, r, in.ID, &betterauth.Error{})
	if err != nil {
		return betterauth.StatusResult{}, err
	}
	_, err = p.Auth().DB().Delete[Passkey](ctx, db.Eq("id", pk.ID))
	return betterauth.StatusResult{Status: err == nil}, err
}

// UpdateInput is the input of [API.Update].
type UpdateInput struct {
	ID   string `json:"id" doc:"The ID of the passkey which will be updated. Eg: \"passkey-id\""`
	Name string `json:"name" check:"trim,min=1" doc:"The new name which the passkey will be updated to. Eg: \"my-new-passkey-name\""`
}

// UpdateResult is the output of [API.Update].
type UpdateResult struct {
	Passkey *Passkey `json:"passkey"`
}

func (p *Plugin) update(ctx context.Context, r *betterauth.Request, in *UpdateInput) (UpdateResult, error) {
	pk, err := owned(ctx, r, in.ID, ErrNotAllowed)
	if err != nil {
		return UpdateResult{}, err
	}
	pk, err = p.Auth().DB().Update[Passkey](ctx, db.Patch{"name": in.Name}, db.Eq("id", pk.ID))
	if errors.Is(err, db.ErrNotFound) {
		return UpdateResult{}, ErrUpdateFailed.WithStatus(http.StatusInternalServerError)
	}
	if err != nil {
		return UpdateResult{}, err
	}
	return UpdateResult{Passkey: new(p.public(*pk))}, nil
}
