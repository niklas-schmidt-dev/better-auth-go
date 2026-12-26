package passkey

import (
	"context"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const timeout = time.Minute // for the user to react

// CreationOptions are the options for navigator.credentials.create in the JSON
// form of PublicKeyCredential.parseCreationOptionsFromJSON.
type CreationOptions struct {
	Challenge              string                 `json:"challenge"`
	RP                     RelyingParty           `json:"rp"`
	User                   CredentialUser         `json:"user"`
	PubKeyCredParams       []CredentialParameter  `json:"pubKeyCredParams"`
	Timeout                int64                  `json:"timeout"` // milliseconds
	Attestation            string                 `json:"attestation"`
	ExcludeCredentials     []CredentialDescriptor `json:"excludeCredentials"`
	AuthenticatorSelection AuthenticatorSelection `json:"authenticatorSelection"`
	Extensions             Extensions             `json:"extensions"`
	Hints                  []string               `json:"hints"`
}

// RequestOptions are the options for navigator.credentials.get in the JSON form of
// PublicKeyCredential.parseRequestOptionsFromJSON.
type RequestOptions struct {
	RPID      string `json:"rpId"`
	Challenge string `json:"challenge"`
	// AllowCredentials is absent unless a user with passkeys is signed in. The
	// browser then offers every passkey of the site.
	AllowCredentials []CredentialDescriptor `json:"allowCredentials,omitzero"`
	Timeout          int64                  `json:"timeout"` // milliseconds
	UserVerification Requirement            `json:"userVerification"`
	Extensions       Extensions             `json:"extensions,omitzero"`
}

// RelyingParty is the site.
type RelyingParty struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// CredentialUser is how the authenticator shows the account. ID is random, since
// authenticators may reveal it.
type CredentialUser struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
}

// CredentialParameter offers an algorithm.
type CredentialParameter struct {
	Algorithm Algorithm `json:"alg"`
	Type      string    `json:"type"`
}

// CredentialDescriptor names a registered passkey.
type CredentialDescriptor struct {
	ID         string   `json:"id"`
	Transports []string `json:"transports,omitzero"`
	Type       string   `json:"type"`
}

// AuthenticatorSelection is [Selection] with a member for older browsers.
type AuthenticatorSelection struct {
	Selection
	RequireResidentKey bool `json:"requireResidentKey"`
}

const publicKey = "public-key"

func descriptors(passkeys []Passkey) []CredentialDescriptor {
	list := make([]CredentialDescriptor, len(passkeys))
	for i, pk := range passkeys {
		list[i] = CredentialDescriptor{ID: strings.TrimRight(pk.CredentialID, "="), Type: publicKey}
		if pk.Transports != nil {
			list[i].Transports = strings.Split(*pk.Transports, ",")
		}
	}
	return list
}

func extensions(ctx context.Context, fixed Extensions, f func(context.Context) (Extensions, error)) (Extensions, error) {
	if f != nil {
		return f(ctx)
	}
	return fixed, nil
}

// RegistrationOptionsInput is the input of [API.RegistrationOptions].
type RegistrationOptionsInput struct {
	Attachment Attachment `query:"authenticatorAttachment" check:"optional,oneof=platform cross-platform" doc:"Type of authenticator to use for registration. \"platform\" for device-specific authenticators, \"cross-platform\" for authenticators that can be used across devices."`
	// Name is how the authenticator shows the account, by default the name of the
	// user.
	Name string `query:"name" check:"optional" doc:"Optional custom name for the passkey. This can help identify the passkey when managing multiple credentials."`
	// Context is handed to Registration.ResolveUser.
	Context *string `query:"context" doc:"Optional context for passkey-first registration flows."`
}

func (p *Plugin) registrationOptions(ctx context.Context, r *betterauth.Request, in *RegistrationOptionsInput) (CreationOptions, error) {
	user, session, err := p.registrant(ctx, r, in.Context)
	if err != nil {
		return CreationOptions{}, err
	}
	existing, err := p.passkeysOf(ctx, user.ID)
	if err != nil {
		return CreationOptions{}, err
	}
	c := &p.config.Registration
	ext, err := extensions(ctx, c.Extensions, c.ExtensionsFunc)
	if err != nil {
		return CreationOptions{}, err
	}
	all := Extensions{}
	for name, input := range ext {
		all[name] = input
	}
	all["credProps"] = true // tells whether the passkey can be used without a username

	selection := AuthenticatorSelection{Selection: p.config.Selection, RequireResidentKey: p.config.Selection.ResidentKey == Required}
	if in.Attachment != "" {
		selection.Attachment = in.Attachment
	}
	algorithms := c.Algorithms
	if algorithms == nil {
		algorithms = offered
	}
	params := make([]CredentialParameter, len(algorithms))
	for i, a := range algorithms {
		params[i] = CredentialParameter{Algorithm: a, Type: publicKey}
	}
	name, displayName := in.Name, user.DisplayName
	if name == "" {
		name = user.Name
	}
	if displayName == "" {
		displayName = user.Name
	}
	options := CreationOptions{
		Challenge: newChallenge(),
		RP:        RelyingParty{Name: p.config.RPName, ID: p.rpID(r)},
		User: CredentialUser{
			ID:   encodeBase64URL([]byte(secret.RandomStringFrom(32, secret.Lower+secret.Digits))),
			Name: name, DisplayName: displayName,
		},
		PubKeyCredParams: params, Timeout: timeout.Milliseconds(), Attestation: "none",
		ExcludeCredentials: descriptors(existing), AuthenticatorSelection: selection, Extensions: all, Hints: []string{},
	}
	stored := &challenge{Type: registering, Expected: options.Challenge, User: *user, Context: &in.Context}
	if c.AllowSignedOut && !p.Auth().Stateless() {
		stored.Source = sourceOf(session)
	}
	return options, p.store(ctx, r, stored)
}

// registrant returns who registers a passkey, and the session if there is one.
func (p *Plugin) registrant(ctx context.Context, r *betterauth.Request, context *string) (*User, *betterauth.SessionUser, error) {
	c := &p.config.Registration
	s := r.Session()
	if c.AllowSignedOut {
		var err error
		if s, err = r.AuthenticateStored(ctx); err != nil {
			return nil, nil, err
		}
	}
	if s != nil {
		name := s.User.Email
		if name == "" {
			name = s.User.ID
		}
		return &User{ID: s.User.ID, Name: name, DisplayName: name}, s, nil
	}
	if !c.AllowSignedOut {
		return nil, nil, ErrSessionRequired.WithStatus(http.StatusUnauthorized)
	}
	if c.ResolveUser == nil {
		return nil, nil, ErrResolveUserRequired.WithStatus(http.StatusBadRequest)
	}
	passed := ""
	if context != nil {
		passed = *context
	}
	u, err := c.ResolveUser(ctx, passed)
	if err != nil {
		return nil, nil, err
	}
	if u.ID == "" || u.Name == "" {
		return nil, nil, ErrResolvedUserInvalid.WithStatus(http.StatusBadRequest)
	}
	return &u, nil, nil
}

func (p *Plugin) authenticationOptions(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (RequestOptions, error) {
	s, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return RequestOptions{}, err
	}
	options := RequestOptions{
		RPID: p.rpID(r), Challenge: newChallenge(), Timeout: timeout.Milliseconds(), UserVerification: p.config.Selection.UserVerification,
	}
	user := User{}
	if s != nil {
		user.ID = s.User.ID
		mine, err := p.passkeysOf(ctx, user.ID)
		if err != nil {
			return RequestOptions{}, err
		}
		if len(mine) > 0 {
			options.AllowCredentials = descriptors(mine)
		}
	}
	c := &p.config.Authentication
	if options.Extensions, err = extensions(ctx, c.Extensions, c.ExtensionsFunc); err != nil {
		return RequestOptions{}, err
	}
	return options, p.store(ctx, r, &challenge{Type: authenticating, Expected: options.Challenge, User: user})
}
