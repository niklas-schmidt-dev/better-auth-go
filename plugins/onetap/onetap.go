// Package onetap signs users in with Google One Tap, the prompt Google shows on
// the page of an application.
//
//	betterauth.Config{
//		Social:  []oauth.Provider{social.Google(social.GoogleConfig{ClientID: id, ClientSecret: secret})},
//		Plugins: []betterauth.Plugin{onetap.New(onetap.Config{})},
//		...
//	}
//
// The page gets a nonce from /one-tap/nonce, passes it to Google, and posts the ID
// token with the nonce to /one-tap/callback. The JavaScript client does that by
// itself. A nonce works once, so nobody can use a token a second time.
//
// Users and accounts are the same as with the redirect to Google: the settings
// of the provider for sign-up, hosted domains and profiles apply.
package onetap

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

// Config configures the plugin.
type Config struct {
	// ClientID is the one the page uses. It defaults to those of the Google
	// provider, which is optional if ClientID is set.
	ClientID string
	// DisableSignUp only lets existing users in. The setting of the provider
	// applies as well.
	DisableSignUp bool
}

// API holds the endpoints of the plugin.
type API struct {
	// Nonce returns the nonce for the next ID token.
	Nonce *betterauth.Endpoint[betterauth.None, betterauth.NonceResult]
	// Callback signs a user in with the ID token that One Tap gave the page.
	Callback *betterauth.Endpoint[CallbackInput, betterauth.SignInResult]
}

// Plugin is the one-tap plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
	rules  *oauth.IDTokenRules // nil without a client id
}

// New returns the plugin.
func New(c Config) *Plugin {
	p := &Plugin{config: c}
	p.API.Nonce = betterauth.NewEndpoint(betterauth.Spec{
		Name: "oneTapNonce", Methods: []string{http.MethodPost}, Path: "/one-tap/nonce", NoStore: true,
		Doc: betterauth.Doc{Description: "Issue a single-use nonce to bind a Google One Tap ID token to one sign-in"},
	}, p.nonce)
	p.API.Callback = betterauth.NewEndpoint(betterauth.Spec{
		Name: "oneTapCallback", Methods: []string{http.MethodPost}, Path: "/one-tap/callback",
		Doc: betterauth.Doc{
			Description: "Use this endpoint to authenticate with Google One Tap",
			Errors:      map[int]string{http.StatusBadRequest: "Invalid token"},
		},
	}, p.callback)
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "one-tap" }

// CallbackInput is what the page got from Google.
type CallbackInput struct {
	IDToken string `json:"idToken" doc:"Google ID token, which the client obtains from the One Tap API"`
	// Nonce is the one that Google has put into the token.
	Nonce string `json:"nonce" doc:"Nonce issued by /one-tap/nonce and passed to Google when the ID token was requested"`
	// CallbackURL is where the page goes afterwards. The server only refuses
	// one that is not trusted.
	CallbackURL string `json:"callbackURL" check:"optional" doc:"URL to redirect to after a successful sign-in"`
}

const (
	providerID = "google"
	nonceScope = "one-tap-nonce"
)

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	reg.Endpoints(&p.API)
	// The provider may belong to a plugin that comes later.
	reg.OnInit(func(context.Context) error {
		if google, ok := p.Auth().Provider(providerID); ok {
			p.rules = social.IDTokenRules(google)
		}
		switch {
		case p.config.ClientID == "":
		case p.rules != nil:
			p.rules.Audiences = []string{p.config.ClientID}
		default:
			p.rules = social.GoogleIDTokenRules(p.Auth().HTTPClient(), p.config.ClientID)
		}
		return nil
	})
	return nil
}

func refuse(message string) error { return betterauth.StatusError(http.StatusBadRequest, message) }

func (p *Plugin) nonce(ctx context.Context, _ *betterauth.Request, _ *betterauth.None) (betterauth.NonceResult, error) {
	nonce, err := p.Auth().IssueNonce(ctx, nonceScope)
	return betterauth.NonceResult{Nonce: nonce}, err
}

func (p *Plugin) callback(ctx context.Context, r *betterauth.Request, in *CallbackInput) (betterauth.SignInResult, error) {
	log := p.Auth().Logger()
	if err := p.Auth().TakeNonce(ctx, nonceScope, in.Nonce); err != nil {
		return betterauth.SignInResult{}, err
	}
	if p.rules == nil || len(p.rules.Audiences) == 0 || p.rules.Audiences[0] == "" {
		// Without the check of the audience a token for any application of
		// Google's customers would do.
		return betterauth.SignInResult{}, refuse("Google client ID is required for One Tap. Set it on the oneTap plugin (clientId) or on socialProviders.google.")
	}
	claims, err := p.rules.Verify(ctx, in.IDToken, in.Nonce)
	if err != nil {
		log.WarnContext(ctx, "a One Tap token was refused", "error", err)
		return betterauth.SignInResult{}, refuse("invalid id token")
	}
	subject, _ := claims["sub"].(string)
	if subject == "" {
		return betterauth.SignInResult{}, refuse("invalid id token")
	}
	var policy oauth.Policy
	var profile *oauth.Profile
	if google, ok := p.Auth().Provider(providerID); ok {
		policy = google.Policy()
		profile, err = google.Profile(ctx, &oauth.Tokens{IDToken: in.IDToken}, oauth.ProfileHint{})
		if err != nil && !errors.Is(err, oauth.ErrNoProfile) {
			return betterauth.SignInResult{}, err
		}
		if err != nil || profile == nil {
			log.WarnContext(ctx, "the Google provider has no profile for a One Tap token", "error", err)
			return betterauth.SignInResult{}, refuse("invalid id token")
		}
	} else {
		profile = profileOf(claims)
	}
	if profile.Email == "" {
		return betterauth.SignInResult{}, refuse("Email not available in token")
	}

	id := betterauth.NewExternalIdentity(providerID, profile, nil)
	id.Account.AccountID = subject
	id.Account.IDToken, id.Account.Scope = &in.IDToken, new("openid,profile,email")
	s, err := r.OAuth().SignIn(ctx, betterauth.ExternalSignIn{
		Identity: id, DisableSignUp: p.config.DisableSignUp || policy.DisableSignUp, UpdateUserInfo: policy.UpdateUserInfo,
	})
	if refused, ok := errors.AsType[*betterauth.OAuthError](err); ok {
		if refused.Code == betterauth.OAuthEmailNotVerified {
			return betterauth.SignInResult{}, betterauth.ErrEmailNotVerified.WithStatus(http.StatusForbidden)
		}
		return betterauth.SignInResult{}, betterauth.StatusError(http.StatusUnauthorized, refused.Text()).Because(err)
	}
	if err != nil {
		return betterauth.SignInResult{}, err
	}
	if err := r.StartSession(ctx, &s.SessionUser); err != nil {
		return betterauth.SignInResult{}, err
	}
	return betterauth.SignInResult{Token: s.Session.Token, User: p.Auth().PublicUser(&s.User)}, nil
}

func profileOf(claims map[string]any) *oauth.Profile {
	str := func(name string) string { s, _ := claims[name].(string); return s }
	verified, _ := oauth.ParseBool(claims["email_verified"])
	return &oauth.Profile{Email: str("email"), EmailVerified: verified, Name: str("name"), Image: str("picture"), Raw: claims}
}
