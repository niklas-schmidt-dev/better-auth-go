// Package onetap signs users in with Google One Tap, the prompt Google shows on
// the page of an application.
//
//	betterauth.Config{
//		Social:  []oauth.Provider{social.Google(social.GoogleConfig{Config: social.Config{ClientID: id, ClientSecret: secret}})},
//		Plugins: []betterauth.Plugin{onetap.New(onetap.Config{})},
//		...
//	}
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

// Plugin is the one-tap plugin. Create it with [New].
type Plugin struct {
	// Callback signs a user in with the ID token that One Tap gave the page.
	Callback *betterauth.Endpoint[CallbackInput, *CallbackResult]

	config Config
	auth   *betterauth.Auth
	rules  *oauth.IDTokenRules // nil without a client id
}

// New returns the plugin.
func New(c Config) *Plugin { return &Plugin{config: c} }

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "one-tap" }

// CallbackInput is the input of the callback.
type CallbackInput struct {
	IDToken string `json:"idToken" doc:"Google ID token, which the client obtains from the One Tap API"`
	// CallbackURL is where the page goes afterwards. The server only refuses
	// one that is not trusted.
	CallbackURL string `json:"callbackURL" check:"optional" doc:"URL to redirect to after a successful sign-in"`
}

// CallbackResult is the new session.
type CallbackResult struct {
	Token string                 `json:"token"`
	User  *betterauth.PublicUser `json:"user"`
}

const providerID = "google"

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	p.auth = reg.Auth()
	p.Callback = betterauth.NewEndpoint(betterauth.Spec{
		Name: "oneTapCallback", Methods: []string{http.MethodPost}, Path: "/one-tap/callback",
		Doc: betterauth.Doc{
			Description: "Use this endpoint to authenticate with Google One Tap",
			Errors:      map[int]string{http.StatusBadRequest: "Invalid token"},
		},
	}, p.callback)
	reg.Endpoints(p.Callback)
	// The provider may belong to a plugin that comes later.
	reg.OnInit(func(context.Context) error {
		if google, ok := p.auth.Provider(providerID); ok {
			p.rules = social.IDTokenRules(google)
		}
		switch {
		case p.config.ClientID == "":
		case p.rules != nil:
			p.rules.Audiences = []string{p.config.ClientID}
		default:
			p.rules = social.GoogleIDTokenRules(p.auth.HTTPClient(), p.config.ClientID)
		}
		return nil
	})
	return nil
}

func refuse(message string) error { return betterauth.Status(http.StatusBadRequest, message) }

func (p *Plugin) callback(ctx context.Context, r *betterauth.Request, in *CallbackInput) (*CallbackResult, error) {
	log := p.auth.Logger()
	if p.rules == nil || len(p.rules.Audiences) == 0 || p.rules.Audiences[0] == "" {
		// Without the check of the audience a token for any application of
		// Google's customers would do.
		return nil, refuse("Google client ID is required for One Tap. Set it on the oneTap plugin (clientId) or on socialProviders.google.")
	}
	claims, err := p.rules.Verify(ctx, in.IDToken, "")
	if err != nil {
		log.WarnContext(ctx, "a One Tap token was refused", "error", err)
		return nil, refuse("invalid id token")
	}
	subject, _ := claims["sub"].(string)
	if subject == "" {
		return nil, refuse("invalid id token")
	}
	var policy oauth.Policy
	var profile *oauth.Profile
	if google, ok := p.auth.Provider(providerID); ok {
		policy = google.Policy()
		profile, err = google.Profile(ctx, &oauth.Tokens{IDToken: in.IDToken}, oauth.ProfileHint{})
		if err != nil && !errors.Is(err, oauth.ErrNoProfile) {
			return nil, err
		}
		if err != nil || profile == nil {
			log.WarnContext(ctx, "the Google provider has no profile for a One Tap token", "error", err)
			return nil, refuse("invalid id token")
		}
	} else {
		profile = profileOf(claims)
	}
	if profile.Email == "" {
		return nil, refuse("Email not available in token")
	}

	id := betterauth.NewExternalIdentity(providerID, profile, nil)
	id.Account.AccountID = subject
	id.Account.IDToken, id.Account.Scope = &in.IDToken, new("openid,profile,email")
	s, err := r.SignInExternal(ctx, betterauth.ExternalSignIn{
		Identity: id, DisableSignUp: p.config.DisableSignUp || policy.DisableSignUp, UpdateUser: policy.UpdateUserInfoOnSignIn,
	})
	if refused, ok := errors.AsType[*betterauth.OAuthError](err); ok {
		if refused.Code == betterauth.OAuthEmailNotVerified {
			return nil, betterauth.ErrEmailNotVerified.With(http.StatusForbidden)
		}
		return nil, betterauth.Status(http.StatusUnauthorized, refused.Text()).Because(err)
	}
	if err != nil {
		return nil, err
	}
	if err := r.StartSession(ctx, &s.SessionUser); err != nil {
		return nil, err
	}
	return &CallbackResult{Token: s.Session.Token, User: p.auth.PublicUser(&s.User)}, nil
}

func profileOf(claims map[string]any) *oauth.Profile {
	str := func(name string) string { s, _ := claims[name].(string); return s }
	verified, _ := oauth.ParseBool(claims["email_verified"])
	return &oauth.Profile{Email: str("email"), EmailVerified: verified, Name: str("name"), Image: str("picture"), Raw: claims}
}
