package social

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

const googleKeys = "https://www.googleapis.com/oauth2/v3/certs"

// GoogleConfig configures [Google].
type GoogleConfig struct {
	Config
	// HostedDomain limits sign-in to a Google Workspace domain, or to any
	// Workspace account with "*". The claim in the ID token is checked, the
	// parameter alone would only preselect accounts.
	HostedDomain string
	// AccessType is "online" or "offline". Refresh tokens need "offline".
	AccessType string
	// Display is "page", "popup", "touch" or "wap".
	Display string
	// ExcludeGrantedScopes limits access tokens to the scopes of the current
	// sign-in. By default they also cover scopes that were granted before.
	ExcludeGrantedScopes bool
}

// Google returns the Google provider.
func Google(c GoogleConfig) oauth.Provider {
	s := spec{
		id:   "google",
		name: "Google",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://accounts.google.com/o/oauth2/v2/auth",
			TokenURL:         "https://oauth2.googleapis.com/token",
			KeysURL:          googleKeys,
		},
		scopes:   []string{"email", "profile", "openid"},
		features: pkce | loginHint | display | prompt | needsSecret | needsVerifier,
		authorize: oauth.AuthorizationOptions{
			AccessType:   c.AccessType,
			HostedDomain: c.HostedDomain,
		},
		prepare: func(req *oauth.AuthorizationRequest, _ *oauth.AuthorizationOptions) {
			req.Display = cmp.Or(req.Display, c.Display)
		},
		subject: id("sub"),
		idToken: googleRules(nil),
	}
	if !c.ExcludeGrantedScopes {
		s.authorize.Defaults = netx.Params("include_granted_scopes", "true")
	}
	checkDomain := func(raw map[string]any) error {
		if !hostedDomainAllowed(c.HostedDomain, claims(raw).str("hd")) {
			return errors.New("the account does not belong to the configured hosted domain")
		}
		return nil
	}
	s.idToken.Check = checkDomain
	s.profile = func(ctx context.Context, p *provider, t *oauth.Tokens, hint oauth.ProfileHint) (*oauth.Profile, error) {
		raw, err := decodeIDToken(t.IDToken)
		if err == nil {
			err = checkDomain(raw)
		}
		if err != nil {
			return nil, noProfile(err)
		}
		return &oauth.Profile{
			Name:          raw.str("name"),
			Email:         raw.str("email"),
			EmailVerified: raw.flag("email_verified"),
			Image:         raw.str("picture"),
			Raw:           raw,
		}, nil
	}
	return build(c.Config, s)
}

// GoogleIDTokenRules returns the rules for Google ID tokens issued to one of the
// audiences, for features such as One Tap that receive them outside of the
// provider's flow. The result caches Google's keys: create it once. client may
// be nil.
func GoogleIDTokenRules(client *http.Client, audiences ...string) *oauth.IDTokenRules {
	rules := googleRules(audiences)
	rules.Keys = jose.NewRemoteKeySet(googleKeys, jose.RemoteOptions{Client: client})
	return rules
}

// IDTokenRules returns a copy of the rules by which a provider of this package
// verifies ID tokens, for features that receive them outside of its flow. It is
// nil for providers without fixed rules and for those of other packages.
func IDTokenRules(p oauth.Provider) *oauth.IDTokenRules {
	own, ok := p.(interface{ idTokenRules() *oauth.IDTokenRules })
	if !ok || own.idTokenRules() == nil {
		return nil
	}
	rules := *own.idTokenRules()
	return &rules
}

func (p *provider) idTokenRules() *oauth.IDTokenRules { return p.idToken }

func googleRules(audiences []string) *oauth.IDTokenRules {
	return &oauth.IDTokenRules{
		Issuers:    []string{"https://accounts.google.com", "accounts.google.com"},
		Audiences:  audiences,
		Algorithms: []jose.Algorithm{jose.RS256},
		MaxAge:     time.Hour,
	}
}

// hostedDomainAllowed reports whether the hd claim of a verified token
// satisfies a configured hosted domain. An empty domain allows every account,
// "*" every Workspace account.
func hostedDomainAllowed(domain, claim string) bool {
	return domain == "" || claim != "" && (domain == "*" || domain == claim)
}
