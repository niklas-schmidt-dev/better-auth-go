package genericoauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

const (
	discoveryTimeout      = 10 * time.Second
	maxDiscoveryRedirects = 5
)

// document is the part of an OpenID Connect discovery document that matters.
type document struct {
	Issuer                string           `json:"issuer"`
	AuthorizationEndpoint string           `json:"authorization_endpoint"`
	TokenEndpoint         string           `json:"token_endpoint"`
	UserInfoEndpoint      string           `json:"userinfo_endpoint"`
	EndSessionEndpoint    string           `json:"end_session_endpoint"`
	KeysURI               string           `json:"jwks_uri"`
	Algorithms            []jose.Algorithm `json:"id_token_signing_alg_values_supported"`
	PushEndpoint          string           `json:"pushed_authorization_request_endpoint"`
	// RequirePush only counts if it is true, and not "true".
	RequirePush any `json:"require_pushed_authorization_requests"`
}

func (d *document) endpoints() oauth.Endpoints {
	return oauth.Endpoints{
		AuthorizationURL: d.AuthorizationEndpoint, TokenURL: d.TokenEndpoint, UserInfoURL: d.UserInfoEndpoint,
		KeysURL: d.KeysURI, EndSessionURL: d.EndSessionEndpoint, PushedAuthorizationURL: d.PushEndpoint,
	}
}

// checkIssuer makes sure that the document is that of the issuer it was asked
// for (RFC 8414 §3.3), so that nobody can pass for another provider, or tenant of
// a provider, with a document of his own.
func (c *ProviderConfig) checkIssuer(issuer string) error {
	if issuer == "" {
		return errors.New("the discovery document has no issuer; set the URLs of the endpoints instead of DiscoveryURL")
	}
	if c.Issuer != "" {
		if issuer != c.Issuer {
			return fmt.Errorf("the discovery document is that of the issuer %q and not of %q", issuer, c.Issuer)
		}
		return nil
	}
	expected, err := issuersOf(c.DiscoveryURL)
	if err != nil {
		return err
	}
	if len(expected) == 0 {
		return errors.New("the issuer cannot be checked, since DiscoveryURL is not a well-known URL; set Issuer to what the provider documents")
	}
	if !slices.Contains(expected, strings.TrimSuffix(issuer, "/")) {
		return fmt.Errorf("the discovery document is that of the issuer %q, which does not belong to DiscoveryURL; if the provider documents this issuer, set Issuer to it", issuer)
	}
	return nil
}

// issuersOf returns the issuers that have a well-known URL, without a slash at
// the end. OpenID Connect Discovery appends the well-known path to the issuer,
// and RFC 8414 inserts it before the path of the issuer.
func issuersOf(discoveryURL string) ([]string, error) {
	u, err := netx.ParseURL(discoveryURL)
	if err != nil {
		return nil, err
	}
	var issuers []string
	for _, name := range []string{"openid-configuration", "oauth-authorization-server"} {
		wellKnown := "/.well-known/" + name
		if path, ok := strings.CutSuffix(u.Path, wellKnown); ok {
			issuers = append(issuers, u.Origin()+strings.TrimSuffix(path, "/"))
		}
		if path, ok := strings.CutPrefix(u.Path, wellKnown+"/"); ok {
			issuers = append(issuers, u.Origin()+strings.TrimSuffix("/"+path, "/"))
		}
	}
	return issuers, nil
}

// endpoints is what a provider knows once it is usable.
type endpoints struct {
	client oauth.Client
	issuer string
	// oidc is true if the provider signs ID tokens, which are then named by sub.
	oidc bool
	// idToken is nil if ID tokens cannot be verified.
	idToken *oauth.IDTokenRules
	// push says that authorization requests are pushed.
	push bool
}

// fixed returns the endpoints of the configuration alone.
func (p *provider) fixed() *endpoints {
	c := &p.cfg
	return &endpoints{
		client: oauth.Client{
			ID: c.ClientID, Secret: c.ClientSecret, RedirectURI: c.RedirectURI, Auth: c.Auth, Endpoints: c.Endpoints,
		},
		push: c.PushedAuthorization == betterauth.On,
	}
}

// discover loads the document unless that has happened. Requests do not wait
// for each other, so one that hangs delays nobody else. A failure is logged.
func (p *provider) discover(ctx context.Context) {
	if p.Available() {
		return
	}
	state, err := p.load(ctx)
	if err != nil {
		p.log.ErrorContext(ctx, "OAuth provider is not usable yet, its discovery failed", "error", err)
		return
	}
	p.state.CompareAndSwap(nil, state)
}

func (p *provider) load(ctx context.Context) (*endpoints, error) {
	c := &p.cfg
	state := p.fixed()
	doc, fetchErr := p.fetchDocument(ctx)
	if fetchErr != nil {
		if c.AuthorizationURL != "" && (c.TokenURL != "" || c.Exchange != nil) && !c.RequireVerifiedIDToken &&
			(!state.push || c.PushedAuthorizationURL != "") {
			p.log.ErrorContext(ctx, "discovery failed, only the configured endpoints are used", "error", fetchErr)
			return state, nil
		}
		return nil, fetchErr
	}
	if err := c.checkIssuer(doc.Issuer); err != nil {
		return nil, err
	}
	urls := c.Endpoints.Or(doc.endpoints())
	state.client.Endpoints, state.client.Issuer = urls, doc.Issuer
	state.issuer, state.oidc = doc.Issuer, len(doc.Algorithms) > 0
	if urls.KeysURL != "" {
		rules, err := p.idTokenRules(doc, urls.KeysURL)
		if err != nil {
			return nil, err
		}
		state.idToken = rules
	}
	if urls.AuthorizationURL == "" || urls.TokenURL == "" && c.Exchange == nil {
		return nil, errors.New("the document has no authorization or token endpoint")
	}
	if c.RequireVerifiedIDToken && state.idToken == nil {
		return nil, errors.New("the document has no keys, which verified ID tokens need")
	}
	if doc.RequirePush == true {
		if state.push = c.PushedAuthorization != betterauth.Off; !state.push {
			p.log.WarnContext(ctx, "the discovery document demands pushed authorization requests, but PushedAuthorization is off, so the provider will probably refuse sign-ins")
		}
	}
	if state.push && urls.PushedAuthorizationURL == "" {
		return nil, errors.New("authorization requests have to be pushed, but the document has no endpoint for that and PushedAuthorizationURL is not set")
	}
	return state, nil
}

func (p *provider) idTokenRules(doc *document, keysURL string) (*oauth.IDTokenRules, error) {
	base, err := netx.ParseURL(p.cfg.DiscoveryURL)
	if err != nil {
		return nil, err
	}
	keys, err := base.Resolve(keysURL)
	if err != nil {
		return nil, fmt.Errorf("invalid jwks_uri %q", keysURL)
	}
	opts := jose.RemoteOptions{Client: p.http}
	if keys.Origin() != "" && keys.Origin() == base.Origin() {
		// The set refuses redirects, so the headers stay on this origin.
		opts.Header = p.cfg.DiscoveryHeader
	}
	rules := &oauth.IDTokenRules{
		Keys: jose.NewRemoteKeySet(keys.String(), opts), Issuers: []string{doc.Issuer}, Audiences: []string{p.cfg.ClientID},
		Algorithms: doc.Algorithms,
	}
	return rules, nil
}

func (p *provider) fetchDocument(ctx context.Context) (*document, error) {
	c := &p.cfg
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.DiscoveryURL, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{}
	if p.http != nil {
		client = *p.http
	}
	if len(c.DiscoveryHeader) > 0 {
		for name, values := range c.DiscoveryHeader {
			req.Header[http.CanonicalHeaderKey(name)] = values
		}
		origin := req.URL.Scheme + "://" + req.URL.Host
		client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
			if to := next.URL.Scheme + "://" + next.URL.Host; to != origin {
				return fmt.Errorf("discovery was redirected to %s; with DiscoveryHeader only redirects within the origin are followed, so set DiscoveryURL to the final URL", to)
			}
			if len(via) > maxDiscoveryRedirects {
				return fmt.Errorf("discovery was redirected more than %d times; set DiscoveryURL to the final URL", maxDiscoveryRedirects)
			}
			return nil
		}
	}
	doc := &document{}
	if err := (oauth.Fetcher{Client: &client, FollowRedirects: true}).JSON(req, doc); err != nil {
		return nil, err
	}
	if doc.Issuer != "" {
		if _, err := netx.ParseURL(doc.Issuer); err != nil {
			return nil, fmt.Errorf("the issuer %q of the discovery document is not a URL", doc.Issuer)
		}
	}
	return doc, nil
}
