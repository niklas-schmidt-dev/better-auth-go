package genericoauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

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
}

func (d *document) endpoints() oauth.Endpoints {
	return oauth.Endpoints{
		AuthorizationURL: d.AuthorizationEndpoint, TokenURL: d.TokenEndpoint, UserInfoURL: d.UserInfoEndpoint,
		KeysURL: d.KeysURI, EndSessionURL: d.EndSessionEndpoint,
	}
}

// endpoints is what a provider knows once it is usable.
type endpoints struct {
	client oauth.Client
	issuer string
	// oidc is true if the provider signs ID tokens, which are then named by sub.
	oidc bool
	// idToken is nil if ID tokens cannot be verified.
	idToken *oauth.IDTokenRules
}

// fixed returns the endpoints of the configuration alone.
func (p *provider) fixed() *endpoints {
	c := &p.cfg
	return &endpoints{
		client: oauth.Client{
			ID: c.ClientID, Secret: c.ClientSecret, RedirectURI: c.RedirectURI, Auth: c.Auth, Endpoints: c.Endpoints,
		},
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
		if c.AuthorizationURL != "" && (c.TokenURL != "" || c.Exchange != nil) && !c.RequireVerifiedIDToken {
			p.log.ErrorContext(ctx, "discovery failed, only the configured endpoints are used", "error", fetchErr)
			return state, nil
		}
		return nil, fetchErr
	}
	urls := c.Endpoints.Or(doc.endpoints())
	state.client.Endpoints = urls
	state.issuer, state.oidc = doc.Issuer, len(doc.Algorithms) > 0
	if urls.KeysURL != "" && doc.Issuer != "" {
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
		return nil, errors.New("the document has no issuer or no keys, which verified ID tokens need")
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
