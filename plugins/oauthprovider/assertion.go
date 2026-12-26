package oauthprovider

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// assertionAlgorithms are those of private_key_jwt.
var assertionAlgorithms = []jose.Algorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
}

// assertionCheck is a JWT a client authenticates with (RFC 7523).
type assertionCheck struct {
	token, kind string
	clientID    string // of the request, if it names one
	endpoint    string // its URL
	// endpointOnly refuses assertions made for the issuer, so that one that was
	// meant for the token endpoint cannot change the credentials of the client.
	endpointOnly bool
	// accept may refuse the client before the assertion is spent.
	accept func(c *Client) error
}

func assertionFailed(description string) error {
	return challenged(Error(http.StatusUnauthorized, codeInvalidClient, description), basicChallenge)
}

// assertionAudiences are the aud claims that an assertion for an endpoint may have. An
// assertion that names the issuer alone cannot be used by one server at another (RFC
// 10070 §4).
func (p *Plugin) assertionAudiences(r *betterauth.Request, endpoint string) []string {
	issuer := p.issuer(r)
	if !p.config.Assertions.AcceptEndpoint {
		return []string{issuer}
	}
	accepted := []string{endpoint, issuer}
	if endpoint == endpointURL(r, pathPush) {
		accepted = append(accepted, endpointURL(r, pathToken)) // RFC 9126 §2
	}
	return unique(accepted)
}

// checkAudience returns what is wrong with an aud claim, or "".
func (p *Plugin) checkAudience(aud any, accepted []string, sole bool) string {
	is := func(s string) bool { return s != "" && slices.Contains(accepted, s) }
	list := audienceOf(aud)
	if sole {
		if len(list) > 0 && !slices.ContainsFunc(list, func(s string) bool { return !is(s) }) {
			return ""
		}
	} else if slices.ContainsFunc(list, is) {
		return ""
	}
	if !p.config.Assertions.AcceptEndpoint && len(accepted) == 1 && sole {
		return "client assertion aud must be the issuer " + accepted[0]
	}
	return "client assertion aud is not an accepted audience"
}

// verifyAssertion returns the client that has signed the assertion, as it was
// when the signature was checked.
func (p *Plugin) verifyAssertion(ctx context.Context, r *betterauth.Request, c assertionCheck) (*Client, error) {
	arrived := p.keys.next()
	if c.kind != oauth.ClientAssertionType {
		return nil, badRequest(codeInvalidClient, "unsupported client_assertion_type")
	}
	header, err := jose.ParseHeader(c.token)
	if err != nil {
		return nil, badRequest(codeInvalidClient, "malformed client assertion: invalid JWT header")
	}
	if !slices.Contains(assertionAlgorithms, header.Algorithm) {
		alg := string(header.Algorithm)
		if alg == "" {
			alg = "undefined"
		}
		return nil, badRequest(codeInvalidClient, "unsupported assertion signing algorithm: "+alg)
	}
	unverified, err := jose.DecodeUnverified[map[string]any](c.token)
	if err != nil {
		return nil, badRequest(codeInvalidClient, "malformed client assertion: invalid JWT payload")
	}
	clientID, _ := unverified.Claims["sub"].(string)
	if clientID == "" {
		clientID, _ = unverified.Claims["iss"].(string)
	}
	if clientID == "" {
		return nil, badRequest(codeInvalidClient, "client assertion must contain sub or iss claim identifying the client")
	}
	if c.clientID != "" && c.clientID != clientID {
		return nil, badRequest(codeInvalidClient, "client_id does not match assertion sub/iss")
	}

	client, err := p.Client(ctx, clientID)
	switch {
	case err != nil:
		return nil, err
	case client == nil:
		return nil, badRequest(codeInvalidClient, "client not found")
	case is(client.Disabled):
		return nil, badRequest(codeInvalidClient, "client is disabled")
	case text(client.AuthMethod) != authPrivateKeyJWT:
		return nil, badRequest(codeInvalidClient, "client is not registered for private_key_jwt authentication")
	}
	if c.accept != nil {
		if err := c.accept(client); err != nil {
			return nil, err
		}
	}

	keys, err := p.clientKeys(ctx, r, client)
	if err != nil {
		return nil, err
	}
	audiences, sole := []string{c.endpoint}, false
	if !c.endpointOnly {
		audiences, sole = p.assertionAudiences(r, c.endpoint), !p.config.Assertions.AcceptEndpoint
	}
	want := jose.Expect{
		Algorithms: assertionAlgorithms, Issuers: []string{clientID}, Subject: clientID, Audiences: audiences,
		Leeway: p.config.Assertions.Leeway,
	}
	verified, err := jose.Verify[map[string]any](ctx, c.token, keys, want)
	if errors.Is(err, jose.ErrNoKey) && text(client.KeysURI) != "" {
		// The client may have published a new key.
		if keys = p.refreshClientKeys(ctx, client, arrived, keys); keys != nil {
			verified, err = jose.Verify[map[string]any](ctx, c.token, keys, want)
		}
	}
	if wrong, ok := errors.AsType[*jose.ClaimError](err); ok && wrong.Claim == "aud" {
		return nil, assertionFailed(cmp.Or(p.checkAudience(unverified.Claims["aud"], audiences, sole), "client assertion aud is not an accepted audience"))
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		return nil, assertionFailed("client assertion signature verification failed")
	}
	if problem := p.checkAudience(verified.Claims["aud"], audiences, sole); problem != "" {
		return nil, assertionFailed(problem)
	}
	return client, p.consumeAssertion(ctx, authPrivateKeyJWT+":"+clientID, verified.Claims)
}

// audienceOf returns the values of an aud claim. One that is no string becomes "", which
// is no audience.
func audienceOf(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []string:
		return v
	case []any:
		var out []string
		for _, v := range v {
			s, _ := v.(string)
			out = append(out, s)
		}
		return out
	}
	return nil
}

// ConsumeAssertion checks the claims of a client assertion whose signature has
// been verified: it has to be made for the audiences, which are Assertion.Audiences and
// nobody else unless Config.Assertions.AcceptEndpoint is set, expire soon, and be used
// for the first time (RFC 7523 §3). The namespace separates the ids of assertions, such
// as "method:clientID".
func (p *Plugin) ConsumeAssertion(ctx context.Context, namespace string, claims map[string]any, audiences ...string) error {
	if problem := p.checkAudience(claims["aud"], audiences, !p.config.Assertions.AcceptEndpoint); problem != "" {
		return badRequest(codeInvalidClient, problem)
	}
	return p.consumeAssertion(ctx, namespace, claims)
}

func (p *Plugin) consumeAssertion(ctx context.Context, namespace string, claims map[string]any) error {
	lifetime, tolerance := p.config.Assertions.MaxLifetime.Seconds(), p.config.Assertions.Leeway.Seconds()
	now := float64(time.Now().Unix())
	exp, ok := claims["exp"].(float64)
	switch {
	case !ok:
		return badRequest(codeInvalidClient, "client assertion must include exp claim")
	case exp <= now-tolerance:
		return badRequest(codeInvalidClient, "client assertion has expired")
	case exp-now > lifetime+tolerance:
		return badRequest(codeInvalidClient, fmt.Sprintf("client assertion exp is too far in the future (max %gs)", lifetime))
	}
	if iat, ok := claims["iat"].(float64); ok && now-iat > lifetime+tolerance {
		return badRequest(codeInvalidClient, fmt.Sprintf("client assertion iat is too far in the past (max %gs)", lifetime))
	}
	id, _ := claims["jti"].(string)
	if id == "" {
		return badRequest(codeInvalidClient, "client assertion must include jti claim")
	}

	conn := p.Auth().DB()
	digest := sha256.Sum256([]byte(namespace + ":" + id))
	rowID, err := conn.DeterministicID[usedAssertion](digest[:24])
	if err != nil {
		return err
	}
	p.pruneAssertions(ctx)
	err = conn.InsertWithID(ctx, &usedAssertion{ID: rowID, ExpiresAt: time.UnixMilli(int64((exp + tolerance) * 1000)).UTC()})
	if errors.Is(err, db.ErrUnique) {
		return badRequest(codeInvalidClient, "client assertion jti has already been used")
	}
	return err
}

const pruneInterval = 10 * time.Minute

// pruneAssertions removes rows of assertions that have expired and are refused
// for that reason.
func (p *Plugin) pruneAssertions(ctx context.Context) {
	now := time.Now()
	next := p.pruneAt.Load()
	if now.UnixNano() < next || !p.pruneAt.CompareAndSwap(next, now.Add(pruneInterval).UnixNano()) {
		return
	}
	p.Auth().Background(ctx, "remove expired client assertions", func(ctx context.Context) error {
		_, err := p.Auth().DB().Delete[usedAssertion](ctx, db.Lt("expiresAt", now.Add(-time.Minute)))
		return err
	})
}

// clientKeys returns the keys of a client for its assertions.
func (p *Plugin) clientKeys(ctx context.Context, r *betterauth.Request, c *Client) (*jose.KeySet, error) {
	if inline := text(c.Keys); inline != "" {
		set := &jose.KeySet{}
		if err := jsonx.Unmarshal([]byte(inline), set); err != nil {
			return nil, fmt.Errorf("oauthprovider: stored keys of client %s: %w", c.ClientID, err)
		}
		return set, nil
	}
	if text(c.KeysURI) == "" {
		return nil, badRequest(codeInvalidClient, "client has no JWKS configured")
	}
	d := p.discovery(text(c.DiscoveryID))
	if text(c.DiscoveryID) != "" && (d == nil || d.Transport == nil) {
		return nil, badRequest(codeInvalidClient, "client discovery does not provide a metadata resource transport")
	}
	if problem := p.checkKeysURI(ctx, r, *c.KeysURI, c.ClientID, d); problem != "" {
		if problem == keysURINotTrusted {
			problem = "client jwks_uri is not trusted"
		}
		return nil, badRequest(codeInvalidClient, problem)
	}
	set, stale, err := p.keys.get(ctx, p.keyRequest(c, d))
	if err != nil {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		return nil, badRequest(codeInvalidClient, "failed to fetch client JWKS").Because(err)
	}
	if stale != "" {
		p.Auth().Logger().WarnContext(ctx, "verifying an OAuth client with cached keys because they could not be refreshed", "client", c.ClientID, "jwks_uri", *c.KeysURI, "error", stale)
	}
	return set, nil
}

func (p *Plugin) refreshClientKeys(ctx context.Context, c *Client, arrived int, known *jose.KeySet) *jose.KeySet {
	d := p.discovery(text(c.DiscoveryID))
	if text(c.DiscoveryID) != "" && (d == nil || d.Transport == nil) {
		return nil
	}
	return p.keys.refresh(ctx, p.keyRequest(c, d), arrived, known)
}

func (p *Plugin) keyRequest(c *Client, d *ClientDiscovery) keyRequest {
	req := keyRequest{uri: *c.KeysURI, owner: "managed", staleIfError: d.staleIfError()}
	if d != nil {
		req.owner, req.client = d.ID, &http.Client{Transport: d.Transport}
	} else {
		own := *p.Auth().HTTPClient()
		req.client = &own
	}
	return req
}

const keysURINotTrusted = "jwks_uri must belong to a trusted origin or the Client ID Metadata Document origin"

// checkKeysURI returns why the server must not fetch keys from a URL that a
// client has chosen, or "".
func (p *Plugin) checkKeysURI(ctx context.Context, r *betterauth.Request, uri, clientID string, d *ClientDiscovery) string {
	u, err := netx.ParseURL(uri)
	switch {
	case err != nil:
		return "jwks_uri must be a valid URL"
	case u.Scheme != "https":
		return "jwks_uri must use HTTPS"
	case u.Username != "" || u.Password != "":
		return "jwks_uri must not contain credentials"
	case strings.Contains(uri, "#"):
		return "jwks_uri must not include a fragment component"
	case !netx.IsPublicHost(u.Hostname):
		return "jwks_uri must not point to a private or reserved address"
	case r != nil && r.TrustsTarget(u.String()):
		return ""
	}
	if d == nil {
		return keysURINotTrusted
	}
	// The discovery has verified the URL that is the client's id.
	if id, err := netx.ParseURL(clientID); err == nil && (id.Scheme == "https" || id.Scheme == "http") && id.Origin() == u.Origin() {
		return ""
	}
	if d.AllowKeysURI != nil {
		ok, err := d.AllowKeysURI(ctx, ClientKeysURI{ClientID: clientID, URI: uri})
		if err != nil {
			p.Auth().Logger().ErrorContext(ctx, "an OAuth client discovery could not check a jwks_uri", "discovery", d.ID, "error", err)
		} else if ok {
			return ""
		}
	}
	return keysURINotTrusted
}
