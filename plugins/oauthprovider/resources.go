package oauthprovider

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

// signingAlgorithms are those the jwt plugin can sign with.
var signingAlgorithms = []jose.Algorithm{jose.EdDSA, jose.ES256, jose.ES512, jose.PS256, jose.RS256}

// maxAudiences bounds the lookups that a token with a long aud claim causes.
const maxAudiences = 64

// resourceStore looks up resources, creates the configured ones and caches those
// the application allows to be cached.
type resourceStore struct {
	p *Plugin

	seedDone atomic.Bool
	seedMu   sync.Mutex
	seeded   map[string]bool // by identifier

	mu      sync.RWMutex
	cached  map[string]*Resource
	changes int // calls of forget
}

// get returns a resource, or nil.
func (s *resourceStore) get(ctx context.Context, identifier string) (*Resource, error) {
	if err := s.seed(ctx); err != nil {
		return nil, err
	}
	cache, changes := slices.Contains(s.p.config.CachedResources, identifier), 0
	if cache {
		s.mu.RLock()
		var res *Resource
		res, changes = s.cached[identifier], s.changes
		s.mu.RUnlock()
		if res != nil {
			c := *res
			return &c, nil
		}
	}
	res, err := s.p.Auth().DB().First[Resource](ctx, db.Eq("identifier", identifier))
	if errors.Is(err, db.ErrNotFound) || err == nil && res.Identifier != identifier { // some databases ignore case
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if cache {
		c := *res
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.changes != changes {
			return res, nil // it may have been read before the change
		}
		if s.cached == nil {
			s.cached = map[string]*Resource{}
		}
		s.cached[identifier] = &c
	}
	return res, nil
}

func (s *resourceStore) forget(identifier string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.cached, identifier)
	s.changes++
}

// seed creates the configured resources. It runs at startup and, if that failed
// because the tables did not exist yet, again before the first lookup. Concurrent
// requests do not wait for each other, since the first one may be stuck.
func (s *resourceStore) seed(ctx context.Context) error {
	configured := s.p.config.Resources
	if len(configured) == 0 || s.seedDone.Load() {
		return nil
	}
	for i := range configured {
		c := configured[i]
		if s.isSeeded(c.Identifier) {
			continue
		}
		problem, err := s.p.checkIdentifier(ctx, c.Identifier)
		if err != nil {
			return err
		}
		if problem == "" && !c.AccessTokenFormat.valid() {
			// The default could give a token that an API can read to one that must not.
			problem = "unsupported AccessTokenFormat " + strconv.Quote(string(c.AccessTokenFormat))
		}
		if problem != "" {
			s.p.Auth().Logger().WarnContext(ctx, "a configured OAuth resource is left out", "resource", c.Identifier, "problem", problem)
		} else if err := s.seedOne(ctx, &c); err != nil {
			return err
		}
		s.seedMu.Lock()
		if s.seeded == nil {
			s.seeded = map[string]bool{}
		}
		s.seeded[c.Identifier] = true
		s.seedMu.Unlock()
	}
	s.seedDone.Store(true)
	return nil
}

func (s *resourceStore) isSeeded(identifier string) bool {
	s.seedMu.Lock()
	defer s.seedMu.Unlock()
	return s.seeded[identifier]
}

func (s *resourceStore) seedOne(ctx context.Context, c *ResourceConfig) error {
	if c.Algorithm != "" && !slices.Contains(signingAlgorithms, c.Algorithm) {
		s.p.Auth().Logger().WarnContext(ctx, "an OAuth resource asks for an algorithm that is not supported and gets the default", "resource", c.Identifier, "algorithm", c.Algorithm)
		c.Algorithm = ""
	}
	conn, same := s.p.Auth().DB(), db.Eq("identifier", c.Identifier)
	_, err := conn.First[Resource](ctx, same)
	if errors.Is(err, db.ErrNotFound) {
		row := c.row()
		if err = conn.Insert(ctx, row); err == nil {
			return nil
		}
		if !errors.Is(err, db.ErrUnique) {
			return err
		}
		err = nil // another process was faster
	}
	// If another request has finished in the meantime, the row may have been
	// edited since then.
	if err != nil || s.p.config.Seed == SeedMissing || s.isSeeded(c.Identifier) {
		return err
	}
	_, err = conn.UpdateAll[Resource](ctx, c.patch(s.p.config.Seed), same)
	s.forget(c.Identifier)
	return err
}

func (c *ResourceConfig) row() *Resource {
	t := time.Now()
	name := c.Name
	if name == "" {
		name = c.Identifier
	}
	version := int64(1)
	return &Resource{
		Identifier: c.Identifier, Name: name,
		AccessTokenExpiresIn: ptr(int64(c.AccessTokenExpiresIn / time.Second)), RefreshTokenExpiresIn: ptr(int64(c.RefreshTokenExpiresIn / time.Second)),
		Algorithm: ptr(c.Algorithm), KeyID: ptr(c.KeyID), AccessTokenFormat: ptr(c.AccessTokenFormat),
		AllowedScopes: unlimited(c.AllowedScopes), Claims: c.Claims,
		DPoPRequired: &c.DPoPRequired, Disabled: &c.Disabled, PolicyVersion: &version, Metadata: c.Metadata,
		CreatedAt: &t, UpdatedAt: &t,
	}
}

func (c *ResourceConfig) patch(mode SeedMode) db.Patch {
	row := c.row()
	set := db.Patch{
		"name": row.Name, "accessTokenTtl": row.AccessTokenExpiresIn, "refreshTokenTtl": row.RefreshTokenExpiresIn,
		"signingAlgorithm": row.Algorithm, "signingKeyId": row.KeyID, "accessTokenFormat": row.AccessTokenFormat,
		"allowedScopes": []string(row.AllowedScopes),
		"customClaims":  nullableObject(row.Claims), "dpopBoundAccessTokensRequired": c.DPoPRequired, "disabled": c.Disabled,
		"policyVersion": int64(1), "metadata": nullableObject(row.Metadata), "updatedAt": *row.UpdatedAt,
	}
	if mode == SeedOverwrite {
		return set
	}
	for name, given := range map[string]bool{
		"name": c.Name != "", "accessTokenTtl": c.AccessTokenExpiresIn != 0, "refreshTokenTtl": c.RefreshTokenExpiresIn != 0,
		"signingAlgorithm": c.Algorithm != "", "signingKeyId": c.KeyID != "", "accessTokenFormat": c.AccessTokenFormat != "", "allowedScopes": c.AllowedScopes != nil,
		"customClaims": c.Claims != nil, "dpopBoundAccessTokensRequired": c.DPoPRequired, "disabled": c.Disabled,
		"metadata": c.Metadata != nil, "policyVersion": false,
	} {
		if !given {
			delete(set, name)
		}
	}
	return set
}

// unlimited is how a missing limit of scopes is stored. Older versions have NULL, and
// the clients of the API get null for both.
func unlimited(scopes []string) []string {
	if scopes == nil {
		return []string{}
	}
	return scopes
}

// nullable turns a nil list into NULL for a patch.
func nullable(s Strings) any {
	if s == nil {
		return nil
	}
	return []string(s)
}

func nullableObject(o Object) any {
	if o == nil {
		return nil
	}
	return map[string]any(o)
}

// checkIdentifier returns what is wrong with a resource identifier, or "".
func (p *Plugin) checkIdentifier(ctx context.Context, identifier string) (problem string, err error) {
	if check := p.config.CheckResource; check != nil {
		ok, err := check(ctx, identifier)
		if err != nil || ok {
			return "", err
		}
		return "resource identifier " + identifier + " failed validation", nil
	}
	if err := ResourceURI(identifier).Validate(); err != nil {
		return "resource identifier " + identifier + " is invalid: " + err.Error(), nil
	}
	return "", nil
}

// policy is what the requested resources demand of a token.
type policy struct {
	audience                        []string // empty without a resource parameter
	accessTokenTTL, refreshTokenTTL time.Duration
	hasRefreshTTL, hasAccessTTL     bool
	algorithm                       jose.Algorithm
	keyID                           string
	claims                          map[string]any
	dpopRequired                    bool
	format                          TokenFormat
	scopes                          []string
}

// policy checks that the client may get tokens with the scopes for the
// resources, and combines the policies of all of them: the shortest lifetime,
// the scopes that every resource allows. Errors are answers for the client.
func (p *Plugin) policy(ctx context.Context, r *betterauth.Request, clientID string, resources, scopes []string) (*policy, error) {
	out := &policy{claims: map[string]any{}, format: FormatOpaque, scopes: slices.Clone(scopes)}
	resources = unique(resources)
	if len(resources) == 0 {
		return out, nil
	}
	userInfo := p.userInfoURL(r)
	var rows []*Resource
	for _, identifier := range resources {
		// The UserInfo endpoint is an audience that needs no configuration.
		if identifier == userInfo {
			continue
		}
		row, err := p.resources.get(ctx, identifier)
		if err != nil {
			return nil, err
		}
		if row == nil {
			return nil, badRequest(codeInvalidTarget, "requested resource "+identifier+" is not configured")
		}
		if is(row.Disabled) {
			return nil, badRequest(codeInvalidTarget, "requested resource "+identifier+" is disabled")
		}
		rows = append(rows, row)
	}
	if !p.config.AnyClientResource && len(rows) > 0 {
		if err := p.requireLinks(ctx, clientID, rows); err != nil {
			return nil, err
		}
	}
	if !p.config.OpaqueTokens {
		var err error
		if out.format, err = p.formatFor(rows); err != nil {
			return nil, err
		}
	}
	for _, row := range rows {
		if len(row.AllowedScopes) > 0 {
			out.scopes = slices.DeleteFunc(out.scopes, func(s string) bool { return !slices.Contains(row.AllowedScopes, s) })
			if len(out.scopes) == 0 {
				return nil, badRequest(codeInvalidScope, "none of the requested scopes are allowed for resource "+row.Identifier)
			}
		}
		if row.AccessTokenExpiresIn != nil {
			if ttl := time.Duration(*row.AccessTokenExpiresIn) * time.Second; !out.hasAccessTTL || ttl < out.accessTokenTTL {
				out.accessTokenTTL, out.hasAccessTTL = ttl, true
			}
		}
		if row.RefreshTokenExpiresIn != nil {
			if ttl := time.Duration(*row.RefreshTokenExpiresIn) * time.Second; !out.hasRefreshTTL || ttl < out.refreshTokenTTL {
				out.refreshTokenTTL, out.hasRefreshTTL = ttl, true
			}
		}
		// One signature has one algorithm and one key.
		if alg := text(row.Algorithm); alg != "" {
			if out.algorithm != "" && out.algorithm != alg {
				return nil, badRequest(codeInvalidRequest, "multi-resource request has conflicting signingAlgorithm pins; a single JWS signature cannot satisfy multiple algorithms")
			}
			out.algorithm = alg
		}
		if id := text(row.KeyID); id != "" {
			if out.keyID != "" && out.keyID != id {
				return nil, badRequest(codeInvalidRequest, "multi-resource request has conflicting signingKeyId pins; a single JWS signature cannot satisfy multiple key ids")
			}
			out.keyID = id
		}
		maps.Copy(out.claims, row.Claims)
		out.dpopRequired = out.dpopRequired || is(row.DPoPRequired)
	}
	out.audience = resources
	if slices.Contains(scopes, scopeOpenID) {
		out.audience = unique(append(slices.Clip(resources), userInfo))
	}
	return out, nil
}

// formatFor returns the format of an access token for all of the resources. One token
// cannot have two.
func (p *Plugin) formatFor(rows []*Resource) (TokenFormat, error) {
	format := TokenFormat("")
	for _, row := range rows {
		f := cmp.Or(text(row.AccessTokenFormat), p.config.AccessTokenFormat)
		if format != "" && f != format {
			return "", badRequest(codeInvalidTarget, "requested resources need different access token formats; request them separately")
		}
		format = f
	}
	return cmp.Or(format, p.config.AccessTokenFormat), nil
}

func (p *Plugin) requireLinks(ctx context.Context, clientID string, rows []*Resource) error {
	links, err := p.Auth().DB().Find[ClientResource](ctx, db.Eq("clientId", clientID), db.NoLimit())
	if err != nil {
		return err
	}
	var missing []string
	for _, row := range rows {
		if !slices.ContainsFunc(links, func(l ClientResource) bool { return l.ResourceID == row.Identifier }) {
			missing = append(missing, row.Identifier)
		}
	}
	if len(missing) > 0 {
		return badRequest(codeInvalidTarget, "client "+clientID+" is not linked to resource(s) "+strings.Join(missing, ", "))
	}
	return nil
}

// linkedToAny reports whether the client serves one of the resources.
func (p *Plugin) linkedToAny(ctx context.Context, clientID string, resources []string) (bool, error) {
	if len(resources) == 0 {
		return false, nil
	}
	links, err := p.Auth().DB().Find[ClientResource](ctx, db.Eq("clientId", clientID), db.In("resourceId", resources), db.Limit(1))
	return len(links) > 0, err
}

// audienceExists reports whether all audiences of a token still exist. Disabled
// resources count: only deleting one invalidates its tokens.
func (p *Plugin) audienceExists(ctx context.Context, audience []string, userInfo string) (bool, error) {
	if len(audience) > maxAudiences {
		return false, nil
	}
	for _, identifier := range unique(audience) {
		if identifier == userInfo {
			continue
		}
		if row, err := p.resources.get(ctx, identifier); row == nil || err != nil {
			return false, err
		}
	}
	return true, nil
}

// resourceClaims merges the claims of resources a token was issued for. Those
// that are disabled now still count.
func (p *Plugin) resourceClaims(ctx context.Context, resources []string) (map[string]any, error) {
	claims := map[string]any{}
	if len(resources) == 0 {
		return claims, nil
	}
	rows, err := p.Auth().DB().Find[Resource](ctx, db.In("identifier", resources), db.NoLimit())
	if err != nil {
		return nil, err
	}
	for _, identifier := range resources { // a later one wins, as in policy
		if i := slices.IndexFunc(rows, func(r Resource) bool { return r.Identifier == identifier }); i >= 0 {
			maps.Copy(claims, rows[i].Claims)
		}
	}
	return claims, nil
}

func (p *Plugin) authorizeResource(ctx context.Context, r *betterauth.Request, s *betterauth.SessionUser, action Action, identifier string) error {
	switch {
	case s == nil:
		return bare(http.StatusUnauthorized)
	case r.Trusted():
		return bare(http.StatusBadRequest)
	case p.config.AuthorizeResource == nil:
		return nil
	}
	ok, err := p.config.AuthorizeResource(ctx, ResourceAction{User: &s.User, Session: &s.Session, Action: action, Identifier: identifier})
	if err == nil && !ok {
		err = bare(http.StatusUnauthorized)
	}
	return err
}
