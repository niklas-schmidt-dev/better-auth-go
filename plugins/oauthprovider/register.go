package oauthprovider

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// source is how a client comes to the server. It decides what the client may
// choose itself.
type source uint8

const (
	managed    source = iota // created by a user or an administrator
	dynamic                  // POST /oauth2/register
	discovered               // see ClientDiscovery
)

var registerErrors = fieldCodes{other: codeInvalidMetadata, fields: map[string]fieldCode{
	"redirect_uris":             {any: codeInvalidRedirectURI},
	"post_logout_redirect_uris": {any: codeInvalidRedirectURI},
	"software_statement":        {any: "invalid_software_statement"},
	"resources":                 {any: codeInvalidTarget},
}}

// register is dynamic client registration.
func (p *Plugin) register(ctx context.Context, r *betterauth.Request, in *RegisterInput) (ClientInfo, error) {
	c := &p.config.Registration
	if !c.Enabled {
		return ClientInfo{}, Error(http.StatusForbidden, codeAccessDenied, "Client registration is disabled")
	}
	// First, since the bearer plugin turns some Authorization headers into a
	// session.
	s, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return ClientInfo{}, err
	}
	var grant *InitialGrant
	if s == nil {
		if grant, err = p.initialGrant(ctx, r, in); err != nil {
			return ClientInfo{}, err
		}
		if grant == nil && !c.Anonymous {
			return ClientInfo{}, challenged(Error(http.StatusUnauthorized, "", "Authentication required for client registration"), oauth.SchemeBearer)
		}
	}

	spec := &clientSpec{ClientMetadata: in.ClientMetadata, ClientAuthMetadata: in.ClientAuthMetadata, subjectType: in.SubjectType}
	if spec.GrantTypes != nil {
		// Clients send the same list to every server, so grants this one does not
		// have are left out (RFC 7591 §3.2.1).
		if spec.GrantTypes, err = p.commonGrants(in.GrantTypes); err != nil {
			return ClientInfo{}, err
		}
		if slices.Contains(in.GrantTypes, oauth.GrantAuthorizationCode) && !slices.Contains(spec.GrantTypes, oauth.GrantAuthorizationCode) {
			spec.ResponseTypes = nil
		}
	}
	if s == nil && grant == nil && slices.Contains(spec.GrantTypes, oauth.GrantClientCredentials) {
		return ClientInfo{}, badRequest(codeInvalidMetadata, "client_credentials grant requires authenticated registration")
	}
	n := newClient{source: dynamic, spec: spec, resources: Resources(in.Resources).list()}
	if s != nil {
		if err := p.authorizeClient(ctx, r, s, ActionCreate, ""); err != nil {
			return ClientInfo{}, err
		}
		if err := p.setOwner(ctx, &n, s); err != nil {
			return ClientInfo{}, err
		}
	} else if grant != nil {
		n.referenceID = grant.ReferenceID
	}
	return p.create(ctx, r, n)
}

// initialGrant checks an initial access token. Without one it returns nil.
func (p *Plugin) initialGrant(ctx context.Context, r *betterauth.Request, in *RegisterInput) (*InitialGrant, error) {
	refuse := func(status int, code, description string) error {
		return challenged(Error(status, code, description), `Bearer error="`+code+`"`)
	}
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) == 0 || !strings.EqualFold(fields[0], oauth.SchemeBearer) {
		return nil, nil
	}
	if len(fields) != 2 {
		return nil, refuse(http.StatusBadRequest, codeInvalidRequest, "Malformed initial access token Authorization header")
	}
	invalid := refuse(http.StatusUnauthorized, codeInvalidToken, "Invalid initial access token")
	verify := p.config.Registration.VerifyToken
	if verify == nil {
		return nil, invalid // rather than to go on as if there were no token
	}
	grant, err := verify(ctx, InitialToken{Token: fields[1], Metadata: in})
	if err != nil {
		if isAnswer(err) {
			return nil, err
		}
		p.Auth().Logger().ErrorContext(ctx, "VerifyToken failed", "error", err)
		return nil, Error(http.StatusInternalServerError, codeServerError, "Initial access token validation failed")
	}
	if grant == nil {
		return nil, invalid
	}
	return grant, grant.pending()
}

func (p *Plugin) setOwner(ctx context.Context, n *newClient, s *betterauth.SessionUser) error {
	if p.config.ClientOwner != nil {
		var err error
		if n.referenceID, err = p.config.ClientOwner(ctx, s); n.referenceID != "" || err != nil {
			return err
		}
	}
	n.userID = s.User.ID
	return nil
}

// commonGrants returns the grant types this server supports, at least one.
func (p *Plugin) commonGrants(requested []string) ([]string, error) {
	supported := p.grantTypes()
	common := slices.DeleteFunc(slices.Clone(requested), func(g string) bool { return !slices.Contains(supported, g) })
	if len(common) == 0 {
		return nil, badRequest(codeInvalidMetadata, "no mutually supported grant_type among "+strings.Join(requested, ", "))
	}
	return common, nil
}

// newClient is a client to be stored.
type newClient struct {
	source        source
	spec          *clientSpec
	userID        string
	referenceID   string
	machineScopes []string
	resources     []string // requested ones
	clientID      string   // chosen by the discovery
	discovery     *ClientDiscovery
	existing      *Client // to be updated from its document
}

// create stores a client and returns it with its new secret.
func (p *Plugin) create(ctx context.Context, r *betterauth.Request, n newClient) (ClientInfo, error) {
	stored, err := p.persist(ctx, r, &n)
	if err != nil {
		return ClientInfo{}, err
	}
	i := stored.client.info()
	if n.source == managed && n.machineScopes != nil {
		i = stored.client.adminInfo()
	}
	if stored.secret != "" {
		i.Secret = p.config.Prefix.ClientSecret + stored.secret
		if d := p.config.Registration.SecretExpiresIn; d > 0 && n.source == dynamic {
			i.SecretExpiresAt = ptr(stored.client.CreatedAt.Add(d).Unix())
		}
	}
	i.Resources = stored.resources
	r.SetStatus(http.StatusCreated)
	return i, nil
}

type storedClient struct {
	client    *Client
	secret    string // plain
	resources []string
	created   bool
}

func (p *Plugin) persist(ctx context.Context, r *betterauth.Request, n *newClient) (*storedClient, error) {
	s, reg := n.spec, &p.config.Registration
	if n.source == dynamic && text(s.Scope) == "" {
		scopes := reg.Scopes
		if scopes == nil {
			scopes = p.config.Scopes
		}
		joined := strings.Join(scopes, " ")
		s.Scope = &joined
	}
	if err := s.complete(p.defaultApplicationType(n.source, s)); err != nil {
		return nil, err
	}
	if err := p.checkClient(ctx, r, s, n.source, n.discovery); err != nil {
		return nil, err
	}
	out := &storedClient{}
	row, err := p.row(ctx, n, out)
	if err != nil {
		return nil, err
	}
	if n.source == dynamic {
		allowed := slices.Concat(reg.Resources, reg.AdditionalResources)
		for _, id := range n.resources {
			if !slices.Contains(allowed, id) {
				return nil, badRequest(codeInvalidTarget, "requested resource "+id+" is not allowed for client registration")
			}
		}
	}
	for _, id := range unique(slices.Concat(reg.Resources, n.resources)) {
		res, err := p.resources.get(ctx, id)
		switch {
		case err != nil:
			return nil, err
		case res == nil:
			return nil, badRequest(codeInvalidTarget, "requested resource "+id+" does not exist")
		case is(res.Disabled):
			return nil, badRequest(codeInvalidTarget, "requested resource "+id+" is disabled")
		}
		out.resources = append(out.resources, id)
	}
	err = p.Auth().DB().InTx(ctx, func(ctx context.Context) error { return p.storeClient(ctx, n, row, out) })
	return out, err
}

func (p *Plugin) row(ctx context.Context, n *newClient, out *storedClient) (*Client, error) {
	s, now := n.spec, seconds()
	row := s.client()
	row.CreatedAt, row.UpdatedAt = &now, &now
	row.MachineScopes = append(Strings{}, n.machineScopes...)
	row.ReferenceID, row.UserID = ptr(n.referenceID), ptr(n.userID)
	if n.source != managed {
		// What the client may do is decided by the operator, not by what it has
		// asked for.
		row.Scopes = p.config.registrationScopes()
	}
	if n.source == dynamic && !row.Public() && p.config.Registration.OptionalPKCE && row.RequirePKCE == nil {
		row.RequirePKCE = new(bool)
	}
	if n.discovery != nil {
		row.DiscoveryID = &n.discovery.ID
	}
	var err error
	if row.ClientID = n.clientID; row.ClientID == "" {
		if row.ClientID, err = generated(ctx, p.config.GenerateClientID); err != nil {
			return nil, err
		}
	}
	if s.Keys != nil {
		keys, err := s.Keys.encode()
		if err != nil {
			return nil, err
		}
		row.Keys = &keys
	}
	method := *s.AuthMethod
	if method == authNone || method == authPrivateKeyJWT || p.extendedAuthMethod(method) {
		return row, nil
	}
	if out.secret, err = generated(ctx, p.config.GenerateClientSecret); err != nil {
		return nil, err
	}
	stored, err := p.storeSecret(ctx, out.secret)
	row.Secret = &stored
	return row, err
}

// client converts the metadata to a row, except for keys and what the server
// decides.
func (s *clientSpec) client() *Client {
	c := &Client{
		Disabled: s.disabled, SkipConsent: s.skipConsent, EnableEndSession: s.enableEndSession, SubjectType: s.subjectType,
		Name: s.Name, URI: s.URI, Icon: s.LogoURI, Contacts: s.Contacts, Terms: s.TermsURI, Policy: s.PolicyURI,
		SoftwareID: s.SoftwareID, SoftwareVersion: s.SoftwareVersion, SoftwareStatement: s.SoftwareStatement,
		RedirectURIs: s.RedirectURIs, PostLogoutRedirectURIs: s.PostLogoutRedirectURIs, BackchannelLogoutURI: s.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired: s.BackchannelLogoutSessionRequired, AuthMethod: s.AuthMethod,
		ApplicationType: s.ApplicationType, KeysURI: s.KeysURI, GrantTypes: s.GrantTypes, ResponseTypes: s.ResponseTypes,
		RequirePKCE: s.requirePKCE, DPoPBound: s.DPoPBound, Metadata: withoutReservedMetadata(s.metadata),
	}
	if c.RedirectURIs == nil {
		c.RedirectURIs = []string{}
	}
	if s.Scope != nil {
		c.Scopes = splitScopes(*s.Scope)
	}
	return c
}

func (p *Plugin) storeClient(ctx context.Context, n *newClient, row *Client, out *storedClient) error {
	conn := p.Auth().DB()
	out.client, out.created = row, n.existing == nil
	if n.existing == nil {
		if err := conn.Insert(ctx, row); err != nil {
			return err
		}
	} else {
		updated, err := conn.Update[Client](ctx, row.documentPatch(), db.Eq("clientId", row.ClientID), db.Eq("clientDiscoveryId", *row.DiscoveryID))
		if errors.Is(err, db.ErrNotFound) {
			return badRequest(codeInvalidClient, "client no longer exists")
		}
		if err != nil {
			return err
		}
		out.client = updated
	}
	if len(out.resources) == 0 {
		return nil
	}
	links, err := conn.Find[ClientResource](ctx, db.Eq("clientId", row.ClientID), db.NoLimit())
	if err != nil {
		return err
	}
	now := time.Now()
	for _, id := range out.resources {
		if slices.ContainsFunc(links, func(l ClientResource) bool { return l.ResourceID == id }) {
			continue
		}
		if err := conn.Insert(ctx, &ClientResource{ClientID: row.ClientID, ResourceID: id, CreatedAt: &now}); err != nil {
			return err
		}
	}
	return nil
}

// documentPatch replaces what a client document says. Members that are gone from
// the document are cleared, except the subject type, on which the identifiers of
// users depend. What the operator has set stays.
func (c *Client) documentPatch() db.Patch {
	list := func(s Strings) any { return append([]string{}, s...) }
	set := db.Patch{
		"name": c.Name, "uri": c.URI, "icon": c.Icon, "tos": c.Terms, "policy": c.Policy, "contacts": list(c.Contacts),
		"jwks": c.Keys, "jwksUri": c.KeysURI, "softwareId": c.SoftwareID, "softwareVersion": c.SoftwareVersion,
		"softwareStatement": c.SoftwareStatement, "postLogoutRedirectUris": list(c.PostLogoutRedirectURIs),
		"responseTypes": list(c.ResponseTypes), "dpopBoundAccessTokens": c.DPoPBound, "redirectUris": c.RedirectURIs,
		"scopes": nullable(c.Scopes), "tokenEndpointAuthMethod": c.AuthMethod, "applicationType": c.ApplicationType,
		"grantTypes": nullable(c.GrantTypes), "updatedAt": *c.UpdatedAt,
	}
	if c.SubjectType != nil {
		set["subjectType"] = c.SubjectType
	}
	if c.Metadata != nil {
		set["metadata"] = nullableObject(c.Metadata)
	}
	return set
}

// DiscoveredClient is a client whose metadata a [ClientDiscovery] has verified.
type DiscoveredClient struct {
	Discovery *ClientDiscovery
	Document  *ClientDocument
	// Existing is the stored client if this is a refresh.
	Existing *Client
}

// RegisterDiscovered stores a discovered client or brings it up to date. It
// reports whether the client is new. Concurrent calls for a new client all
// succeed.
func (p *Plugin) RegisterDiscovered(ctx context.Context, d DiscoveredClient) (c *Client, created bool, err error) {
	r, _ := betterauth.RequestFrom(ctx)
	doc := d.Document
	if d.Existing != nil && text(d.Existing.DiscoveryID) != d.Discovery.ID {
		return nil, false, badRequest(codeInvalidClient, "client_id is already owned by a different registration source")
	}
	if doc.BackchannelLogoutURI != nil || doc.BackchannelLogoutSessionRequired != nil {
		return nil, false, badRequest(codeInvalidMetadata, "Client ID Metadata Documents cannot register a back-channel logout target")
	}
	method := authNone
	if doc.AuthMethod != nil {
		if method = *doc.AuthMethod; method != authNone && method != authPrivateKeyJWT {
			return nil, false, badRequest(codeInvalidMetadata, "Client ID Metadata Document clients cannot use a shared secret")
		}
	}
	for try := range 2 {
		spec := &clientSpec{ClientMetadata: doc.ClientMetadata, ClientAuthMetadata: doc.ClientAuthMetadata, clientID: doc.ClientID, subjectType: doc.SubjectType}
		spec.AuthMethod = &method
		n := &newClient{source: discovered, spec: spec, clientID: doc.ClientID, discovery: d.Discovery, existing: d.Existing}
		stored, err := p.persist(ctx, r, n)
		if err == nil {
			return stored.client, stored.created, nil
		}
		if !errors.Is(err, db.ErrUnique) || try > 0 {
			return nil, false, err
		}
		// Another request has stored it at the same time.
		current, findErr := p.Auth().DB().First[Client](ctx, db.Eq("clientId", doc.ClientID))
		switch {
		case findErr != nil || text(current.DiscoveryID) != d.Discovery.ID:
			return nil, false, err
		case current.ClientID != doc.ClientID: // some databases ignore case
			return nil, false, badRequest(codeInvalidClient, "client_id differs from that of another client only in case")
		}
		d.Existing = current
	}
	return nil, false, nil // not reached
}

// defaultApplicationType is what a client is that does not say so. A discovered
// one stays without.
func (p *Plugin) defaultApplicationType(src source, s *clientSpec) ApplicationType {
	configured := p.config.Registration.ApplicationType
	switch {
	case src == discovered:
		return ""
	case src == managed:
		return ApplicationWeb
	case configured != ApplicationInferred:
		return configured
	}
	for _, uri := range s.RedirectURIs {
		u, err := netx.ParseURL(uri)
		if err == nil && u.Scheme != "https" && (u.Scheme != "http" || isExactLoopback(uri)) {
			return ApplicationNative // a web client can register neither
		}
	}
	return ApplicationWeb
}

var httpHost = regexp.MustCompile(`(?i)^http://(?:[^/?#]*@)?(\[[^\]/?#]*\]|[^:/?#]*)`)

// isExactLoopback reports whether an HTTP URI names the loopback interface in one
// of the usual ways, as written. Spellings such as 127.1 are refused.
func isExactLoopback(uri string) bool {
	m := httpHost.FindStringSubmatch(uri)
	return m != nil && slices.Contains([]string{"localhost", "127.0.0.1", "[::1]"}, strings.ToLower(m[1]))
}

var dottedLocalhost = regexp.MustCompile(`(?i)^localhost\.+$`)

// checkRedirectURI applies the rules of OpenID Connect Registration §2 and RFC
// 8252 to a redirect URI that a client registers.
func (p *Plugin) checkRedirectURI(ctx context.Context, uri string, applicationType ApplicationType) error {
	refuse := func(why string) error { return badRequest(codeInvalidRedirectURI, why+": "+uri) }
	u, err := netx.ParseURL(uri)
	switch {
	case err != nil:
		return refuse("redirect URI must be an absolute URI")
	case strings.Contains(uri, "#") || u.Username != "" || u.Password != "":
		return refuse("redirect URI must not include credentials or a fragment")
	case dottedLocalhost.MatchString(u.Hostname):
		return refuse("redirect URI localhost must not include trailing dots")
	}
	loopback := u.Hostname == "localhost" || netx.IsLoopbackIP(u.Hostname)
	if applicationType == ApplicationWeb {
		if u.Scheme == "http" && p.allowsHTTP(ctx, u) || u.Scheme == "https" && !loopback {
			return nil
		}
		return refuse("web clients require https redirect URIs on non-loopback hosts")
	}
	switch u.Scheme {
	case "https":
		if loopback {
			return refuse("native clients must not use https loopback redirect URIs")
		}
	case "http":
		if !isExactLoopback(uri) && (netx.IsLoopbackHost(u.Host()) || !p.allowsHTTP(ctx, u)) {
			return refuse("native clients may use http only on the exact loopback hosts localhost, 127.0.0.1, or [::1]")
		}
	default:
		if !netx.IsNativeAppURI(u) {
			return refuse("native private-use redirect URI schemes must not use a reserved scheme; they must be an authority-free reverse-domain URI or a custom-scheme URI with a host and a path")
		}
	}
	return nil
}

// safeLink reports whether a page may link to a URI that a client gives, or show it
// as a picture. A logo may be the picture itself.
func safeLink(name, uri string) bool {
	if !errors.Is(netx.CheckRedirectURI(uri), netx.ErrDangerousScheme) {
		return true
	}
	return name == "logo_uri" && strings.HasPrefix(strings.ToLower(uri), "data:image/")
}

// checkClient validates complete metadata.
func (p *Plugin) checkClient(ctx context.Context, r *betterauth.Request, s *clientSpec, src source, d *ClientDiscovery) error {
	refuse := func(description string) error { return badRequest(codeInvalidMetadata, description) }
	method, appType := *s.AuthMethod, text(s.ApplicationType)
	if method != authNone && !slices.Contains(p.authMethods(), method) {
		return refuse("unsupported token_endpoint_auth_method " + method)
	}
	for _, link := range []struct {
		name string
		uri  *string
	}{{"client_uri", s.URI}, {"logo_uri", s.LogoURI}, {"tos_uri", s.TermsURI}, {"policy_uri", s.PolicyURI}} {
		if !safeLink(link.name, text(link.uri)) {
			return refuse(link.name + " cannot use a scheme that runs code")
		}
	}
	usesCode := slices.Contains(s.GrantTypes, oauth.GrantAuthorizationCode)
	if usesCode && len(s.RedirectURIs) == 0 {
		return badRequest(codeInvalidRedirectURI, "Redirect URIs are required for authorization_code and implicit grant types")
	}
	if appType == "" { // allows everything that web or native clients may use
		appType = ApplicationNative
	}
	for _, uri := range s.RedirectURIs {
		if err := p.checkRedirectURI(ctx, uri, appType); err != nil {
			return err
		}
	}
	for _, uri := range s.PostLogoutRedirectURIs {
		if u, err := netx.ParseURL(uri); err != nil || u.Username != "" || u.Password != "" {
			return badRequest(codeInvalidRedirectURI, "post-logout redirect URI must be an absolute URI without credentials: "+uri)
		}
		if !p.allowsTransport(ctx, uri, false) {
			return badRequest(codeInvalidRedirectURI, netx.ErrInsecureRedirect.Error()+": "+uri)
		}
	}
	if src == discovered {
		if _, err := p.commonGrants(s.GrantTypes); err != nil {
			return err
		}
	} else {
		supported := p.grantTypes()
		for _, g := range s.GrantTypes {
			if !slices.Contains(supported, g) {
				return refuse("unsupported grant_type " + g)
			}
		}
	}
	switch hasCode := slices.Contains(s.ResponseTypes, "code"); {
	case usesCode && !hasCode:
		return refuse("When 'authorization_code' grant type is used, 'code' response type must be included")
	case !usesCode && hasCode:
		return refuse("When 'code' response type is used, 'authorization_code' grant type must be included")
	}
	if err := p.checkSubjectType(s); err != nil {
		return err
	}
	allowed := p.config.Scopes
	if src != managed {
		allowed = p.config.registrationScopes()
	}
	for scope := range strings.SplitSeq(text(s.Scope), " ") {
		if scope != "" && !slices.Contains(allowed, scope) {
			return badRequest(codeInvalidScope, "cannot request scope "+scope)
		}
	}
	if src != managed && s.requirePKCE != nil && !*s.requirePKCE {
		return refuse("pkce is required for registered clients.")
	}
	if err := p.checkKeys(ctx, r, s, d); err != nil {
		return err
	}
	return p.checkBackchannel(text(s.BackchannelLogoutURI), s.BackchannelLogoutURI != nil)
}

func (p *Plugin) checkSubjectType(s *clientSpec) error {
	if text(s.subjectType) != subjectPairwise {
		return nil
	}
	refuse := func(description string) error { return badRequest(codeInvalidMetadata, description) }
	if p.config.PairwiseSecret == "" {
		return refuse("pairwise subject_type requires server pairwiseSecret configuration")
	}
	hosts := map[string]bool{}
	for _, uri := range s.RedirectURIs {
		u, err := netx.ParseURL(uri)
		if err != nil {
			continue
		}
		// Any app can register any scheme, so the host in such a URI proves
		// nothing and must not lead to the subjects of a website.
		if u.Scheme != "http" && u.Scheme != "https" && u.Host() != "" {
			return refuse("pairwise clients cannot use custom-scheme redirect URIs that include a host")
		}
		hosts[u.Host()] = true
	}
	if len(hosts) > 1 {
		return refuse("pairwise clients with redirect_uris on different hosts require a sector_identifier_uri, which is not yet supported. All redirect_uris must share the same host.")
	}
	return nil
}

func (p *Plugin) checkKeys(ctx context.Context, r *betterauth.Request, s *clientSpec, d *ClientDiscovery) error {
	uri := text(s.KeysURI)
	switch {
	case s.Keys != nil && uri != "":
		return badRequest(codeInvalidMetadata, "jwks and jwks_uri are mutually exclusive")
	case s.Keys != nil:
		return s.Keys.check()
	case uri != "":
		if problem := p.checkKeysURI(ctx, r, uri, s.clientID, d); problem != "" {
			return badRequest(codeInvalidMetadata, problem)
		}
	case *s.AuthMethod == authPrivateKeyJWT:
		return badRequest(codeInvalidMetadata, "private_key_jwt requires either jwks or jwks_uri")
	}
	return nil
}

// checkBackchannel protects the network of the server: it sends a request to this
// URL whenever a session ends.
func (p *Plugin) checkBackchannel(uri string, given bool) error {
	if !given {
		return nil
	}
	refuse := func(description string) error {
		return badRequest(codeInvalidMetadata, "backchannel_logout_uri "+description)
	}
	u, err := netx.ParseURL(uri)
	switch {
	case p.config.OpaqueTokens:
		return refuse("requires the jwt plugin (disableJwtPlugin must be false)")
	case err != nil:
		return refuse("must be an absolute URL")
	case strings.Contains(uri, "#"):
		return refuse("must not include a fragment component")
	case u.Scheme != "https":
		return refuse("must use https")
	case u.Username != "" || u.Password != "":
		return refuse("must not contain credentials")
	case !netx.IsPublicHost(u.Hostname):
		return refuse("must not point to a private or reserved address")
	}
	return nil
}

// invalidRegistration hides what is wrong with a request while registration is
// off.
func (p *Plugin) invalidRegistration(ctx context.Context, r *betterauth.Request, invalid *bind.Error) error {
	return registerErrors.answer(ctx, r, invalid)
}
