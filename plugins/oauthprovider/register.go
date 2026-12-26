package oauthprovider

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// managed is the source of clients that an administrator creates. It decides, with the
// others, what a client may choose itself.
const managed ClientSource = ""

// registers reports whether the client describes itself, so that it gets what the
// configuration provides for registered clients.
func (s ClientSource) registers() bool { return s == SourceRegistration || s == SourceDocument }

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

	spec := &clientSpec{
		ClientMetadata: in.ClientMetadata, ClientAuthMetadata: in.ClientAuthMetadata, subjectType: in.SubjectType,
		idTokenAlgorithm: in.IDTokenAlgorithm, metadata: p.extensionMetadata(in.Extra),
	}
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
	n := newClient{source: SourceRegistration, spec: spec, resources: Resources(in.Resources).list()}
	if s != nil {
		if err := p.authorizeClient(ctx, r, s, ActionCreate, ""); err != nil {
			return ClientInfo{}, err
		}
		if err := p.setOwner(ctx, &n, s); err != nil {
			return ClientInfo{}, err
		}
	} else if grant != nil {
		n.referenceID, n.machineScopes = grant.ReferenceID, normalScopes(grant.MachineScopes)
		grants := spec.GrantTypes
		if grants == nil {
			grants = []string{oauth.GrantAuthorizationCode}
		}
		if err := p.checkMachineScopes(n.machineScopes, grants, text(spec.AuthMethod)); err != nil {
			return ClientInfo{}, err
		}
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
	return grant, nil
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
	source        ClientSource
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
	if n.source == SourceRegistration && text(s.Scope) == "" {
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
	if err := s.checkLinks(); err != nil {
		return nil, err
	}
	if err := p.checkClient(ctx, r, s, n.source, n.discovery); err != nil {
		return nil, err
	}
	if n.existing == nil { // else once the current metadata is known
		if err := p.checkExtensionMetadata(ctx, s, s.metadata); err != nil {
			return nil, err
		}
	}
	out := &storedClient{}
	row, err := p.row(ctx, n, out)
	if err != nil {
		return nil, err
	}
	if err := p.allowEndSession(ctx, n, row); err != nil {
		return nil, err
	}
	if n.source == SourceRegistration {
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
	if n.source.registers() {
		// What the client may do is decided by the operator, not by what it has
		// asked for.
		row.Scopes = p.config.registrationScopes()
	}
	if n.source == SourceRegistration && !row.Public() && p.config.Registration.OptionalPKCE && row.RequirePKCE == nil {
		row.RequirePKCE = new(bool)
	}
	if n.discovery != nil {
		row.DiscoveryID = &n.discovery.ID
	}
	err := s.secretExpiresAt.check()
	if err != nil {
		return nil, err
	}
	if row.ClientID = n.clientID; row.ClientID == "" {
		if row.ClientID, err = generated(ctx, p.config.GenerateClientID); err != nil {
			return nil, err
		}
	}
	row.Sector = ptr(sectorOf(row.ClientID, row.RedirectURIs))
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
	if row.SecretExpiresAt = s.secretExpiresAt.column(); n.source == SourceRegistration {
		if d := p.config.Registration.SecretExpiresIn; d > 0 {
			row.SecretExpiresAt = ptr(now.Add(d).Truncate(time.Second))
		}
	}
	return row, err
}

// sectorOf returns what the pairwise subjects of a client are derived from (OpenID
// Connect Core §8.1). Only an https host says whose client it is. Any app can take a
// custom scheme, and any program a port of the loopback interface, so other clients
// share their subjects with nobody. No host contains a slash.
func sectorOf(clientID string, redirectURIs []string) string {
	sector := ""
	for _, uri := range redirectURIs {
		u, err := netx.ParseURL(uri)
		if err != nil || u.Scheme != "https" {
			return "client/" + clientID
		}
		if sector == "" {
			sector = u.Host()
		}
	}
	if sector == "" {
		return "client/" + clientID
	}
	return sector
}

// allowEndSession asks whether a client that nobody has checked may end sessions. It
// is asked only once. A client that is found again keeps what is stored.
func (p *Plugin) allowEndSession(ctx context.Context, n *newClient, row *Client) error {
	policy := p.config.Registration.AllowEndSession
	if n.source == managed || n.existing != nil || policy == nil {
		return nil
	}
	doc := n.spec.document()
	doc.ClientID = row.ClientID
	allowed, err := policy(ctx, NewClient{Source: n.source, Document: doc})
	if err != nil || !allowed {
		return err
	}
	row.EnableEndSession = &allowed
	return row.checkLogoutOrigins()
}

// checkLogoutOrigins holds the post-logout redirect URIs of a client to the origins
// of its redirect URIs. Otherwise a client that ends sessions could send users
// anywhere.
func (c *Client) checkLogoutOrigins() error {
	if text(c.DiscoveryID) != "" { // which is a URL of the same owner
		return checkLogoutOrigins(c.PostLogoutRedirectURIs, append(slices.Clip(c.RedirectURIs), c.ClientID), "its redirect_uris or client_id")
	}
	return checkLogoutOrigins(c.PostLogoutRedirectURIs, c.RedirectURIs, "its redirect_uris")
}

func checkLogoutOrigins(uris, owned []string, description string) error {
	allowed := map[string]bool{}
	for _, uri := range owned {
		allowed[redirectOrigin(uri)] = true
	}
	delete(allowed, "")
	for _, uri := range uris {
		if !allowed[redirectOrigin(uri)] {
			return badRequest(codeInvalidMetadata, "post_logout_redirect_uri "+uri+" must share an origin with "+description)
		}
	}
	return nil
}

// redirectOrigin is the origin of a redirect URI. Those on the loopback interface have
// none with a port, since apps choose it when they start (RFC 8252 §7.3).
func redirectOrigin(uri string) string {
	u, err := netx.ParseURL(uri)
	if err != nil {
		return ""
	}
	if (u.Scheme == "http" || u.Scheme == "https") && (u.Hostname == "localhost" || netx.IsLoopbackIP(u.Hostname)) {
		return u.Scheme + "://" + u.Hostname
	}
	return u.Scheme + "://" + u.Host()
}

// extensionMetadata returns the members that extensions define.
func (p *Plugin) extensionMetadata(given map[string]any) map[string]any {
	var out map[string]any
	for _, e := range p.extensions {
		if e.ClientMetadata == nil {
			continue
		}
		for _, name := range e.ClientMetadata.Fields {
			if v, ok := given[name]; ok {
				if out == nil {
					out = map[string]any{}
				}
				out[name] = v
			}
		}
	}
	return out
}

// checkExtensionMetadata asks the extensions about a client as it will be stored.
func (p *Plugin) checkExtensionMetadata(ctx context.Context, s *clientSpec, metadata map[string]any) error {
	for _, e := range p.extensions {
		if e.ClientMetadata == nil || e.ClientMetadata.Check == nil {
			continue
		}
		stored := map[string]any(withoutReservedMetadata(metadata))
		if stored == nil {
			stored = map[string]any{}
		}
		if err := e.ClientMetadata.Check(ctx, ClientMetadataInput{Client: s.document(), Metadata: stored}); err != nil {
			return err
		}
	}
	return nil
}

// client converts the metadata to a row, except for keys and what the server
// decides.
func (s *clientSpec) client() *Client {
	c := &Client{
		Disabled: s.disabled, SkipConsent: s.skipConsent, EnableEndSession: s.enableEndSession, SubjectType: s.subjectType,
		Name: s.Name, URI: s.URI, Icon: s.LogoURI, Contacts: s.Contacts, Terms: s.TermsURI, Policy: s.PolicyURI,
		SoftwareID: s.SoftwareID, SoftwareVersion: s.SoftwareVersion, SoftwareStatement: s.SoftwareStatement,
		RedirectURIs: s.RedirectURIs, PostLogoutRedirectURIs: s.PostLogoutRedirectURIs, BackchannelLogoutURI: s.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired: s.BackchannelLogoutSessionRequired, FrontchannelLogoutURI: s.FrontchannelLogoutURI,
		FrontchannelLogoutSessionRequired: s.FrontchannelLogoutSessionRequired, AuthMethod: s.AuthMethod,
		ApplicationType: s.ApplicationType, KeysURI: s.KeysURI, GrantTypes: s.GrantTypes, ResponseTypes: s.ResponseTypes,
		RequirePKCE: s.requirePKCE, DPoPBound: s.DPoPBound, RequirePushedRequests: s.RequirePushedRequests,
		IDTokenAlgorithm: s.idTokenAlgorithm, Metadata: withoutReservedMetadata(s.metadata),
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
		set, err := p.refreshPatch(ctx, n, row)
		if err != nil {
			return err
		}
		updated, err := conn.Update[Client](ctx, set, db.Eq("clientId", row.ClientID), db.Eq("clientDiscoveryId", *row.DiscoveryID))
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

// refreshPatch brings a client up to date with its document. It looks at the row as it
// is now: an administrator may have changed it while the document was fetched.
func (p *Plugin) refreshPatch(ctx context.Context, n *newClient, row *Client) (db.Patch, error) {
	set := row.documentPatch()
	if n.existing.Sector == nil { // a client of an older version keeps its subjects
		set["sectorIdentifier"] = nil
	}
	current, err := p.Auth().DB().First[Client](ctx, db.Eq("clientId", row.ClientID))
	if errors.Is(err, db.ErrNotFound) {
		return set, nil // the update will notice
	}
	if err != nil {
		return nil, err
	}
	if is(current.EnableEndSession) {
		if err := row.checkLogoutOrigins(); err != nil {
			return nil, err
		}
	}
	defines, fields := false, map[string]bool{}
	for _, e := range p.extensions {
		if e.ClientMetadata != nil {
			defines = true
			for _, name := range e.ClientMetadata.Fields {
				fields[name] = true
			}
		}
	}
	if !defines {
		return set, nil
	}
	// The document owns the members of extensions, and an administrator the others.
	merged := maps.Clone(map[string]any(current.Metadata))
	maps.DeleteFunc(merged, func(name string, _ any) bool { return fields[name] })
	if merged == nil {
		merged = map[string]any{}
	}
	maps.Copy(merged, n.spec.metadata)
	if err := p.checkExtensionMetadata(ctx, n.spec, merged); err != nil {
		return nil, err
	}
	if len(fields) > 0 {
		set["metadata"] = nullableObject(withoutReservedMetadata(merged))
	}
	return set, nil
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
		"frontchannelLogoutUri": c.FrontchannelLogoutURI, "frontchannelLogoutSessionRequired": c.FrontchannelLogoutSessionRequired,
		"requirePushedAuthorizationRequests": c.RequirePushedRequests, "idTokenSignedResponseAlg": c.IDTokenAlgorithm,
		"sectorIdentifier": c.Sector, "responseTypes": list(c.ResponseTypes), "dpopBoundAccessTokens": c.DPoPBound, "redirectUris": c.RedirectURIs,
		"scopes": nullable(c.Scopes), "tokenEndpointAuthMethod": c.AuthMethod, "applicationType": c.ApplicationType,
		"grantTypes": nullable(c.GrantTypes), "updatedAt": *c.UpdatedAt,
	}
	if c.SubjectType != nil {
		set["subjectType"] = c.SubjectType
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
		spec := &clientSpec{
			ClientMetadata: doc.ClientMetadata, ClientAuthMetadata: doc.ClientAuthMetadata, clientID: doc.ClientID,
			subjectType: doc.SubjectType, idTokenAlgorithm: doc.IDTokenAlgorithm, metadata: p.extensionMetadata(doc.Extra),
		}
		spec.AuthMethod = &method
		n := &newClient{source: SourceDocument, spec: spec, clientID: doc.ClientID, discovery: d.Discovery, existing: d.Existing}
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
func (p *Plugin) defaultApplicationType(src ClientSource, s *clientSpec) ApplicationType {
	configured := p.config.Registration.ApplicationType
	switch {
	case src == SourceDocument:
		return ""
	case src != SourceRegistration:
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

func (m *MetadataOf[LogoutURI]) checkLinks() error {
	for _, link := range []struct {
		name string
		uri  *string
	}{{"client_uri", m.URI}, {"logo_uri", m.LogoURI}, {"tos_uri", m.TermsURI}, {"policy_uri", m.PolicyURI}} {
		if !safeLink(link.name, text(link.uri)) {
			return badRequest(codeInvalidMetadata, link.name+" cannot use a scheme that runs code")
		}
	}
	return nil
}

// checkClient validates complete metadata, except for what extensions define.
func (p *Plugin) checkClient(ctx context.Context, r *betterauth.Request, s *clientSpec, src ClientSource, d *ClientDiscovery) error {
	refuse := func(description string) error { return badRequest(codeInvalidMetadata, description) }
	method, appType := *s.AuthMethod, text(s.ApplicationType)
	if method != authNone && !slices.Contains(p.authMethods(), method) {
		return refuse("unsupported token_endpoint_auth_method " + method)
	}
	if is(s.RequirePushedRequests) && !p.pushes() && p.config.ResolveRequestURI == nil {
		return refuse("require_pushed_authorization_requests needs pushed authorization requests to be enabled")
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
	if src == SourceDocument {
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
	if algorithms := p.idTokenAlgorithms(); s.idTokenAlgorithm != nil && !slices.Contains(algorithms, *s.idTokenAlgorithm) {
		return refuse("id_token_signed_response_alg must be one of " + joined(algorithms))
	}
	allowed := p.config.Scopes
	if src.registers() {
		allowed = p.config.registrationScopes()
	}
	for scope := range strings.SplitSeq(text(s.Scope), " ") {
		if scope != "" && !slices.Contains(allowed, scope) {
			return badRequest(codeInvalidScope, "cannot request scope "+scope)
		}
	}
	if src.registers() && s.requirePKCE != nil && !*s.requirePKCE {
		return refuse("pkce is required for registered clients.")
	}
	if err := p.checkKeys(ctx, r, s, d); err != nil {
		return err
	}
	if err := p.checkBackchannel(text(s.BackchannelLogoutURI), s.BackchannelLogoutURI != nil); err != nil {
		return err
	}
	return s.checkFrontchannel()
}

func joined[S ~string](list []S) string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = string(s)
	}
	return strings.Join(out, ", ")
}

// checkFrontchannel accepts only the origins of the redirect URIs (OpenID Connect
// Front-Channel Logout 1.0 §2). The browser requests the URI, so it may be on a private
// network.
func (s *clientSpec) checkFrontchannel() error {
	if s.FrontchannelLogoutURI == nil {
		return nil
	}
	refuse := func(description string) error {
		return badRequest(codeInvalidMetadata, "frontchannel_logout_uri "+description)
	}
	uri := *s.FrontchannelLogoutURI
	u, err := netx.ParseURL(uri)
	switch {
	case err != nil:
		return refuse("must be an absolute URL")
	case strings.Contains(uri, "#"):
		return refuse("must not include a fragment component")
	case u.Username != "" || u.Password != "":
		return refuse("must not contain credentials")
	}
	sameOrigin := slices.ContainsFunc(s.RedirectURIs, func(redirect string) bool {
		r, err := netx.ParseURL(redirect)
		return err == nil && r.Scheme == u.Scheme && r.Host() == u.Host()
	})
	if u.Scheme != "http" && u.Scheme != "https" || !sameOrigin {
		return refuse("must use the scheme, host, and port of a registered redirect_uri")
	}
	return nil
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
	const name = "backchannel_logout_uri"
	switch {
	case !given:
		return nil
	case p.config.OpaqueTokens:
		return badRequest(codeInvalidMetadata, name+" requires the jwt plugin (disableJwtPlugin must be false)")
	}
	return CheckDeliveryURI(name, uri)
}
