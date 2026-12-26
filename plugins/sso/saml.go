package sso

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/saml"
)

// checkAuthority makes sure that the configuration says who the identity provider
// is. The issuer is this server and must not be mistaken for it.
func (c *SAMLConfig) checkAuthority() error {
	if c.IDP.Metadata != "" || c.IDP.EntityID != "" {
		return nil
	}
	return badRequest("SAML manual IdP configuration requires idpMetadata.entityID; issuer identifies the service provider and cannot identify the IdP")
}

// checkSPMetadata makes sure that a custom document does not ask for less than
// the configuration.
func (c *SAMLConfig) checkSPMetadata() error {
	required, err := c.RequiresSignedAssertions()
	if err != nil {
		return err
	}
	if c.WantAssertionsSigned && !required {
		return ErrSPMetadataMismatch
	}
	return nil
}

// serviceProvider returns this server as the provider knows it. With logout the
// generated metadata announces the endpoint for logout messages.
func (p *Plugin) serviceProvider(r *betterauth.Request, providerID string, c *SAMLConfig, logout bool) (*saml.ServiceProvider, error) {
	if err := c.checkSPMetadata(); err != nil {
		return nil, err
	}
	config := saml.ServiceProviderConfig{
		EntityID: cmp.Or(c.SP.EntityID, c.Issuer), Audience: c.Audience, ConsumerURL: r.BaseURL() + "/sso/saml2/sp/acs/" + providerID,
		SignRequests: c.AuthnRequestsSigned, WantAssertionsSigned: c.WantAssertionsSigned, NameIDFormat: c.IdentifierFormat,
		Metadata:   c.SP.Metadata,
		SigningKey: cmp.Or(c.SP.PrivateKey, c.PrivateKey), SigningPassphrase: c.SP.PrivateKeyPassphrase,
		DecryptionKey: c.SP.DecryptionKey, DecryptionPassphrase: c.SP.DecryptionPassphrase,
		ClockSkew: p.config.SAML.Leeway, Policy: p.config.policy(), Log: p.Auth().Logger(),
	}
	if logout {
		config.LogoutURL = r.BaseURL() + "/sso/saml2/sp/slo/" + providerID
	}
	return saml.NewServiceProvider(config)
}

// entities returns both sides of a connection.
func (p *Plugin) entities(r *betterauth.Request, providerID string, c *SAMLConfig, logout bool) (*saml.ServiceProvider, *saml.IdentityProvider, error) {
	sp, err := p.serviceProvider(r, providerID, c, logout)
	if err != nil {
		return nil, nil, err
	}
	idp, err := c.identityProvider()
	if err != nil {
		return nil, nil, err
	}
	return sp, idp, nil
}

// findSAML returns a provider with its SAML configuration. Both are nil if there
// is none.
func (p *Plugin) findSAML(ctx context.Context, id string) (*Provider, *SAMLConfig, error) {
	provider, err := p.find(ctx, id, ProtocolSAML)
	if provider == nil || err != nil {
		return nil, nil, err
	}
	c, err := provider.SAML()
	return provider, c, err
}

func (p *Plugin) metadata(ctx context.Context, r *betterauth.Request, in *ProviderQuery) (*betterauth.Response, error) {
	provider, c, err := p.findSAML(ctx, in.ProviderID)
	switch {
	case err != nil:
		return nil, err
	case provider == nil:
		return nil, betterauth.StatusError(http.StatusNotFound, "No provider found for the given providerId")
	case c == nil:
		return nil, badRequest("Invalid SAML configuration")
	}
	sp, err := p.serviceProvider(r, in.ProviderID, c, p.config.SAML.SingleLogout)
	if err != nil {
		return nil, err
	}
	return &betterauth.Response{Body: []byte(sp.Metadata()), Header: http.Header{"Content-Type": {"application/xml"}}}, nil
}

// safeRedirect returns the first of the targets the user may be sent to: a
// trusted origin or a path here, but not the endpoint own that asks, which would
// be a loop. If there is none it is the origin of this server.
func safeRedirect(r *betterauth.Request, own string, targets ...string) string {
	home := r.Origin()
	base, err := netx.ParseURL(home + "/")
	if err != nil {
		return home
	}
	endpoint, err := netx.ParseURL(own)
	if err != nil {
		return home
	}
	for _, t := range targets {
		if t == "" || t[0] == '/' && !netx.IsSafePath(t) {
			continue
		}
		u, err := base.Resolve(t)
		if t[0] != '/' {
			u, err = netx.ParseURL(t)
		}
		if err != nil || u.Origin() == home && u.Path == endpoint.Path || u.Origin() != home && (t[0] == '/' || !r.TrustsURL(t)) {
			continue
		}
		return t
	}
	return home
}

// withParams replaces query parameters of a URL or path.
func withParams(target string, namesAndValues ...string) string {
	base, err := netx.ParseURL("http://path.invalid/")
	if err != nil {
		return target
	}
	u, err := base.Resolve(target)
	if err != nil {
		return target
	}
	query := netx.ParseQuery(u.Query)
	for i := 0; i < len(namesAndValues); i += 2 {
		if namesAndValues[i+1] != "" {
			query.Set(namesAndValues[i], namesAndValues[i+1])
		}
	}
	return strings.TrimPrefix(u.WithQuery(query.String()).String(), "http://path.invalid")
}

// response is a SAML response on its way through the checks.
type response struct {
	p          *Plugin
	r          *betterauth.Request
	providerID string
	endpoint   string // the URL it arrived at

	provider *Provider
	config   *SAMLConfig
	// success and failure are where the user goes.
	success, failure string
}

// refuse sends the user to the application with an error.
func (s *response) refuse(code, description string) error {
	return betterauth.Redirect(withParams(s.failure, "error", code, "error_description", description))
}

func (p *Plugin) consumeSAML(ctx context.Context, r *betterauth.Request, in *ACSInput) (betterauth.None, error) {
	s := &response{p: p, r: r, providerID: in.ProviderID, endpoint: r.BaseURL() + "/sso/saml2/sp/acs/" + in.ProviderID}
	if in.SAMLResponse == "" && r.Method == http.MethodGet {
		return betterauth.None{}, p.visit(ctx, s, in.RelayState)
	}
	if in.SAMLResponse == "" {
		return betterauth.None{}, badRequest("SAMLResponse is required for POST requests")
	}
	if r.Method == http.MethodPost && posted(r, "RelayState") == "" {
		in.RelayState = "" // what is in the URL is not that of the provider
	}
	err := s.process(ctx, in)
	e, ok := errors.AsType[*betterauth.Error](err)
	if !ok || e.Status != http.StatusBadRequest {
		return betterauth.None{}, err
	}
	if s.failure == "" {
		_, c, err := p.findSAML(ctx, in.ProviderID)
		if err != nil {
			c = nil
		}
		s.failure = safeRedirect(r, s.endpoint, p.callbackTargets(c)...)
	}
	p.Auth().Logger().WarnContext(ctx, "SAML response refused", "provider", in.ProviderID, "error", e)
	return betterauth.None{}, s.refuse(js.ToLower(cmp.Or(string(e.Code), "saml_error")), e.Message)
}

// posted returns a member of the form.
func posted(r *betterauth.Request, name string) string { return stringOf(r.Body(), name) }

// visit answers a browser that opens the URL for responses, for example because
// an application sent it there after signing in.
func (p *Plugin) visit(ctx context.Context, s *response, target string) error {
	session, err := s.r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return err
	}
	if session == nil {
		page := cmp.Or(p.Auth().Config().OnError.URL, s.r.Origin()+"/error")
		return s.r.OAuth().RedirectError(page, flowError("invalid_request", ""))
	}
	return betterauth.Redirect(safeRedirect(s.r, s.endpoint, target))
}

// callbackTargets are where users go if the flow does not say.
func (p *Plugin) callbackTargets(c *SAMLConfig) []string {
	if c == nil {
		return []string{p.config.SAML.IDPInitiatedCallbackURL}
	}
	return []string{c.IDPInitiatedCallbackURL, p.config.SAML.IDPInitiatedCallbackURL, c.CallbackURL}
}

// process signs the user in. It always returns an error, usually a redirect.
func (s *response) process(ctx context.Context, in *ACSInput) error {
	p, r, options := s.p, s.r, &s.p.config.SAML
	if len(in.SAMLResponse) > options.MaxResponseSize {
		return badRequest(fmt.Sprintf("SAML response exceeds maximum allowed size (%d bytes)", options.MaxResponseSize))
	}
	st := &betterauth.OAuthState{}
	var stateErr error
	if in.RelayState != "" {
		if st, stateErr = r.OAuth().Load(ctx, in.RelayState, relayState); stateErr != nil {
			st = &betterauth.OAuthState{}
		}
	}
	var err error
	if s.provider, s.config, err = p.findSAML(ctx, s.providerID); err != nil {
		return err
	}
	if s.config == nil {
		return betterauth.StatusError(http.StatusNotFound, "No SAML provider found")
	}
	if p.config.DomainVerification.Enabled && !s.provider.DomainVerified() {
		return errDomainNotVerified
	}
	sp, idp, err := p.entities(r, s.providerID, s.config, false)
	if err != nil {
		return err
	}
	targets := append([]string{st.CallbackURL}, p.callbackTargets(s.config)...)
	s.success = safeRedirect(r, s.endpoint, targets...)
	s.failure = safeRedirect(r, s.endpoint, st.ErrorURL, s.success)

	now := time.Now()
	res, err := sp.ParseResponse(idp, in.SAMLResponse, now)
	if errors.Is(err, saml.ErrInvalid) {
		p.Auth().Logger().ErrorContext(ctx, "SAML response validation failed", "provider", s.providerID, "error", err)
		return badRequest("Invalid SAML response")
	}
	if err != nil {
		return samlError(err)
	}
	policy := p.config.policy()
	if err := policy.CheckSignature(res.Algorithms, p.Auth().Logger()); err != nil {
		return samlError(err)
	}
	if !res.HasConditions() {
		if options.RequireTimestamps {
			return badRequest("SAML assertion missing required timestamp conditions").WithExtra("details", "Assertions must include NotBefore and/or NotOnOrAfter conditions")
		}
		p.Auth().Logger().WarnContext(ctx, "SAML assertion accepted without timestamp conditions", "provider", s.providerID)
	}
	if err := s.checkBinding(sp, res); err != nil {
		return err
	}
	ref, err := s.checkRequest(ctx, res, st, in.RelayState != "" && stateErr == nil, stateErr)
	if err != nil {
		return err
	}
	if !res.HasAudience(cmp.Or(s.config.Audience, sp.EntityID)) {
		return s.refuse("invalid_saml_response", "Audience mismatch")
	}
	if err := s.reserve(ctx, res, now); err != nil {
		return err
	}
	return s.signIn(ctx, res, st, ref, len(strings.Join(targets, "")) > 0)
}

func (s *response) checkBinding(sp *saml.ServiceProvider, res *saml.Response) error {
	signed, err := s.config.RequiresSignedAssertions()
	if err != nil {
		return err
	}
	b := saml.Binding{SignedAssertion: signed, Recipients: []string{s.endpoint}}
	if s.config.SP.Metadata != "" {
		m, err := saml.ParseServiceProvider(s.config.SP.Metadata)
		if err != nil {
			return ErrInvalidSPMetadata.Because(err)
		}
		b.Recipients = append(b.Recipients, m.ConsumerURLs...)
	}
	if e, ok := errors.AsType[*saml.Error](sp.CheckBinding(res, b)); ok {
		s.p.Auth().Logger().Error("SAML response binding validation failed", "provider", s.providerID, "code", string(e.Code))
		return s.refuse("invalid_saml_response", e.Message)
	}
	return nil
}

// checkRequest ties the response to the request it answers, and that to the
// provider as it was then. A request can be answered once.
func (s *response) checkRequest(ctx context.Context, res *saml.Response, st *betterauth.OAuthState, hasState bool, stateErr error) (*Reference, error) {
	p, log := s.p, s.p.Auth().Logger().With("provider", s.providerID)
	var requested *Reference
	switch {
	case p.config.SAML.DisableRequestValidation:
	case res.InResponseTo != "":
		take := p.Auth().Verifications.Take
		if stateErr != nil {
			// The response is refused below. If it arrived twice, the other copy has
			// the state and still needs the request.
			take = p.Auth().Verifications.Get
		}
		v, err := take(ctx, requestPrefix+res.InResponseTo)
		if err != nil && !isMissing(err) {
			return nil, err
		}
		var record requestRecord
		if err != nil || !v.ExpiresAt.After(time.Now()) || jsonx.Unmarshal([]byte(v.Value), &record) != nil {
			log.ErrorContext(ctx, "SAML response answers an unknown or expired request", "request", res.InResponseTo)
			return nil, s.refuse("invalid_saml_response", "Unknown or expired request ID")
		}
		if record.ProviderID != s.providerID {
			log.ErrorContext(ctx, "SAML response answers a request to another provider", "expected", record.ProviderID)
			return nil, s.refuse("invalid_saml_response", "Provider mismatch")
		}
		if requested = parseReference(record.Reference); requested == nil {
			log.ErrorContext(ctx, "the stored SAML request has no valid provider reference")
			return nil, s.refuse("invalid_state", "SSO provider reference missing or invalid")
		}
	case !p.config.SAML.AllowIDPInitiated:
		log.ErrorContext(ctx, "SAML response answers no request, and Config.SAML.AllowIDPInitiated is off")
		return nil, s.refuse("unsolicited_response", "IdP-initiated SSO not allowed")
	}

	started := parseReference(st.ServerData[referenceKey])
	switch {
	case stateErr != nil:
		return nil, s.refuse("invalid_state", "invalid_or_expired_relay_state")
	case hasState && started == nil:
		return nil, s.refuse("invalid_state", "sso_provider_reference_missing_or_invalid")
	case started != nil && requested != nil && !started.equal(requested):
		return nil, s.refuse("invalid_state", "sso_provider_reference_mismatch")
	}
	ref := cmp.Or(started, requested)
	if ref == nil {
		return p.reference(s.provider)
	}
	ok, err := p.current(s.provider, ref)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, s.refuse("invalid_state", "sso_provider_changed_during_authentication")
	}
	return ref, nil
}

// unlimitedAssertion is how long an assertion is remembered that does not say
// when it expires.
const unlimitedAssertion = 15 * time.Minute

// reserve makes sure that the assertion is used for the first time.
func (s *response) reserve(ctx context.Context, res *saml.Response, now time.Time) error {
	expires := now.Add(unlimitedAssertion)
	if end := res.ExpiresAt(); !end.IsZero() {
		expires = end.Add(s.p.config.SAML.Leeway)
	}
	value, err := jsonx.Marshal(struct {
		AssertionID string `json:"assertionId"`
		Issuer      string `json:"issuer"`
		ProviderID  string `json:"providerId"`
		UsedAt      int64  `json:"usedAt"`
		ExpiresAt   int64  `json:"expiresAt"`
	}{res.AssertionID, res.Issuer, s.providerID, now.UnixMilli(), expires.UnixMilli()})
	if err != nil {
		return err
	}
	first, err := s.p.Auth().Verifications.Reserve(ctx, betterauth.Reservation{
		Identifier: usedAssertionPrefix + res.AssertionID, Value: string(value), ExpiresAt: expires,
	})
	if err != nil {
		return err
	}
	if !first {
		s.p.Auth().Logger().ErrorContext(ctx, "SAML assertion was used before", "provider", s.providerID, "assertion", res.AssertionID)
		return s.refuse("replay_detected", "SAML assertion has already been used")
	}
	return nil
}

// emailAttributes are where an address often is without a mapping: the claim that
// Microsoft products send, and the LDAP attribute mail by its name and its OID.
var emailAttributes = []string{
	"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
	"mail",
	"urn:oid:0.9.2342.19200300.100.1.3",
}

// samlEmail returns the address in a response, or "". See SAMLMapping.Email.
func samlEmail(res *saml.Response, mapped string, attribute func(name string) string) string {
	if address := attribute(cmp.Or(mapped, "email")); address != "" {
		return address
	}
	if res.NameIDFormat == saml.NameIDEmail && res.NameID != "" {
		return res.NameID
	}
	if mapped != "" {
		return ""
	}
	for _, name := range emailAttributes {
		if address := attribute(name); address != "" {
			return address
		}
	}
	return ""
}

// signIn signs in the user of a response that has passed all checks.
func (s *response) signIn(ctx context.Context, res *saml.Response, st *betterauth.OAuthState, ref *Reference, hasTarget bool) error {
	p := s.p
	attributes := make(map[string]any, len(res.Attributes))
	values := make(map[string][]string, len(res.Attributes))
	for _, a := range res.Attributes {
		values[a.Name] = a.Values
		if attributes[a.Name] = append([]string{}, a.Values...); a.Single {
			attributes[a.Name] = a.Values[0]
		}
	}
	first := func(name string) string {
		if v := values[name]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	m := s.config.Mapping
	if m == nil {
		m = &SAMLMapping{}
	}
	profile := oauth.Profile{
		Subject: res.NameID, Email: samlEmail(res, m.Email, first),
		// Not the NameID, which may be a random string.
		Name: cmp.Or(
			strings.TrimSpace(first(cmp.Or(m.FirstName, "givenName"))+" "+first(cmp.Or(m.LastName, "surname"))),
			first(cmp.Or(m.Name, "displayName")),
		),
		Raw: attributes, Extra: map[string]any{},
	}
	if p.config.TrustEmailVerified && m.EmailVerified != "" {
		profile.EmailVerified, _ = oauth.ParseBool(first(m.EmailVerified))
	}
	info := map[string]any{}
	for field, attribute := range m.ExtraFields {
		if v, ok := attributes[attribute]; ok {
			info[field], profile.Extra[field] = v, v
		}
	}
	profile.Image, _ = profile.Extra["image"].(string)
	delete(profile.Extra, "image")
	log := p.Auth().Logger().With("provider", s.providerID, "nameIDFormat", res.NameIDFormat, "attributes", slices.Sorted(maps.Keys(values)))
	if profile.Subject == "" {
		log.ErrorContext(ctx, "the SAML assertion has no NameID")
		return ErrMissingUserInfo
	}
	id := Identity{
		Protocol: ProtocolSAML, ProviderID: s.providerID, Profile: profile, Reference: *ref,
		Account:    IdentityKey{Issuer: res.Issuer, AccountID: res.NameID},
		Attributes: values, NameIDFormat: res.NameIDFormat,
	}
	sent := profile.Email
	profile, err := p.mapProfile(ctx, id)
	if err != nil {
		return s.refuse(string(ErrMappingFailed.Code), ErrMappingFailed.Message)
	}
	if profile.Email = js.ToLower(profile.Email); profile.Email == "" {
		if sent != "" {
			log.ErrorContext(ctx, "Config.MapProfile refused the address that the SAML provider sent")
		} else {
			log.ErrorContext(ctx, "the SAML assertion has no address: let the provider send it in an attribute or in a NameID with the format "+saml.NameIDEmail+", set SAMLMapping.Email, or set the address in Config.MapProfile")
		}
		return ErrMissingUserInfo
	}
	profile.Name = cmp.Or(profile.Name, profile.Email)
	info["id"], info["email"], info["name"], info["emailVerified"] = profile.Subject, profile.Email, profile.Name, profile.EmailVerified
	if delete(info, "image"); profile.Image != "" {
		info["image"] = profile.Image
	}

	callback := s.success
	if !hasTarget {
		callback = s.r.BaseURL()
	}
	session, err := p.authenticate(ctx, s.r, &authentication{
		provider: s.provider, reference: ref, identity: id,
		signIn: betterauth.ExternalSignIn{
			Identity: &betterauth.ExternalIdentity{Profile: profile, Account: betterauth.Account{
				ProviderID: s.providerID, AccountID: res.NameID, AccessToken: new(""), RefreshToken: new(""),
			}},
			CallbackURL:   callback,
			DisableSignUp: p.config.DisableImplicitSignUp && !st.RequestSignUp,
			Source:        betterauth.ProvisioningSource{Method: betterauth.MethodSAML},
		},
	})
	if e, ok := errors.AsType[*betterauth.OAuthError](err); ok {
		return betterauth.Redirect(withParams(callback, "error", string(e.Code)))
	}
	if e, ok := errors.AsType[*betterauth.Error](err); ok && string(e.Code) != "" {
		return s.refuse(string(e.Code), e.Message)
	}
	if err != nil {
		return err
	}
	in := Provisioning{User: &session.User, UserInfo: info, Provider: s.provider}
	if err := p.provision(ctx, in, session.Created, attributes); err != nil {
		return err
	}
	if err := s.r.StartSession(ctx, &session.SessionUser); err != nil {
		return err
	}
	if p.config.SAML.SingleLogout {
		p.rememberSAMLSession(ctx, s.providerID, res, &session.Session)
	}
	return betterauth.Redirect(s.success)
}
