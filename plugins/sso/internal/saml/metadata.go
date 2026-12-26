package saml

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// Service is an endpoint in the metadata of an entity.
type Service struct {
	Binding  string
	Location string
}

// IdentityProvider is what a service provider knows about an identity provider.
// All of it is configured and therefore trusted.
type IdentityProvider struct {
	EntityID string
	// WantsSignedRequests is WantAuthnRequestsSigned.
	WantsSignedRequests bool
	// EncryptedAssertions demands that assertions are encrypted.
	EncryptedAssertions bool

	signOn, logout map[string]string // location by binding
	certificates   []string          // base64, for signatures
}

// IdentityProviderConfig describes an identity provider by hand.
type IdentityProviderConfig struct {
	EntityID            string
	SignOn, Logout      []Service
	Certificates        []string // PEM or base64
	WantsSignedRequests bool
}

// NewIdentityProvider checks c.
func NewIdentityProvider(c IdentityProviderConfig) (*IdentityProvider, error) {
	idp := &IdentityProvider{
		EntityID: c.EntityID, WantsSignedRequests: c.WantsSignedRequests,
		signOn: byBinding(c.SignOn), logout: byBinding(c.Logout),
	}
	if len(c.SignOn) == 0 {
		return nil, errors.New("saml: the identity provider has no single sign-on service")
	}
	for _, certificate := range c.Certificates {
		body, err := certificateBody(certificate)
		if err != nil {
			return nil, err
		}
		idp.certificates = append(idp.certificates, body)
	}
	return idp, nil
}

func byBinding(services []Service) map[string]string {
	m := map[string]string{}
	for _, s := range services {
		if _, ok := m[s.Binding]; !ok {
			m[s.Binding] = s.Location
		}
	}
	return m
}

// ParseIdentityProvider reads the metadata of an identity provider.
func ParseIdentityProvider(metadata string) (*IdentityProvider, error) {
	root, err := parse([]byte(metadata))
	if err != nil {
		return nil, err
	}
	if root.Tag != "EntityDescriptor" || attr(root, "entityID") == "" {
		return nil, errors.New("saml: the metadata of the identity provider has no EntityDescriptor with an entityID")
	}
	idp := &IdentityProvider{EntityID: attr(root, "entityID")}
	var signOn, logout []Service
	for _, t := range root.Child {
		role, ok := t.(*etree.Element)
		if !ok || !strings.Contains(role.Tag, "SSODescriptor") {
			continue
		}
		logout = append(logout, services(role, "SingleLogoutService")...)
		for key := range named(role, "KeyDescriptor") {
			// A key for encryption must never verify a signature.
			if use := attr(key, "use"); use != "" && use != "signing" {
				continue
			}
			for info := range named(key, "KeyInfo") {
				for data := range named(info, "X509Data") {
					for certificate := range named(data, "X509Certificate") {
						body, err := certificateBody(text(certificate))
						if err != nil {
							return nil, err
						}
						idp.certificates = append(idp.certificates, body)
					}
				}
			}
		}
		if role.Tag == "IDPSSODescriptor" {
			signOn = append(signOn, services(role, "SingleSignOnService")...)
			idp.WantsSignedRequests = idp.WantsSignedRequests || attr(role, "WantAuthnRequestsSigned") == "true"
		}
	}
	idp.signOn, idp.logout = byBinding(signOn), byBinding(logout)
	return idp, nil
}

func services(role *etree.Element, name string) []Service {
	var out []Service
	for e := range named(role, name) {
		out = append(out, Service{attr(e, "Binding"), attr(e, "Location")})
	}
	return out
}

// SignOnURL returns the single sign-on service for a binding, or "".
func (idp *IdentityProvider) SignOnURL(binding string) string { return idp.signOn[binding] }

// SigningCertificates returns the certificates for signatures as base64 text.
func (idp *IdentityProvider) SigningCertificates() []string { return slices.Clone(idp.certificates) }

// ServiceProvider is this server in its role towards one identity provider.
type ServiceProvider struct {
	ServiceProviderConfig

	// SignsRequests is AuthnRequestsSigned.
	SignsRequests bool

	metadata     string
	nameIDFormat string
	consumer     string   // where responses are asked for
	consumers    []string // where they may be sent
	logout       []string
}

// ServiceProviderConfig describes a service provider.
type ServiceProviderConfig struct {
	EntityID string
	// Audience is accepted in assertions besides EntityID.
	Audience string
	// ConsumerURL is the assertion consumer service for the POST binding, and
	// LogoutURL the single logout service, which may be empty.
	ConsumerURL, LogoutURL string
	SignRequests           bool
	WantAssertionsSigned   bool
	NameIDFormat           string
	// Metadata replaces everything above but Audience.
	Metadata string

	// SigningKey and DecryptionKey are RSA keys in PEM.
	SigningKey, SigningPassphrase       string
	DecryptionKey, DecryptionPassphrase string

	ClockSkew time.Duration
	Policy    Policy
	Log       *slog.Logger
}

// NewServiceProvider checks c.
func NewServiceProvider(c ServiceProviderConfig) (*ServiceProvider, error) {
	sp := &ServiceProvider{ServiceProviderConfig: c, metadata: c.Metadata}
	sp.Log = cmp.Or(c.Log, slog.Default())
	if c.Metadata == "" {
		sp.SignsRequests, sp.nameIDFormat = c.SignRequests, cmp.Or(c.NameIDFormat, NameIDEmail)
		sp.consumer, sp.consumers = c.ConsumerURL, []string{c.ConsumerURL}
		if c.LogoutURL != "" {
			sp.logout = []string{c.LogoutURL}
		}
		sp.metadata = sp.describe()
		return sp, nil
	}
	root, err := parse([]byte(c.Metadata))
	if err != nil {
		return nil, err
	}
	sp.EntityID = attr(root, "entityID")
	for role := range named(root, "SPSSODescriptor") {
		sp.SignsRequests = sp.SignsRequests || attr(role, "AuthnRequestsSigned") == "true"
		for format := range named(role, "NameIDFormat") {
			sp.nameIDFormat = cmp.Or(sp.nameIDFormat, text(format))
		}
		for _, s := range services(role, "AssertionConsumerService") {
			if sp.consumers = append(sp.consumers, s.Location); s.Binding == BindingPost {
				sp.consumer = s.Location
			}
		}
		for _, s := range services(role, "SingleLogoutService") {
			sp.logout = append(sp.logout, s.Location)
		}
	}
	return sp, nil
}

// Metadata returns the document that identity providers are configured with.
func (sp *ServiceProvider) Metadata() string { return sp.metadata }

func (sp *ServiceProvider) describe() string {
	var b builder
	b.open("EntityDescriptor", "entityID", sp.EntityID, "xmlns", nsMetadata, "xmlns:assertion", nsAssertion, "xmlns:ds", nsDSig)
	b.open("SPSSODescriptor", "AuthnRequestsSigned", strconv.FormatBool(sp.SignRequests),
		"WantAssertionsSigned", strconv.FormatBool(sp.WantAssertionsSigned), "protocolSupportEnumeration", nsProtocol)
	b.leaf("NameIDFormat", sp.nameIDFormat)
	if sp.LogoutURL != "" {
		b.empty("SingleLogoutService", "Binding", BindingPost, "Location", sp.LogoutURL)
		b.empty("SingleLogoutService", "Binding", BindingRedirect, "Location", sp.LogoutURL)
	}
	b.empty("AssertionConsumerService", "index", "0", "Binding", BindingPost, "Location", sp.ConsumerURL)
	b.close("SPSSODescriptor")
	b.close("EntityDescriptor")
	return b.String()
}

// ServiceProviderMetadata is what decides about security in the metadata of a
// service provider.
type ServiceProviderMetadata struct {
	EntityID             string
	NameIDFormats        []string
	ConsumerURLs         []string // with the POST binding
	WantAssertionsSigned bool
}

// ParseServiceProvider reads the metadata of a service provider. It refuses
// documents in which the relevant elements are in an unusual place or namespace,
// since identity providers might read them differently.
func ParseServiceProvider(metadata string) (*ServiceProviderMetadata, error) {
	root, err := parse([]byte(metadata))
	if err != nil {
		return nil, err
	}
	if !is(root, nsMetadata, "EntityDescriptor") {
		return nil, errors.New("saml: no EntityDescriptor")
	}
	m := &ServiceProviderMetadata{EntityID: strings.TrimSpace(attr(root, "entityID"))}
	if m.EntityID == "" {
		return nil, errors.New("saml: no entityID")
	}
	roles := slices.Collect(children(root, nsMetadata, "SPSSODescriptor"))
	if len(roles) == 0 {
		return nil, errors.New("saml: no SPSSODescriptor")
	}
	for e := range descendants(root) {
		misplaced := false
		switch e.Tag {
		case "EntityDescriptor":
			misplaced = e != root
		case "SPSSODescriptor":
			misplaced = !slices.Contains(roles, e)
		case "AssertionConsumerService", "NameIDFormat":
			misplaced = !is(e, nsMetadata, e.Tag) || !slices.Contains(roles, e.Parent())
		}
		if misplaced {
			return nil, fmt.Errorf("saml: %s has an unexpected namespace or position", e.Tag)
		}
	}
	for _, role := range roles {
		signed, err := parseBool(role, "WantAssertionsSigned")
		if err != nil {
			return nil, err
		}
		m.WantAssertionsSigned = m.WantAssertionsSigned || signed
		for e := range children(role, nsMetadata, "NameIDFormat") {
			if format := strings.TrimSpace(text(e)); format != "" && !slices.Contains(m.NameIDFormats, format) {
				m.NameIDFormats = append(m.NameIDFormats, format)
			}
		}
		for e := range children(role, nsMetadata, "AssertionConsumerService") {
			if attr(e, "Binding") != BindingPost {
				continue
			}
			location := strings.TrimSpace(attr(e, "Location"))
			if !IsHTTPURL(location) || strings.Contains(location, "#") {
				return nil, errors.New("saml: the POST AssertionConsumerService is no http URL without a fragment")
			}
			if !slices.Contains(m.ConsumerURLs, location) {
				m.ConsumerURLs = append(m.ConsumerURLs, location)
			}
		}
	}
	return m, nil
}

// parseBool reads an xs:boolean. A missing attribute is false.
func parseBool(e *etree.Element, name string) (bool, error) {
	value, ok := lookup(e, name)
	if !ok {
		return false, nil
	}
	switch strings.TrimSpace(value) {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	}
	return false, fmt.Errorf("saml: %s is no boolean", name)
}

// IsHTTPURL reports whether s is an absolute http or https URL.
func IsHTTPURL(s string) bool {
	u, err := netx.ParseURL(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https")
}
