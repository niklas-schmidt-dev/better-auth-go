package sso

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// referenceKey is the member of OAuthState.ServerData that ties a flow to the
// provider it began with.
const referenceKey = "ssoProviderReference"

// Reference names the exact state of a provider that a flow was started with. If
// the provider changes before the user returns, the flow ends: otherwise the new
// configuration could vouch for a user the old one has authenticated.
//
// It is only meaningful during a flow. Do not store it.
type Reference struct {
	ProviderID string          `json:"providerId"`
	Source     ReferenceSource `json:"source"`
	// Fingerprint is a hash of the configuration without its secrets, which may be
	// changed at any time.
	Fingerprint string `json:"authenticationConfigurationFingerprint"`
}

// ReferenceSource says where the provider is configured.
type ReferenceSource struct {
	// Type is "configured" for code or "persisted" for the database.
	Type     string `json:"type"`
	RecordID string `json:"recordId,omitzero"`
}

// reference returns the reference to the current state of a provider.
func (p *Plugin) reference(provider *Provider) (*Reference, error) {
	content := map[string]any{"domain": provider.Domain, "issuer": provider.Issuer}
	source := ReferenceSource{Type: "configured"}
	if provider.ID != "" {
		source = ReferenceSource{Type: "persisted", RecordID: provider.ID}
		content["organizationId"] = nil
		if provider.OrganizationID != nil {
			content["organizationId"] = *provider.OrganizationID
		}
	}
	if p.config.DomainVerification.Enabled {
		content[verifiedColumn] = provider.Extra[verifiedColumn]
	}
	oidc, err := rawConfig(provider.OIDCConfig)
	if err != nil {
		return nil, err
	}
	if oidc != nil {
		delete(oidc, "clientSecret")
		content["oidcConfig"] = oidc
	}
	saml, err := rawConfig(provider.SAMLConfig)
	if err != nil {
		return nil, err
	}
	if saml != nil {
		delete(saml, "privateKey")
		idp, _ := saml["idpMetadata"].(map[string]any)
		saml["idpMetadata"] = withoutKeys(idp)
		if sp, ok := saml["spMetadata"].(map[string]any); ok {
			saml["spMetadata"] = withoutKeys(sp)
		} else {
			delete(saml, "spMetadata")
		}
		content["samlConfig"] = saml
	}
	var b strings.Builder
	if err := canonical(&b, content); err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(b.String()))
	return &Reference{ProviderID: provider.ProviderID, Source: source, Fingerprint: base64.RawURLEncoding.EncodeToString(sum[:])}, nil
}

func withoutKeys(m map[string]any) map[string]any {
	c := map[string]any{}
	for name, v := range m {
		switch name {
		case "privateKey", "privateKeyPass", "encPrivateKey", "encPrivateKeyPass":
		default:
			c[name] = v
		}
	}
	return c
}

// rawConfig returns a stored configuration with all its members.
func rawConfig(text *string) (map[string]any, error) {
	if text == nil || *text == "" {
		return nil, nil
	}
	v, err := jsonx.Decode([]byte(*text))
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		return nil, errors.New("sso: stored provider configuration is not valid")
	}
	return m, nil
}

// canonical writes JSON with sorted members.
func canonical(b *strings.Builder, v any) error {
	switch v := v.(type) {
	case map[string]any:
		b.WriteByte('{')
		for i, name := range slices.Sorted(maps.Keys(v)) {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := canonical(b, name); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := canonical(b, v[name]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := canonical(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	default:
		text, err := jsonx.Marshal(v)
		if err != nil {
			return err
		}
		b.Write(text)
	}
	return nil
}

// parseReference reads a reference from the data of a flow. It is nil if there
// is none or it is malformed.
func parseReference(v any) *Reference {
	b, err := jsonx.Marshal(v)
	if err != nil {
		return nil
	}
	ref := new(Reference)
	if jsonx.Unmarshal(b, ref) != nil || ref.ProviderID == "" || ref.Fingerprint == "" {
		return nil
	}
	switch ref.Source.Type {
	case "configured":
		ref.Source.RecordID = ""
	case "persisted":
		if ref.Source.RecordID == "" {
			return nil
		}
	default:
		return nil
	}
	return ref
}

func (r *Reference) equal(other *Reference) bool {
	return r.ProviderID == other.ProviderID && r.Source == other.Source && secret.Equal(r.Fingerprint, other.Fingerprint)
}

// current reports whether the provider is still as it was when ref was made.
func (p *Plugin) current(provider *Provider, ref *Reference) (bool, error) {
	now, err := p.reference(provider)
	if err != nil {
		return false, err
	}
	return now.equal(ref), nil
}
