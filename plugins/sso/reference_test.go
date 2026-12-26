package sso

import (
	"encoding/json/v2"
	"os"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

type referenceRow struct {
	ID             string  `json:"id"`
	ProviderID     string  `json:"providerId"`
	Issuer         string  `json:"issuer"`
	Domain         string  `json:"domain"`
	DomainVerified *bool   `json:"domainVerified"`
	OrganizationID *string `json:"organizationId"`
	OIDCConfig     *string `json:"oidcConfig"`
	SAMLConfig     *string `json:"samlConfig"`
}

func (r *referenceRow) provider() (*Plugin, *Provider) {
	p := &Plugin{}
	out := &Provider{ID: r.ID, ProviderID: r.ProviderID, Issuer: r.Issuer, Domain: r.Domain, OrganizationID: r.OrganizationID, OIDCConfig: r.OIDCConfig, SAMLConfig: r.SAMLConfig}
	if r.DomainVerified != nil {
		p.config.DomainVerification.Enabled, out.Extra = true, db.Values{verifiedColumn: *r.DomainVerified}
	}
	return p, out
}

// TestReferenceVectors compares with the TypeScript plugin, so that a flow may
// begin at one server and end at the other.
func TestReferenceVectors(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/references.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors map[string]struct {
		Row       referenceRow `json:"row"`
		Reference Reference    `json:"reference"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for name, v := range vectors {
		p, provider := v.Row.provider()
		got, err := p.reference(provider)
		if err != nil || *got != v.Reference {
			t.Errorf("%s: %+v, want %+v, error %v", name, got, v.Reference, err)
		}
		if other, ok := seen[v.Reference.Fingerprint]; ok {
			t.Errorf("%s and %s have the same fingerprint", name, other)
		}
		seen[v.Reference.Fingerprint] = name
	}
	if len(seen) < 9 {
		t.Errorf("%d vectors", len(seen))
	}
}

// TestReferenceChanges covers what ends a flow that is under way.
func TestReferenceChanges(t *testing.T) {
	t.Parallel()
	const oidc = `{"clientId":"c","clientSecret":"s","tokenEndpoint":"https://a.example.com/t"}`
	const saml = `{"entryPoint":"e","cert":"c","privateKey":"k","idpMetadata":{"privateKey":"k","privateKeyPass":"k","encPrivateKey":"k","encPrivateKeyPass":"k"},"spMetadata":{"privateKey":"k","privateKeyPass":"k","encPrivateKey":"k","encPrivateKeyPass":"k"}}`
	base := func() *Provider {
		return &Provider{ID: "row", ProviderID: "corp", Issuer: "i", Domain: "d", OIDCConfig: new(oidc), SAMLConfig: new(saml)}
	}
	p := &Plugin{}
	ref, err := p.reference(base())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		change func(*Provider)
		same   bool
	}{
		"nothing": {func(*Provider) {}, true},
		"client secret": {func(p *Provider) {
			p.OIDCConfig = new(`{"clientId":"c","clientSecret":"new","tokenEndpoint":"https://a.example.com/t"}`)
		}, true},
		"order of members": {func(p *Provider) { p.OIDCConfig = new(`{"tokenEndpoint":"https://a.example.com/t", "clientId":"c"}`) }, true},
		"private keys": {func(p *Provider) {
			p.SAMLConfig = new(`{"entryPoint":"e","cert":"c","privateKey":"n","idpMetadata":{"privateKey":"n","privateKeyPass":"n","encPrivateKey":"n","encPrivateKeyPass":"n"},"spMetadata":{"privateKey":"n","privateKeyPass":"n","encPrivateKey":"n","encPrivateKeyPass":"n"}}`)
		}, true},
		"token endpoint": {func(p *Provider) { p.OIDCConfig = new(`{"clientId":"c","tokenEndpoint":"https://b.example.com/t"}`) }, false},
		"entry point": {func(p *Provider) {
			p.SAMLConfig = new(`{"entryPoint":"x","cert":"c","idpMetadata":{},"spMetadata":{}}`)
		}, false},
		"certificate": {func(p *Provider) {
			p.SAMLConfig = new(`{"entryPoint":"e","cert":"x","idpMetadata":{},"spMetadata":{}}`)
		}, false},
		"row":          {func(p *Provider) { p.ID = "other" }, false},
		"configured":   {func(p *Provider) { p.ID = "" }, false},
		"provider id":  {func(p *Provider) { p.ProviderID = "other" }, false},
		"issuer":       {func(p *Provider) { p.Issuer = "x" }, false},
		"organization": {func(p *Provider) { p.OrganizationID = new("o") }, false},
	} {
		provider := base()
		c.change(provider)
		if same, err := p.current(provider, ref); err != nil || same != c.same {
			t.Errorf("%s: same %v, error %v", name, same, err)
		}
	}
}

func TestParseReference(t *testing.T) {
	t.Parallel()
	source := map[string]any{"type": "persisted", "recordId": "r"}
	valid := map[string]any{"providerId": "p", "source": source, "authenticationConfigurationFingerprint": "f"}
	if got := parseReference(valid); got == nil || *got != (Reference{"p", ReferenceSource{"persisted", "r"}, "f"}) {
		t.Errorf("reference %+v", got)
	}
	for name, v := range map[string]any{
		"nothing": nil, "text": "x", "only an id": map[string]any{"providerId": "p"},
		"no id":          map[string]any{"source": source, "authenticationConfigurationFingerprint": "f"},
		"no fingerprint": map[string]any{"providerId": "p", "source": source},
		"no row":         map[string]any{"providerId": "p", "source": map[string]any{"type": "persisted"}, "authenticationConfigurationFingerprint": "f"},
		"other source":   map[string]any{"providerId": "p", "source": map[string]any{"type": "x"}, "authenticationConfigurationFingerprint": "f"},
	} {
		if got := parseReference(v); got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
