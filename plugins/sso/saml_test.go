package sso_test

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/samltest"
)

const acsPath = "/sso/saml2/sp/acs/"

// flow is a sign-in that waits for the answer of the SAML provider.
type flow struct {
	s        *server
	provider string
	received samltest.Received
	relay    string // what the provider sends back
}

// begin starts a sign-in with the provider "saml", unless in says otherwise.
func (s *server) begin(t *testing.T, in object) *flow {
	t.Helper()
	in = merge(object{"providerId": "saml", "newUserCallbackURL": nil}, in)
	r := samltest.Receive(t, signIn(t, s.Client(), in), "SAMLRequest")
	return &flow{s, in["providerId"].(string), r, r.RelayState}
}

// unsolicited is what a provider sends that starts the sign-in itself.
func (s *server) unsolicited(provider string) *flow { return &flow{s: s, provider: provider} }

// answer returns a response that is right in every way.
func (f *flow) answer() samltest.Answer {
	return samltest.Answer{ACS: home + "/api/auth" + acsPath + f.provider, Audience: entityID, InResponseTo: f.received.ID}
}

// post delivers the response like a browser does. It comes from the site of the
// provider, so there are no cookies.
func (f *flow) post(t *testing.T, a samltest.Answer) (*betterauthtest.Client, *betterauthtest.Reply) {
	t.Helper()
	return f.send(t, f.s.saml.Respond(t, a))
}

func (f *flow) send(t *testing.T, response string) (*betterauthtest.Client, *betterauthtest.Reply) {
	t.Helper()
	browser := f.s.Client()
	form := url.Values{"SAMLResponse": {response}}
	if f.relay != "" {
		form.Set("RelayState", f.relay)
	}
	return browser, browser.Post(t, acsPath+f.provider, form, crossSite)
}

func crossSite(r *http.Request) {
	r.Header.Set("Origin", "https://saml.example.com")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
}

// withSAML starts a server with the provider "saml".
func withSAML(t *testing.T, c sso.Config, config object, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	s := start(t, c, configure...)
	s.register(t, s.samlInput(config, nil))
	return s
}

func TestSAMLSignIn(t *testing.T) {
	t.Parallel()
	s := withSAML(t, sso.Config{}, object{"mapping": object{"email": "email", "firstName": "givenName", "lastName": "surname"}})
	f := s.begin(t, nil)
	a := f.answer()
	a.NameID, a.Attributes = "Employee-42", [][2]string{{"email", "Grace@Example.com"}, {"givenName", "Grace"}, {"surname", "Hopper"}}
	browser, r := f.post(t, a)
	if r.Want(t, 302).Location() != "/dashboard" || signedIn(t, browser) != "grace@example.com" {
		t.Fatalf("ended at %s", r.Location())
	}
	account, err := s.DB().First[betterauth.Account](t.Context(), db.Eq("providerId", "saml"))
	if err != nil || account.AccountID != "Employee-42" {
		t.Fatalf("account %+v, error %v", account, err)
	}
	u, err := s.Users.Get(t.Context(), account.UserID)
	if err != nil || u.Name != "Grace Hopper" || u.EmailVerified {
		t.Errorf("user %+v, error %v", u, err)
	}
	f = s.begin(t, object{"callbackURL": "/again"})
	a.ACS, a.InResponseTo = f.answer().ACS, f.received.ID
	if _, r := f.post(t, a); r.Location() != "/again" {
		t.Errorf("ended at %s", r.Location())
	}
	if n := s.count[betterauth.User](t); n != 2 {
		t.Errorf("%d users", n)
	}
	// The answer of the first flow is used up, and so are its records.
	if n := s.count[betterauth.Verification](t, db.HasPrefix("identifier", "saml-authn-request:")); n != 0 {
		t.Errorf("%d requests are still open", n)
	}
}

// TestSAMLResponses covers what a response must fulfill. Every case differs from
// a valid flow in one point.
func TestSAMLResponses(t *testing.T) {
	t.Parallel()
	other, unknownIDP := samltest.OtherKey(), samltest.New()
	unknownIDP.EntityID = "https://evil.example.com"
	replace := func(old, with string) func(string) string {
		return func(xml string) string {
			if !strings.Contains(xml, old) {
				t.Errorf("%q is missing", old)
			}
			return strings.ReplaceAll(xml, old, with)
		}
	}
	const invalid = "Invalid SAML response"
	const missing = "Unable to extract user ID or email from SAML response. Map an email attribute, or create a placeholder with `mapProfileToUser`."
	for name, c := range map[string]struct {
		config            sso.SAMLOptions
		saml              object
		change            func(*samltest.Answer)
		code, description string // "" for success
	}{
		"valid":                   {},
		"signed response":         {change: func(a *samltest.Answer) { a.Sign = []samltest.Part{samltest.Response} }},
		"both signed":             {change: func(a *samltest.Answer) { a.Sign = []samltest.Part{samltest.Assertion, samltest.Response} }},
		"unsigned":                {change: func(a *samltest.Answer) { a.Unsigned = true }, code: "saml_error", description: invalid},
		"signed by somebody else": {change: func(a *samltest.Answer) { a.SignWith.Key = other }, code: "saml_error", description: invalid},
		"changed address":         {change: func(a *samltest.Answer) { a.Tamper = replace("ada@example.com", "eve@example.com") }, code: "saml_error", description: invalid},
		"changed name":            {change: func(a *samltest.Answer) { a.Tamper = replace(">Lovelace<", ">Byron<") }, code: "saml_error", description: invalid},
		"another issuer": {change: func(a *samltest.Answer) {
			a.Edit = replace(">https://saml.example.com/metadata<", ">https://evil.example.com<")
		}, code: "saml_error", description: invalid},
		"another audience":            {change: func(a *samltest.Answer) { a.Audience = "https://other.example.com" }, code: "saml_error", description: invalid},
		"configured audience":         {saml: object{"audience": "urn:corp"}, change: func(a *samltest.Answer) { a.Audience = "urn:corp" }},
		"not the configured audience": {saml: object{"audience": "urn:corp"}, code: "invalid_saml_response", description: "Audience mismatch"},
		"another recipient":           {change: func(a *samltest.Answer) { a.Edit = replace(`Recipient="`+home, `Recipient="https://other.example.com`) }, code: "saml_error", description: invalid},
		"another destination": {change: func(a *samltest.Answer) {
			a.Edit = replace(`Destination="`+home, `Destination="https://other.example.com`)
		}, code: "saml_error", description: invalid},
		"expired within the skew": {change: func(a *samltest.Answer) { a.NotBefore, a.NotOnOrAfter = -10*time.Minute, -2*time.Minute }},
		"expired":                 {change: func(a *samltest.Answer) { a.NotBefore, a.NotOnOrAfter = -10*time.Minute, -6*time.Minute }, code: "saml_error", description: invalid},
		"early within the skew":   {change: func(a *samltest.Answer) { a.NotBefore, a.NotOnOrAfter = 2*time.Minute, 10*time.Minute }},
		"too early":               {change: func(a *samltest.Answer) { a.NotBefore, a.NotOnOrAfter = 6*time.Minute, 10*time.Minute }, code: "saml_error", description: invalid},
		"small skew":              {config: sso.SAMLOptions{Leeway: time.Minute}, change: func(a *samltest.Answer) { a.NotBefore, a.NotOnOrAfter = -10*time.Minute, -2*time.Minute }, code: "saml_error", description: invalid},
		"no skew":                 {config: sso.SAMLOptions{Leeway: -1}, change: func(a *samltest.Answer) { a.NotBefore, a.NotOnOrAfter = -10*time.Minute, -time.Second }, code: "saml_error", description: invalid},
		"no times":                {change: func(a *samltest.Answer) { a.NoConditionTimes = true }},
		"no times, but required":  {config: sso.SAMLOptions{RequireTimestamps: true}, change: func(a *samltest.Answer) { a.NoConditionTimes = true }, code: "saml_error", description: "SAML assertion missing required timestamp conditions"},
		"required times":          {config: sso.SAMLOptions{RequireTimestamps: true}},
		"response signature only": {saml: object{"wantAssertionsSigned": true}, change: func(a *samltest.Answer) { a.Sign = []samltest.Part{samltest.Response} }, code: "invalid_saml_response", description: "SAML assertion signature is required"},
		"response signature and a foreign one in the assertion": {saml: object{"wantAssertionsSigned": true}, change: func(a *samltest.Answer) {
			a.Sign, a.Edit = []samltest.Part{samltest.Response}, replace("</saml:Assertion>", `<x:Signature xmlns:x="urn:example"/></saml:Assertion>`)
		}, code: "invalid_saml_response", description: "SAML assertion signature is required"},
		"response signature and an empty one in the assertion": {saml: object{"wantAssertionsSigned": true}, change: func(a *samltest.Answer) {
			a.Sign, a.Edit = []samltest.Part{samltest.Response}, replace("</saml:Assertion>", `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/></saml:Assertion>`)
		}, code: "invalid_saml_response", description: "SAML assertion signature is required"},
		"both signed, as required":      {saml: object{"wantAssertionsSigned": true}, change: func(a *samltest.Answer) { a.Sign = []samltest.Part{samltest.Assertion, samltest.Response} }},
		"required assertion signature":  {saml: object{"wantAssertionsSigned": true}},
		"SHA-1":                         {change: func(a *samltest.Answer) { a.SignWith.SHA1 = true }},
		"SHA-1, but refused":            {config: sso.SAMLOptions{Algorithms: sso.AlgorithmPolicy{Deprecated: sso.RejectDeprecated}}, change: func(a *samltest.Answer) { a.SignWith.SHA1 = true }, code: "saml_deprecated_algorithm", description: "SAML response uses deprecated signature algorithm: " + samltest.RSASHA1 + ". Please configure your IdP to use SHA-256 or stronger."},
		"SHA-256 when SHA-1 is refused": {config: sso.SAMLOptions{Algorithms: sso.AlgorithmPolicy{Deprecated: sso.RejectDeprecated}}},
		"no user":                       {change: func(a *samltest.Answer) { a.Edit = replace("ada@example.com", "") }, code: "missing_user_info", description: missing},
		"no name for the user": {change: func(a *samltest.Answer) {
			a.Edit = func(xml string) string {
				from, to := strings.Index(xml, "<saml:NameID"), strings.Index(xml, "</saml:NameID>")
				return xml[:from] + strings.TrimPrefix(xml[to:], "</saml:NameID>")
			}
		}, code: "missing_user_info", description: missing},
		"two assertions": {change: func(a *samltest.Answer) {
			a.Edit = func(xml string) string {
				from, to := strings.Index(xml, "<saml:Assertion"), strings.Index(xml, "</samlp:Response>")
				return xml[:to] + strings.Replace(xml[from:to], `ID="_a`, `ID="_b`, 1) + xml[to:]
			}
		}, code: "saml_multiple_assertions", description: "SAML response contains 2 assertions, expected exactly 1"},
		"no assertion": {change: func(a *samltest.Answer) {
			a.Sign, a.Edit = []samltest.Part{samltest.Response}, func(xml string) string {
				from, to := strings.Index(xml, "<saml:Assertion"), strings.Index(xml, "</samlp:Response>")
				return xml[:from] + xml[to:]
			}
		}, code: "saml_no_assertion", description: "SAML response contains no assertions"},
		"failed status": {change: func(a *samltest.Answer) { a.Edit = replace("status:Success", "status:Responder") }, code: "saml_error", description: invalid},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := withSAML(t, sso.Config{SAML: c.config}, c.saml)
			f := s.begin(t, nil)
			a := f.answer()
			if c.change != nil {
				c.change(&a)
			}
			browser, r := f.post(t, a)
			if c.code == "" {
				if r.Want(t, 302).Location() != "/dashboard" || signedIn(t, browser) != "ada@example.com" {
					t.Errorf("ended at %s", r.Location())
				}
				return
			}
			wantFailure(t, r.Want(t, 302).Location(), c.code, c.description)
			if n := s.count[betterauth.Account](t, db.Eq("providerId", "saml")); n != 0 || signedIn(t, browser) != "" {
				t.Errorf("%d accounts", n)
			}
		})
	}
}

func TestSAMLEncryptedAssertion(t *testing.T) {
	t.Parallel()
	sp := samltest.SPKey()
	metadata := func(certificate string) string {
		return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="` + entityID + `"><md:SPSSODescriptor WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + certificate +
			`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:AssertionConsumerService index="0" Binding="` + samltest.Post + `" Location="` + home + `/api/auth` + acsPath + `saml"/></md:SPSSODescriptor></md:EntityDescriptor>`
	}
	s := start(t, sso.Config{})
	s.register(t, s.samlInput(object{
		"wantAssertionsSigned": true, "idpMetadata": object{"metadata": s.saml.Metadata(), "isAssertionEncrypted": true},
		"spMetadata": object{"metadata": metadata(sp.Body()), "isAssertionEncrypted": true, "encPrivateKey": sp.PEM},
	}, nil))
	f := s.begin(t, nil)
	a := f.answer()
	a.EncryptFor = sp
	if browser, r := f.post(t, a); r.Location() != "/dashboard" || signedIn(t, browser) != "ada@example.com" {
		t.Errorf("ended at %s", r.Location())
	}
	// The signature around the encrypted assertion does not replace its own.
	f = s.begin(t, nil)
	a = f.answer()
	a.EncryptFor, a.Unsigned, a.SignEncrypted = sp, true, true
	_, r := f.post(t, a)
	wantFailure(t, r.Location(), "invalid_saml_response", "SAML assertion signature is required")
	// The checks of the content also apply after decryption.
	f = s.begin(t, nil)
	a = f.answer()
	a.EncryptFor, a.Audience = sp, "https://other.example.com"
	_, r = f.post(t, a)
	wantFailure(t, r.Location(), "saml_error", "Invalid SAML response")
	f = s.begin(t, nil)
	a = f.answer()
	a.EncryptFor = samltest.OtherKey()
	_, r = f.post(t, a)
	wantFailure(t, r.Location(), "saml_error", "Invalid SAML response")
}

// TestSAMLCustomMetadata covers documents that the application brings itself.
func TestSAMLCustomMetadata(t *testing.T) {
	t.Parallel()
	const namespace = `xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:x="urn:example"`
	consumer := `<md:AssertionConsumerService index="0" Binding="` + samltest.Post + `" Location="https://proxy.example.com/acs"/>`
	document := func(attributes, content string) string {
		return `<md:EntityDescriptor ` + namespace + ` entityID="` + entityID + `"><md:SPSSODescriptor protocolSupportEnumeration="x"` + attributes + `>` + content + `</md:SPSSODescriptor></md:EntityDescriptor>`
	}
	for name, c := range map[string]struct {
		metadata string
		acs      string // the recipient, by default that of the document
		sign     samltest.Part
		code     string
	}{
		"response signature":       {metadata: document(` WantAssertionsSigned="false"`, consumer), sign: samltest.Response},
		"numeric false":            {metadata: document(` WantAssertionsSigned="0"`, consumer), sign: samltest.Response},
		"wants a signed assertion": {metadata: document(` WantAssertionsSigned="true"`, consumer), sign: samltest.Response, code: "invalid_saml_response"},
		"numeric true":             {metadata: document(` WantAssertionsSigned="1"`, consumer), sign: samltest.Response, code: "invalid_saml_response"},
		"has a signed assertion":   {metadata: document(` WantAssertionsSigned="1"`, consumer), sign: samltest.Assertion},
		"another recipient":        {metadata: document("", consumer), acs: "https://other.example.com/acs", sign: samltest.Assertion, code: "saml_error"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := withSAML(t, sso.Config{}, object{"spMetadata": object{"metadata": c.metadata}})
			f := s.begin(t, nil)
			a := f.answer()
			a.Sign, a.ACS = []samltest.Part{c.sign}, cmp.Or(c.acs, "https://proxy.example.com/acs")
			_, r := f.post(t, a)
			if code, _ := failure(t, r.Want(t, 302).Location()); code != c.code {
				t.Errorf("ended at %s", r.Location())
			}
		})
	}

	// Documents that were stored before they were checked are refused as well.
	for name, metadata := range map[string]string{
		"boolean in capitals":         document(` WantAssertionsSigned="TRUE"`, consumer),
		"no namespace":                strings.ReplaceAll(document("", consumer), "md:", ""),
		"foreign root":                `<x:EntityDescriptor ` + namespace + `>` + document("", consumer) + `</x:EntityDescriptor>`,
		"foreign descriptor":          `<md:EntityDescriptor ` + namespace + ` entityID="x"><x:SPSSODescriptor>` + consumer + `</x:SPSSODescriptor></md:EntityDescriptor>`,
		"foreign endpoint":            document("", strings.Replace(consumer, "md:", "x:", 1)),
		"foreign before own endpoint": document("", strings.Replace(consumer, "md:", "x:", 1)+consumer),
		"foreign format":              document("", `<x:NameIDFormat>x</x:NameIDFormat>`+consumer),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := withSAML(t, sso.Config{}, nil)
			f := s.begin(t, nil)
			c := stored(t, s.provider(t, "saml").SAMLConfig)
			c["spMetadata"] = object{"metadata": metadata}
			s.change(t, "saml", db.Patch{"samlConfig": string(marshal(t, c))})
			_, r := f.post(t, f.answer())
			wantFailure(t, r.Want(t, 302).Location(), "saml_invalid_sp_metadata", "Invalid SAML service provider metadata")
		})
	}
}

func TestSAMLRequestBinding(t *testing.T) {
	t.Parallel()
	const invalid = "invalid_saml_response"
	for name, c := range map[string]struct {
		config            sso.SAMLOptions
		change            func(*testing.T, *flow, *samltest.Answer)
		code, description string
	}{
		"unknown request": {change: func(_ *testing.T, _ *flow, a *samltest.Answer) { a.InResponseTo = "_unknown" }, code: invalid, description: "Unknown or expired request ID"},
		"no request":      {change: func(_ *testing.T, _ *flow, a *samltest.Answer) { a.InResponseTo = "" }, code: "unsolicited_response", description: "IdP-initiated SSO not allowed"},
		"nobody asked": {change: func(_ *testing.T, f *flow, a *samltest.Answer) {
			f.relay, a.InResponseTo = "", ""
		}, code: "unsolicited_response", description: "IdP-initiated SSO not allowed"},
		"nobody asked, but allowed": {config: sso.SAMLOptions{AllowIDPInitiated: true}, change: func(_ *testing.T, f *flow, a *samltest.Answer) {
			f.relay, a.InResponseTo = "", ""
		}},
		"unknown request, although unsolicited ones are allowed": {config: sso.SAMLOptions{AllowIDPInitiated: true}, change: func(_ *testing.T, _ *flow, a *samltest.Answer) {
			a.InResponseTo = "_unknown"
		}, code: invalid, description: "Unknown or expired request ID"},
		"validation is off": {config: sso.SAMLOptions{DisableRequestValidation: true}, change: func(_ *testing.T, _ *flow, a *samltest.Answer) { a.InResponseTo = "_unknown" }},
		"broken state":      {change: func(_ *testing.T, f *flow, _ *samltest.Answer) { f.relay = "broken" }, code: "invalid_state", description: "invalid_or_expired_relay_state"},
		"broken state, validation is off": {config: sso.SAMLOptions{DisableRequestValidation: true}, change: func(_ *testing.T, f *flow, _ *samltest.Answer) {
			f.relay = "broken"
		}, code: "invalid_state", description: "invalid_or_expired_relay_state"},
		"unsolicited with a broken state": {config: sso.SAMLOptions{AllowIDPInitiated: true}, change: func(_ *testing.T, f *flow, a *samltest.Answer) {
			f.relay, a.InResponseTo = "https://evil.example.com", ""
		}, code: "invalid_state", description: "invalid_or_expired_relay_state"},
		"no state": {change: func(_ *testing.T, f *flow, _ *samltest.Answer) { f.relay = "" }},
		"state of another provider": {change: func(t *testing.T, f *flow, _ *samltest.Answer) {
			f.s.SignIn(t).Post(t, "/sso/register", f.s.samlInput(nil, object{"providerId": "other"})).Want(t, 200)
			f.relay = f.s.begin(t, object{"providerId": "other"}).relay
		}, code: "invalid_state", description: "sso_provider_reference_mismatch"},
		"request to another provider": {change: func(t *testing.T, f *flow, a *samltest.Answer) {
			f.s.SignIn(t).Post(t, "/sso/register", f.s.samlInput(nil, object{"providerId": "other"})).Want(t, 200)
			a.InResponseTo = f.s.begin(t, object{"providerId": "other"}).received.ID
		}, code: invalid, description: "Provider mismatch"},
		"state without a provider": {change: func(t *testing.T, f *flow, _ *samltest.Answer) {
			v, err := f.s.Verifications.Get(t.Context(), "auth-state:"+f.relay)
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.s.Verifications.Update(t.Context(), v.Identifier, db.Patch{"value": strings.Replace(v.Value, "ssoProviderReference", "x", 1)})
			if err != nil {
				t.Fatal(err)
			}
		}, code: "invalid_state", description: "sso_provider_reference_missing_or_invalid"},
		"the provider changed": {change: func(t *testing.T, f *flow, _ *samltest.Answer) {
			f.s.change(t, "saml", db.Patch{"domain": "changed.example.com"})
		}, code: "invalid_state", description: "sso_provider_changed_during_authentication"},
		"the provider changed, no state": {change: func(t *testing.T, f *flow, _ *samltest.Answer) {
			f.s.change(t, "saml", db.Patch{"domain": "changed.example.com"})
			f.relay = ""
		}, code: "invalid_state", description: "sso_provider_changed_during_authentication"},
		"another row": {change: func(t *testing.T, f *flow, _ *samltest.Answer) {
			p := f.s.provider(t, "saml")
			if _, err := f.s.DB().Delete[sso.Provider](t.Context(), db.Eq("id", p.ID)); err != nil {
				t.Fatal(err)
			}
			p.ID = ""
			if err := f.s.DB().Insert(t.Context(), p); err != nil {
				t.Fatal(err)
			}
		}, code: "invalid_state", description: "sso_provider_changed_during_authentication"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := withSAML(t, sso.Config{SAML: c.config}, nil)
			f := s.begin(t, nil)
			a := f.answer()
			c.change(t, f, &a)
			browser, r := f.post(t, a)
			if c.code == "" {
				if signedIn(t, browser) != "ada@example.com" {
					t.Errorf("ended at %s", r.Want(t, 302).Location())
				}
				return
			}
			wantFailure(t, r.Want(t, 302).Location(), c.code, c.description)
			if signedIn(t, browser) != "" {
				t.Error("signed in")
			}
		})
	}
	t.Run("expired request", func(t *testing.T) {
		t.Parallel()
		s := withSAML(t, sso.Config{SAML: sso.SAMLOptions{RequestExpiresIn: time.Nanosecond}}, nil)
		f := s.begin(t, nil)
		_, r := f.post(t, f.answer())
		wantFailure(t, r.Location(), invalid, "Unknown or expired request ID")
	})
}

func TestSAMLReplay(t *testing.T) {
	t.Parallel()
	const used = "SAML assertion has already been used"
	t.Run("same response", func(t *testing.T) {
		t.Parallel()
		s := withSAML(t, sso.Config{}, nil)
		f := s.begin(t, nil)
		response := s.saml.Respond(t, f.answer())
		f.send(t, response)
		browser, r := f.send(t, response)
		// The request it answers is used up, too.
		if code, _ := failure(t, r.Location()); code != "invalid_saml_response" || signedIn(t, browser) != "" {
			t.Errorf("ended at %s", r.Location())
		}
	})
	t.Run("unsolicited", func(t *testing.T) {
		t.Parallel()
		s := withSAML(t, sso.Config{SAML: sso.SAMLOptions{AllowIDPInitiated: true}}, nil)
		s.SignIn(t).Post(t, "/sso/register", s.samlInput(nil, object{"providerId": "other"})).Want(t, 200)
		f := s.unsolicited("saml")
		a := f.answer()
		a.AssertionID = "_abc"
		xml := s.saml.XML(t, a)
		if browser, r := f.send(t, samltest.Encode(xml)); signedIn(t, browser) == "" {
			t.Fatalf("ended at %s", r.Location())
		}
		_, r := f.send(t, samltest.Encode(xml))
		wantFailure(t, r.Location(), "replay_detected", used)
		// Canonicalization turns the reference into the letter, so the signature
		// holds.
		_, r = f.send(t, samltest.Encode(strings.Replace(xml, ` ID="_abc"`, ` ID="_&#97;b&#x63;"`, 1)))
		wantFailure(t, r.Location(), "replay_detected", used)
		_, r = f.send(t, "\n "+samltest.Encode(xml)+"\n")
		wantFailure(t, r.Location(), "replay_detected", used)
	})
	for name, options := range map[string]sso.SAMLOptions{"concurrent": {}, "concurrent without request validation": {DisableRequestValidation: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := withSAML(t, sso.Config{SAML: options}, nil)
			f := s.begin(t, nil)
			if options.DisableRequestValidation {
				f.relay = ""
			}
			response := s.saml.Respond(t, f.answer())
			before := s.count[betterauth.Session](t)
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() { f.send(t, response) })
			}
			wg.Wait()
			if n := s.count[betterauth.Session](t) - before; n != 1 {
				t.Errorf("%d sessions", n)
			}
		})
	}
	t.Run("in secondary storage", func(t *testing.T) {
		t.Parallel()
		s := withSAML(t, sso.Config{SAML: sso.SAMLOptions{DisableRequestValidation: true}}, nil, func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() })
		f := s.begin(t, nil)
		response := s.saml.Respond(t, f.answer())
		if browser, r := f.send(t, response); signedIn(t, browser) == "" {
			t.Errorf("ended at %s", r.Location())
		}
		f.relay = ""
		_, r := f.send(t, response)
		wantFailure(t, r.Location(), "replay_detected", used)
	})
	t.Run("remembered for as long as it is valid", func(t *testing.T) {
		t.Parallel()
		s := withSAML(t, sso.Config{}, nil)
		f := s.begin(t, nil)
		a := f.answer()
		a.NotOnOrAfter, a.AssertionID = 3*time.Hour, "_long"
		f.post(t, a)
		v, err := s.Verifications.Get(t.Context(), "saml-used-assertion:_long")
		if want := time.Now().Add(3*time.Hour + 5*time.Minute); err != nil || v.ExpiresAt.Sub(want).Abs() > time.Minute {
			t.Errorf("expires at %v, want %v, error %v", v.ExpiresAt, want, err)
		}
	})
}

// TestSAMLTargets covers where a user goes.
func TestSAMLTargets(t *testing.T) {
	t.Parallel()
	const app = "https://app.example.com"
	for name, c := range map[string]struct {
		global   string
		provider object
		in       object // nil if the provider starts the sign-in
		relay    string
		success  string
		failure  string
	}{
		"callbackURL":                 {in: object{"callbackURL": "/x"}, provider: object{"idpInitiatedCallbackUrl": "/y"}, global: "/z", success: "/x", failure: "/failed"},
		"callbackURL of another site": {in: object{"callbackURL": app + "/x", "errorCallbackURL": app + "/e?a=b#c"}, success: app + "/x", failure: app + "/e"},
		"no error URL":                {in: object{"callbackURL": "/x", "errorCallbackURL": nil}, success: "/x", failure: home + "/api/auth/error"},
		"provider level":              {provider: object{"idpInitiatedCallbackUrl": app + "/y"}, global: "/z", success: app + "/y", failure: app + "/y"},
		"plugin level":                {global: app + "/z", success: app + "/z", failure: app + "/z"},
		"configured callback":         {success: "/from-config", failure: "/from-config"},
		"nothing":                     {provider: object{"callbackUrl": nil}, success: home, failure: home},
		"another site":                {provider: object{"callbackUrl": nil}, global: "https://attacker.example.org/x", success: home, failure: home},
		"backslash":                   {provider: object{"idpInitiatedCallbackUrl": `/\evil.example.org`}, success: "/from-config", failure: "/from-config"},
		"two slashes":                 {provider: object{"idpInitiatedCallbackUrl": "//evil.example.org"}, success: "/from-config", failure: "/from-config"},
		"encoded slash":               {provider: object{"idpInitiatedCallbackUrl": "/%2fevil.example.org"}, success: "/from-config", failure: "/from-config"},
		"encoded backslash":           {provider: object{"idpInitiatedCallbackUrl": "/%5cevil.example.org"}, success: "/from-config", failure: "/from-config"},
		"back to the endpoint":        {provider: object{"idpInitiatedCallbackUrl": home + "/api/auth" + acsPath + "saml"}, success: "/from-config", failure: "/from-config"},
		"same path on another site":   {provider: object{"idpInitiatedCallbackUrl": app + "/api/auth" + acsPath + "saml"}, success: app + "/api/auth" + acsPath + "saml", failure: app + "/api/auth" + acsPath + "saml"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, sso.Config{SAML: sso.SAMLOptions{AllowIDPInitiated: true, IDPInitiatedCallbackURL: c.global}})
			// The registration refuses some of them already.
			s.register(t, s.samlInput(nil, nil))
			config := stored(t, s.provider(t, "saml").SAMLConfig)
			s.change(t, "saml", db.Patch{"samlConfig": string(marshal(t, given(merge(config, c.provider))))})
			run := func(t *testing.T, broken bool) string {
				t.Helper()
				f := s.unsolicited("saml")
				if c.in != nil {
					f = s.begin(t, c.in)
				}
				response := s.saml.Respond(t, f.answer())
				if broken {
					response = "garbage!"
				}
				_, r := f.send(t, response)
				return r.Want(t, 302).Location()
			}
			if got := run(t, false); got != c.success {
				t.Errorf("success ends at %s, want %s", got, c.success)
			}
			got := run(t, true)
			u, err := url.Parse(got)
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			u.RawQuery, u.Fragment = "", ""
			if strings.TrimSuffix(u.String(), "/") != c.failure || q.Get("error") != "saml_invalid_encoding" {
				t.Errorf("failure ends at %s, want %s", got, c.failure)
			}
			if name == "callbackURL of another site" && !strings.HasPrefix(got, app+"/e?a=b&error=") || name == "callbackURL of another site" && !strings.HasSuffix(got, "#c") {
				t.Errorf("the query or the fragment is lost: %s", got)
			}
		})
	}
}

// TestSAMLVisit covers browsers that open the endpoint, for example with the back
// button.
func TestSAMLVisit(t *testing.T) {
	t.Parallel()
	s := withSAML(t, sso.Config{}, nil)
	const path = acsPath + "saml"
	if got := s.Client().Get(t, path).Want(t, 302).Location(); got != home+"/error?error=invalid_request" {
		t.Errorf("ended at %s", got)
	}
	owner := s.SignIn(t)
	for relay, want := range map[string]string{
		"": home, "/dashboard": "/dashboard", "https://app.example.com/x": "https://app.example.com/x",
		"https://evil.example.org": home, "//evil.example.org": home, "javascript:alert(1)": home, home + "/api/auth" + path: home, "dashboard": home,
	} {
		if got := owner.Get(t, path+"?RelayState="+url.QueryEscape(relay)).Want(t, 302).Location(); got != want {
			t.Errorf("%q ends at %s, want %s", relay, got, want)
		}
	}
	if r := s.Client().Post(t, path, url.Values{"SAMLResponse": {""}}).Want(t, 400); r.Message() != "SAMLResponse is required for POST requests" {
		t.Errorf("message %q", r.Message())
	}
}

func TestSAMLUnknownProvider(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(nil)}, SAML: sso.SAMLOptions{MaxResponseSize: 5000, IDPInitiatedCallbackURL: "/global"}})
	for _, id := range []string{"unknown", "corp"} {
		f := s.unsolicited(id)
		if _, r := f.post(t, f.answer()); r.Want(t, 404).Message() != "No SAML provider found" {
			t.Errorf("%s: message %q", id, r.Message())
		}
		// The size is checked before anything else.
		_, r := f.send(t, strings.Repeat("A", 5001))
		wantFailure(t, r.Want(t, 302).Location(), "saml_error", "SAML response exceeds maximum allowed size (5000 bytes)")
		if !strings.HasPrefix(r.Location(), "/global?") {
			t.Errorf("ended at %s", r.Location())
		}
		s.Client().Get(t, "/sso/saml2/sp/metadata?providerId="+id).Want(t, map[string]int{"unknown": 404, "corp": 400}[id])
	}
}

// TestSAMLBrokenLookup covers an error page that cannot come from the provider.
func TestSAMLBrokenLookup(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{SAML: sso.SAMLOptions{MaxResponseSize: 16, IDPInitiatedCallbackURL: "/global"}})
	s.register(t, s.samlInput(object{"idpInitiatedCallbackUrl": "/provider"}, nil))
	if _, r := s.unsolicited("saml").send(t, strings.Repeat("A", 17)); !strings.HasPrefix(r.Want(t, 302).Location(), "/provider?") {
		t.Errorf("ended at %s", r.Location())
	}
	s.change(t, "saml", db.Patch{"samlConfig": "{broken"})
	if _, r := s.unsolicited("saml").send(t, strings.Repeat("A", 17)); !strings.HasPrefix(r.Want(t, 302).Location(), "/global?") {
		t.Errorf("ended at %s", r.Location())
	}
}

func TestSAMLOrigins(t *testing.T) {
	t.Parallel()
	s := withSAML(t, sso.Config{SAML: sso.SAMLOptions{SingleLogout: true}}, nil)
	elsewhere := func(r *http.Request) {
		crossSite(r)
		r.Header.Set("Origin", "https://idp.unknown.example.org")
		r.Header.Set("Cookie", "x=y")
	}
	f := s.begin(t, nil)
	form := url.Values{"SAMLResponse": {s.saml.Respond(t, f.answer())}, "RelayState": {f.relay}}
	if r := s.Client().Post(t, acsPath+"saml", form, elsewhere).Want(t, 302); r.Location() != "/dashboard" {
		t.Errorf("ended at %s", r.Location())
	}
	s.Client().Post(t, "/sso/saml2/sp/slo/saml", url.Values{"SAMLRequest": {"x"}}, elsewhere).Want(t, 400)
	s.Client().Get(t, "/sso/saml2/sp/metadata?providerId=saml", elsewhere).Want(t, 200)
	s.Client().Post(t, "/sign-up/email", object{"name": "x", "email": "x@example.com", "password": "password1234"}, elsewhere).Want(t, 403)
	s.SignIn(t).Post(t, "/sso/register", oidc(nil, nil), func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.org") }).Want(t, 403)
}

func TestSAMLMetadata(t *testing.T) {
	t.Parallel()
	configuredSAML := func(s *samltest.IDP) sso.ConfiguredProvider {
		return sso.ConfiguredProvider{ID: "code", Domain: "code.example.com", SAML: &sso.SAMLConfig{Issuer: "urn:code", IDP: sso.SAMLIdentityProvider{Metadata: s.Metadata()}}}
	}
	for _, logout := range []bool{false, true} {
		s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configuredSAML(samltest.New())}, SAML: sso.SAMLOptions{SingleLogout: logout}})
		s.register(t, s.samlInput(object{"wantAssertionsSigned": true}, nil))
		for id, entity := range map[string]string{"saml": entityID, "code": "urn:code"} {
			r := s.Client().Get(t, "/sso/saml2/sp/metadata?providerId="+id).Want(t, 200)
			body := string(r.Body)
			if r.Header.Get("Content-Type") != "application/xml" || !strings.Contains(body, `entityID="`+entity+`"`) || !strings.Contains(body, `Location="`+home+`/api/auth`+acsPath+id+`"`) {
				t.Errorf("%s: %s", id, body)
			}
			if strings.Contains(body, `WantAssertionsSigned="true"`) != (id == "saml") {
				t.Errorf("%s: wrong policy in %s", id, body)
			}
			if got := strings.Contains(body, "SingleLogoutService") && strings.Contains(body, home+"/api/auth/sso/saml2/sp/slo/"+id); got != logout {
				t.Errorf("%s: logout service %v, want %v", id, got, logout)
			}
		}
	}
	s := withSAML(t, sso.Config{}, object{"spMetadata": object{"metadata": `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="own"><md:SPSSODescriptor><md:AssertionConsumerService Binding="` + samltest.Post + `" Location="https://x.example.com/acs"/></md:SPSSODescriptor></md:EntityDescriptor>`}})
	if r := s.Client().Get(t, "/sso/saml2/sp/metadata?providerId=saml"); !strings.Contains(string(r.Body), `entityID="own"`) {
		t.Errorf("metadata %s", r.Body)
	}
}

func TestAuthnRequest(t *testing.T) {
	t.Parallel()
	key := samltest.SPKey()
	s := start(t, sso.Config{})
	s.saml.WantsSignedRequests = true
	s.register(t, s.samlInput(object{"authnRequestsSigned": true, "privateKey": key.PEM, "identifierFormat": samltest.Email}, nil))
	u := signIn(t, s.Client(), object{"providerId": "saml"})
	r := samltest.Receive(t, u, "SAMLRequest")
	for _, want := range []string{
		`AssertionConsumerServiceURL="` + home + `/api/auth` + acsPath + `saml"`, `Destination="` + s.saml.SignOnURL + `"`, ">" + entityID + "<", `Format="` + samltest.Email + `"`,
	} {
		if !strings.Contains(r.XML, want) {
			t.Errorf("%s is missing in %s", want, r.XML)
		}
	}
	// The signature is over the query as it is sent (SAML bindings 3.4.4.1).
	_, raw, _ := strings.Cut(u, "?")
	content, _, ok := strings.Cut(raw, "&Signature=")
	if !ok || r.Query.Get("SigAlg") != samltest.RSASHA256 || !strings.Contains(content, "&RelayState=") {
		t.Fatalf("query %s", raw)
	}
	signature, err := base64.StdEncoding.DecodeString(r.Query.Get("Signature"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	if err := rsa.VerifyPKCS1v15(&key.Private.PublicKey, crypto.SHA256, sum[:], signature); err != nil {
		t.Error(err)
	}

	unsigned := withSAML(t, sso.Config{}, nil)
	u = signIn(t, unsigned.Client(), object{"providerId": "saml"})
	if q := query(t, u); q.Has("Signature") || q.Has("SigAlg") {
		t.Errorf("query %v", q)
	}
	for name, c := range map[string]struct {
		in, config object
		message    string
	}{
		"no key":            {nil, object{"authnRequestsSigned": true}, "authnRequestsSigned is enabled but no privateKey provided in spMetadata or samlConfig"},
		"no callbackURL":    {object{"callbackURL": nil}, nil, "[body.callbackURL] Invalid input: expected string, received undefined"},
		"additional params": {object{"additionalParams": object{"x": "y"}}, nil, "additionalParams is not supported for SAML providers; the SAML AuthnRequest is signed and cannot carry caller-supplied query parameters."},
	} {
		s := withSAML(t, sso.Config{}, c.config)
		in := given(merge(object{"providerId": "saml", "callbackURL": "/x"}, c.in))
		if r := s.Client().Post(t, "/sign-in/sso", in).Want(t, 400); !strings.HasSuffix(r.Message(), c.message) {
			t.Errorf("%s: message %q", name, r.Message())
		}
	}

	t.Run("not stored", func(t *testing.T) {
		s := withSAML(t, sso.Config{}, nil, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(_ context.Context, v *betterauth.Verification) error {
				if strings.HasPrefix(v.Identifier, "saml-authn-request:") {
					return betterauth.ErrCancelWrite
				}
				return nil
			}
		})
		if r := s.Client().Post(t, "/sign-in/sso", object{"providerId": "saml", "callbackURL": "/x"}).Want(t, 500); r.Code() != "FAILED_TO_CREATE_VERIFICATION" {
			t.Errorf("code %q", r.Code())
		}
	})
	t.Run("indented key", func(t *testing.T) {
		s := start(t, sso.Config{})
		s.saml.WantsSignedRequests = true
		s.register(t, s.samlInput(object{"authnRequestsSigned": true, "privateKey": "\n\t\t" + strings.ReplaceAll(key.PEM, "\n", "\n\t\t")}, nil))
		f := s.begin(t, nil)
		if browser, r := f.post(t, f.answer()); signedIn(t, browser) == "" {
			t.Errorf("ended at %s", r.Location())
		}
	})
}

func TestSAMLSignUpRules(t *testing.T) {
	t.Parallel()
	s := withSAML(t, sso.Config{DisableImplicitSignUp: true, SAML: sso.SAMLOptions{AllowIDPInitiated: true}}, nil)
	f := s.begin(t, nil)
	if _, r := f.post(t, f.answer()); r.Location() != "/dashboard?error=signup_disabled" {
		t.Errorf("ended at %s", r.Location())
	}
	f = s.unsolicited("saml")
	if _, r := f.post(t, f.answer()); r.Location() != "/from-config?error=signup_disabled" {
		t.Errorf("ended at %s", r.Location())
	}
	f = s.begin(t, object{"requestSignUp": true})
	if browser, r := f.post(t, f.answer()); r.Location() != "/dashboard?error=signup_disabled" || signedIn(t, browser) != "" {
		t.Errorf("a requested sign-up ended at %s", r.Location())
	}
}

func TestSAMLAccountTakeover(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		config   sso.Config
		mapping  object
		verified bool
		linked   bool
	}{
		"nothing vouches for the address": {},
		"verified domain":                 {config: sso.Config{DomainVerification: sso.DomainVerification{Enabled: true}}, verified: true, linked: true},
		"trusted attribute":               {config: sso.Config{TrustEmailVerified: true}, mapping: object{"email": "email", "emailVerified": "ok"}, linked: true},
		"untrusted attribute":             {mapping: object{"email": "email", "emailVerified": "ok"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, c.config)
			config := object{}
			if c.mapping != nil {
				config["mapping"] = c.mapping
			}
			s.register(t, s.samlInput(config, nil))
			if c.verified {
				s.change(t, "saml", db.Patch{"domainVerified": true})
			}
			s.user(t, "ada@example.com")
			s.verify(t, "ada@example.com")
			f := s.begin(t, nil)
			a := f.answer()
			a.Attributes = [][2]string{{"email", "ada@example.com"}, {"ok", "true"}}
			browser, r := f.post(t, a)
			if want := map[bool]string{true: "/dashboard", false: "/dashboard?error=account_not_linked"}[c.linked]; r.Location() != want || (signedIn(t, browser) != "") != c.linked {
				t.Errorf("ended at %s", r.Location())
			}
		})
	}
}

func TestUnverifiedDomain(t *testing.T) {
	t.Parallel()
	s := withSAML(t, sso.Config{DomainVerification: sso.DomainVerification{Enabled: true}, SAML: sso.SAMLOptions{AllowIDPInitiated: true}}, nil)
	s.SignIn(t).Post(t, "/sso/register", oidc(nil, nil)).Want(t, 200)
	// A flow that the provider starts gets no further either.
	c := stored(t, s.provider(t, "corp").OIDCConfig)
	c["allowIdpInitiated"] = true
	s.change(t, "corp", db.Patch{"oidcConfig": string(marshal(t, c))})
	browser := s.Client()
	if r := browser.Follow(t, "/sso/callback/corp?code=x").Want(t, 401); r.Message() != "Provider domain has not been verified" || signedIn(t, browser) != "" {
		t.Errorf("message %q", r.Message())
	}
	for _, id := range []string{"corp", "saml"} {
		if r := s.Client().Post(t, "/sign-in/sso", object{"providerId": id, "callbackURL": "/x"}).Want(t, 401); r.Message() != "Provider domain has not been verified" {
			t.Errorf("message %q", r.Message())
		}
	}
	f := s.unsolicited("saml")
	if _, r := f.post(t, f.answer()); r.Want(t, 401).Message() != "Provider domain has not been verified" {
		t.Errorf("message %q", r.Message())
	}
}

func TestSAMLProvisionUser(t *testing.T) {
	t.Parallel()
	for _, always := range []bool{false, true} {
		var seen betterauthtest.Recorder[sso.Provisioning]
		s := withSAML(t, sso.Config{
			ProvisionOnEverySignIn: always,
			ProvisionUser:          func(ctx context.Context, p sso.Provisioning) error { return seen.Record(ctx, p) },
		}, object{"mapping": object{"email": "email", "extraFields": object{"team": "groups", "image": "photo"}}})
		for range 2 {
			f := s.begin(t, nil)
			a := f.answer()
			a.Attributes = [][2]string{{"email", "ada@example.com"}, {"givenName", "Ada"}, {"groups", "math"}, {"photo", "https://x.example.com/p"}}
			f.post(t, a)
		}
		p := seen.All()[0]
		equalJSON(t, p.UserInfo, object{"id": "ada@example.com", "email": "ada@example.com", "emailVerified": false, "name": "Ada", "team": "math", "image": "https://x.example.com/p"})
		if p.Tokens != nil || *p.User.Image != "https://x.example.com/p" || p.Provider.ProviderID != "saml" {
			t.Errorf("provisioning %+v", p)
		}
		if want := map[bool]int{false: 1, true: 2}[always]; seen.Len() != want {
			t.Errorf("%d calls, want %d", seen.Len(), want)
		}
	}
}

func TestSAMLResolveUser(t *testing.T) {
	t.Parallel()
	var selected string
	var seen betterauthtest.Recorder[sso.Identity]
	s := withSAML(t, sso.Config{DisableImplicitSignUp: true, ResolveUser: func(ctx context.Context, id sso.Identity) (sso.Resolution, error) {
		return sso.Resolution{UserID: selected}, seen.Record(ctx, id)
	}}, nil)
	u := s.employee(t, "directory@example.com")
	selected = u.ID
	f := s.begin(t, nil)
	if browser, r := f.post(t, f.answer()); r.Location() != "/dashboard" || signedIn(t, browser) != "directory@example.com" {
		t.Errorf("ended at %s", r.Location())
	}
	id := seen.Last(t)
	if id.Protocol != "saml" || id.ProviderID != "saml" || id.Account != (sso.IdentityKey{Issuer: s.saml.EntityID, AccountID: "ada@example.com"}) ||
		id.Attributes["surname"][0] != "Lovelace" || id.IDTokenClaims != nil || id.Reference.Source != (sso.ReferenceSource{Type: "persisted", RecordID: s.provider(t, "saml").ID}) {
		t.Errorf("identity %+v", id)
	}
	if n := s.count[betterauth.User](t, db.Eq("email", "ada@example.com")); n != 0 {
		t.Error("the address created a user")
	}

	for name, c := range map[string]struct {
		decide func() (sso.Resolution, error)
		cancel bool
		code   string
	}{
		"refusal": {func() (sso.Resolution, error) {
			return sso.Resolution{Refusal: &sso.Refusal{Code: "directory_access_denied", Message: "Directory access denied"}}, nil
		}, false, "directory_access_denied"},
		"error":   {func() (sso.Resolution, error) { return sso.Resolution{}, errors.New("down") }, false, "SSO_USER_RESOLUTION_FAILED"},
		"account": {func() (sso.Resolution, error) { return sso.Resolution{}, nil }, true, "unable_to_create_user"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var s *server
			var marker string
			s = withSAML(t, sso.Config{ResolveUser: func(ctx context.Context, _ sso.Identity) (sso.Resolution, error) {
				if _, err := s.Users.Update(ctx, marker, db.Patch{"name": "must roll back"}); err != nil {
					t.Error(err)
				}
				return c.decide()
			}}, nil, func(b *betterauth.Config) {
				b.DatabaseHooks.Account.BeforeCreate = func(_ context.Context, a *betterauth.Account) error {
					if c.cancel && a.ProviderID == "saml" {
						return betterauth.ErrCancelWrite
					}
					return nil
				}
			})
			marker = s.employee(t, "marker@example.com").ID
			f := s.begin(t, nil)
			browser, r := f.post(t, f.answer())
			if code, _ := failure(t, r.Location()); code != c.code || signedIn(t, browser) != "" {
				t.Errorf("ended at %s", r.Location())
			}
			if u, err := s.Users.Get(t.Context(), marker); err != nil || u.Name != "Provisioned" {
				t.Errorf("user %+v, error %v", u, err)
			}
			if n := s.count[betterauth.User](t); n != 2 {
				t.Errorf("%d users", n)
			}
		})
	}
}

// TestSAMLCertificateRotation covers a key that is replaced while a user is at
// the provider.
func TestSAMLCertificateRotation(t *testing.T) {
	t.Parallel()
	both := []string{samltest.OtherKey().Certificate, samltest.IDPKey().Certificate}
	for name, c := range map[string]struct{ config object }{
		"top level":   {object{"cert": both, "idpMetadata": object{"entityID": "https://saml.example.com/metadata"}}},
		"idpMetadata": {object{"idpMetadata": object{"entityID": "https://saml.example.com/metadata", "cert": both}}},
	} {
		for key, signer := range map[string]*samltest.Key{"old": samltest.IDPKey(), "new": samltest.OtherKey()} {
			for _, noInfo := range []bool{false, true} {
				s := withSAML(t, sso.Config{}, c.config)
				f := s.begin(t, nil)
				a := f.answer()
				a.SignWith = samltest.SignOptions{Key: signer, NoKeyInfo: noInfo}
				if browser, r := f.post(t, a); signedIn(t, browser) == "" {
					t.Errorf("%s, %s key, key info %v: ended at %s", name, key, !noInfo, r.Location())
				}
			}
		}
	}
}

func TestIdentityProviderEntityID(t *testing.T) {
	t.Parallel()
	c := &sso.SAMLConfig{Issuer: "https://sp.example.com", IDP: sso.SAMLIdentityProvider{EntityID: "https://idp.example.com/metadata"}}
	if got, err := c.IdentityProviderEntityID(); err != nil || got != "https://idp.example.com/metadata" {
		t.Errorf("%q, error %v", got, err)
	}
	c = &sso.SAMLConfig{Issuer: "https://sp.example.com", EntryPoint: "https://ignored.example.com", IDP: sso.SAMLIdentityProvider{Metadata: samltest.New().Metadata()}}
	if got, err := c.IdentityProviderEntityID(); err != nil || got != "https://saml.example.com/metadata" {
		t.Errorf("%q, error %v", got, err)
	}
	c = &sso.SAMLConfig{Issuer: "https://sp.example.com"}
	if got, err := c.IdentityProviderEntityID(); err == nil {
		t.Errorf("%q without a name", got)
	}
}

// TestProviderChangesDuringSAML covers a provider that changes after its
// response was checked and before the account is linked.
func TestProviderChangesDuringSAML(t *testing.T) {
	t.Parallel()
	database, configure := newProbe(t)
	s := withSAML(t, sso.Config{}, object{"cert": samltest.IDPKey().Certificate, "idpMetadata": object{"entityID": samltest.New().EntityID}}, configure)
	f := s.begin(t, nil)
	*database.inserting = func(table string) error {
		if table == "verification" { // the used assertion, the last thing before
			*database.inserting = nil
			c := stored(t, s.provider(t, "saml").SAMLConfig)
			c["cert"] = samltest.OtherKey().Certificate
			s.change(t, "saml", db.Patch{"samlConfig": string(marshal(t, c))})
		}
		return nil
	}
	browser, r := f.post(t, f.answer())
	wantFailure(t, r.Want(t, 302).Location(), "SSO_PROVIDER_CHANGED", "SSO provider changed while account linking was in progress")
	if n := s.count[betterauth.Account](t, db.Eq("providerId", "saml")); n != 0 || signedIn(t, browser) != "" {
		t.Errorf("%d accounts", n)
	}
}

func TestSAMLConfiguredProvider(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{{ID: "code", Domain: "example.com", SAML: &sso.SAMLConfig{
		Issuer: entityID, IDP: sso.SAMLIdentityProvider{Metadata: samltest.New().Metadata()}, Mapping: &sso.SAMLMapping{Email: "email"},
	}}}})
	for _, in := range []object{{"providerId": "code"}, {"providerId": "code", "email": "ada@example.com"}, {"providerId": "code", "domain": "example.com"}} {
		f := s.begin(t, in)
		if browser, r := f.post(t, f.answer()); r.Location() != "/dashboard" || signedIn(t, browser) != "ada@example.com" {
			t.Errorf("%v ends at %s", in, r.Location())
		}
	}
}

func TestSAMLDefaultLimits(t *testing.T) {
	t.Parallel()
	s := withSAML(t, sso.Config{}, nil)
	f := s.begin(t, nil)
	if _, r := f.send(t, strings.Repeat("A", 256<<10)); strings.Contains(r.Location(), "exceeds") {
		t.Errorf("ended at %s", r.Location())
	}
	f = s.begin(t, nil)
	_, r := f.send(t, strings.Repeat("A", 256<<10+1))
	wantFailure(t, r.Location(), "saml_error", "SAML response exceeds maximum allowed size (262144 bytes)")
}

// TestRenamedColumns covers an application with its own names for the table and
// its columns.
func TestRenamedColumns(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{Table: db.TableOptions{Name: "sso_provider", Columns: map[string]string{
		"issuer": "the_issuer", "oidcConfig": "oidc_config", "samlConfig": "saml_config", "userId": "user_id", "providerId": "provider_id", "organizationId": "organization_id", "domain": "the_domain",
	}}}, withOrganizations)
	owner := s.register(t, s.samlInput(nil, nil))
	owner.Post(t, "/sso/register", oidc(nil, nil)).Want(t, 200)
	f := s.begin(t, nil)
	if browser, r := f.post(t, f.answer()); signedIn(t, browser) == "" {
		t.Errorf("ended at %s", r.Location())
	}
	if l := owner.Get(t, "/sso/providers").Want(t, 200).Decode[sso.ProviderList](t); len(l.Providers) != 2 || l.Providers[0].Issuer == "" {
		t.Errorf("providers %+v", l)
	}
	if browser, target := s.complete(t, object{"providerId": "corp"}); signedIn(t, browser) != "" || !strings.Contains(target, "not+linked") { // the address is taken
		t.Errorf("ended at %s", target)
	}
}
