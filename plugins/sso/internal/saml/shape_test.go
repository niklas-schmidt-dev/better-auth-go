package saml_test

import (
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/saml"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/samltest"
)

// TestSignedShapes covers messages whose signature is valid, made by the
// identity provider or with its key, but that must not be accepted.
func TestSignedShapes(t *testing.T) {
	t.Parallel()
	const acs, entity = "https://sp.example.com/acs", "https://sp.example.com"
	idp := samltest.New()
	peer, err := saml.ParseIdentityProvider(idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	sp, err := saml.NewServiceProvider(saml.ServiceProviderConfig{EntityID: entity, ConsumerURL: acs, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	edit := func(old, with string) func(string) string {
		return func(xml string) string {
			if !strings.Contains(xml, old) {
				t.Fatalf("no %q", old)
			}
			return strings.Replace(xml, old, with, 1)
		}
	}
	const bearer = `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">`
	request := func(id string) samltest.Answer { return samltest.Answer{InResponseTo: id} }
	for name, c := range map[string]struct {
		a  samltest.Answer
		ok bool
	}{
		"regular":                                 {a: request("_1"), ok: true},
		"without a request":                       {ok: true},
		"no certificate in the signature":         {a: samltest.Answer{SignWith: samltest.SignOptions{NoKeyInfo: true}}, ok: true},
		"reference to another element":            {a: samltest.Answer{SignWith: samltest.SignOptions{URI: "#_other"}}},
		"reference to a document":                 {a: samltest.Answer{SignWith: samltest.SignOptions{URI: "https://evil.example.com/x"}}},
		"response as the whole document":          {a: samltest.Answer{Sign: []samltest.Part{samltest.Response}, SignWith: samltest.SignOptions{EmptyURI: true}}, ok: true},
		"assertion as the whole document":         {a: samltest.Answer{SignWith: samltest.SignOptions{EmptyURI: true}}},
		"missing transform":                       {a: samltest.Answer{SignWith: samltest.SignOptions{NoEnveloped: true}}},
		"signed by another key":                   {a: samltest.Answer{SignWith: samltest.SignOptions{Key: samltest.OtherKey()}}},
		"no audience":                             {a: samltest.Answer{Edit: edit(`<saml:AudienceRestriction><saml:Audience>`+entity+`</saml:Audience></saml:AudienceRestriction>`, "")}},
		"one audience of several":                 {a: samltest.Answer{Edit: edit(`<saml:Audience>`, `<saml:Audience>https://x.example.com</saml:Audience><saml:Audience>`)}, ok: true},
		"two restrictions, one for somebody else": {a: samltest.Answer{Edit: edit(`<saml:AudienceRestriction>`, `<saml:AudienceRestriction><saml:Audience>https://x.example.com</saml:Audience></saml:AudienceRestriction><saml:AudienceRestriction>`)}},
		"no confirmation":                         {a: samltest.Answer{Edit: edit(bearer, `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:sender-vouches">`)}},
		"confirmation without data":               {a: samltest.Answer{Edit: edit(bearer, `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/>`+bearer)}},
		"second confirmation for somebody else":   {a: samltest.Answer{Edit: edit(bearer, `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="https://x.example.com" NotOnOrAfter="2099-01-01T00:00:00Z"/></saml:SubjectConfirmation>`+bearer)}},
		"another certificate in the signature":    {a: samltest.Answer{Tamper: edit(samltest.IDPKey().Body(), samltest.OtherKey().Body())}},
		"confirmation has expired":                {a: samltest.Answer{Edit: edit(`<saml:SubjectConfirmationData NotOnOrAfter="`, `<saml:SubjectConfirmationData NotOnOrAfter="2020-01-01T00:00:00Z" Address="`)}},
		"confirmation is not valid yet":           {a: samltest.Answer{Edit: edit(`<saml:SubjectConfirmationData `, `<saml:SubjectConfirmationData NotBefore="2099-01-01T00:00:00Z" `)}},
		"no recipient":                            {a: samltest.Answer{Edit: edit(` Recipient="`+acs+`"`, "")}, ok: true}, // left to CheckBinding
		"signed request differs":                  {a: samltest.Answer{InResponseTo: "_1", Tamper: edit(`InResponseTo="_1"`, `InResponseTo="_2"`)}},
		"unsigned request":                        {a: samltest.Answer{Tamper: edit(` Destination="`, ` InResponseTo="_1" Destination="`)}},
		"unsigned request in a signed response":   {a: samltest.Answer{Sign: []samltest.Part{samltest.Response}, Edit: edit(` Destination="`, ` InResponseTo="_1" Destination="`)}, ok: true},
		"session has ended":                       {a: samltest.Answer{Edit: edit(`SessionIndex="`, `SessionNotOnOrAfter="2020-01-01T00:00:00Z" SessionIndex="`)}},
		"time that is none":                       {a: samltest.Answer{Edit: edit(`<saml:Conditions NotBefore="`, `<saml:Conditions NotBefore="yesterday`)}},
		"no times in the conditions":              {a: samltest.Answer{NoConditionTimes: true}, ok: true},
		"no times at all": {a: samltest.Answer{NoConditionTimes: true, Edit: func(xml string) string {
			return strings.Replace(xml, "SubjectConfirmationData NotOnOrAfter", "SubjectConfirmationData Address", 1)
		}}},
		"no id":                    {a: samltest.Answer{Edit: edit(`<saml:Assertion ID="`, `<saml:Assertion Other="`), SignWith: samltest.SignOptions{URI: "#"}}},
		"failed status":            {a: samltest.Answer{Tamper: edit("status:Success", "status:Responder")}},
		"no status":                {a: samltest.Answer{Tamper: edit("StatusCode Value", "Other Value")}},
		"only a start":             {a: samltest.Answer{NoConditionTimes: true, Edit: edit("<saml:Conditions", `<saml:Conditions NotBefore="2020-01-01T00:00:00Z"`)}, ok: true},
		"only a start, too early":  {a: samltest.Answer{NoConditionTimes: true, Edit: edit("<saml:Conditions", `<saml:Conditions NotBefore="2099-01-01T00:00:00Z"`)}},
		"only an end":              {a: samltest.Answer{NoConditionTimes: true, Edit: edit("<saml:Conditions", `<saml:Conditions NotOnOrAfter="2099-01-01T00:00:00.000Z"`)}, ok: true},
		"only an end, in the past": {a: samltest.Answer{NoConditionTimes: true, Edit: edit("<saml:Conditions", `<saml:Conditions NotOnOrAfter="2020-01-01T00:00:00Z"`)}},
		"only an end, no time":     {a: samltest.Answer{NoConditionTimes: true, Edit: edit("<saml:Conditions", `<saml:Conditions NotOnOrAfter="!@#$%"`)}},
		"empty times":              {a: samltest.Answer{NoConditionTimes: true, Edit: edit("<saml:Conditions", `<saml:Conditions NotBefore="" NotOnOrAfter=""`)}, ok: true},
		"other prefixes":           {a: samltest.Answer{Edit: strings.NewReplacer("xmlns:samlp=", "xmlns:custom=", "samlp:", "custom:", "xmlns:saml=", "xmlns:mine=", "saml:", "mine:").Replace}, ok: true},
		"foreign signature":        {a: samltest.Answer{Tamper: edit("</samlp:Response>", `<x:Signature xmlns:x="urn:example"/></samlp:Response>`)}, ok: true},
		"two names":                {a: samltest.Answer{Edit: edit("<saml:SubjectConfirmation ", "<saml:NameID>eve@example.com</saml:NameID><saml:SubjectConfirmation ")}},
		"both signed, response by another key": {a: samltest.Answer{Tamper: func(xml string) string {
			return idp.Sign(t, xml, samltest.Response, samltest.SignOptions{Key: samltest.OtherKey()})
		}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.a.ACS, c.a.Audience = acs, entity
			res, err := sp.ParseResponse(peer, idp.Respond(t, c.a), time.Now())
			if (err == nil) != c.ok || err != nil && !errors.Is(err, saml.ErrInvalid) {
				t.Fatalf("error %v", err)
			}
			if err == nil && res.NameID != "ada@example.com" {
				t.Errorf("name %q", res.NameID)
			}
		})
	}
}

// TestEncryptedKeyPlaces covers where the key of an encrypted assertion can be
// (XML Encryption 3.5).
func TestEncryptedKeyPlaces(t *testing.T) {
	t.Parallel()
	const acs, entity = "https://sp.example.com/acs", "https://sp.example.com"
	idp := samltest.New()
	peer, err := saml.ParseIdentityProvider(idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	peer.EncryptedAssertions = true
	sp, err := saml.NewServiceProvider(saml.ServiceProviderConfig{EntityID: entity, ConsumerURL: acs, DecryptionKey: samltest.SPKey().PEM, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	// move puts the key next to the data. info is what stays in its place.
	move := func(info, attributes string) func(string) string {
		return func(xml string) string {
			from, to := strings.Index(xml, "<xenc:EncryptedKey>"), strings.Index(xml, "</xenc:EncryptedKey>")
			if from < 0 {
				t.Fatal("no key")
			}
			key := xml[from+len("<xenc:EncryptedKey>") : to]
			xml = xml[:from] + info + xml[to+len("</xenc:EncryptedKey>"):]
			return strings.Replace(xml, "</saml:EncryptedAssertion>", `<xenc:EncryptedKey xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"`+attributes+`>`+key+"</xenc:EncryptedKey></saml:EncryptedAssertion>", 1)
		}
	}
	for name, c := range map[string]struct {
		edit func(string) string
		ok   bool
	}{
		"inside":               {nil, true},
		"next to it":           {move("", ""), true},
		"by reference":         {move(`<ds:RetrievalMethod URI="#_key"/>`, ` Id="_key"`), true},
		"by a wrong reference": {move(`<ds:RetrievalMethod URI="#_key"/>`, ` Id="_other"`), false},
		"none":                 {func(xml string) string { return strings.ReplaceAll(xml, "EncryptedKey", "Other") }, false},
		"no value": {func(xml string) string {
			return strings.ReplaceAll(strings.ReplaceAll(xml, "<xenc:CipherValue>", "<xenc:Other>"), "</xenc:CipherValue>", "</xenc:Other>")
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			res, err := sp.ParseResponse(peer, idp.Respond(t, samltest.Answer{ACS: acs, Audience: entity, EncryptFor: samltest.SPKey(), Tamper: c.edit}), time.Now())
			if (err == nil) != c.ok || err != nil && !errors.Is(err, saml.ErrInvalid) {
				t.Fatalf("error %v", err)
			}
			if err == nil && res.NameID != "ada@example.com" {
				t.Errorf("name %q", res.NameID)
			}
		})
	}
}

// TestAudienceAlias covers a name of this server besides its entity id.
func TestAudienceAlias(t *testing.T) {
	t.Parallel()
	idp := samltest.New()
	peer, err := saml.ParseIdentityProvider(idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	for audience, ok := range map[string]bool{"https://sp.example.com": true, "urn:alias": true, "urn:other": false, "": false} {
		sp, err := saml.NewServiceProvider(saml.ServiceProviderConfig{EntityID: "https://sp.example.com", Audience: "urn:alias", ConsumerURL: "https://sp.example.com/acs"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sp.ParseResponse(peer, idp.Respond(t, samltest.Answer{ACS: "https://sp.example.com/acs", Audience: audience}), time.Now()); (err == nil) != ok {
			t.Errorf("%q: error %v", audience, err)
		}
	}
	sp, err := saml.NewServiceProvider(saml.ServiceProviderConfig{EntityID: "https://sp.example.com", ConsumerURL: "https://sp.example.com/acs"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ParseResponse(peer, idp.Respond(t, samltest.Answer{ACS: "https://sp.example.com/acs"}), time.Now()); err == nil {
		t.Error("an empty audience is accepted without an alias")
	}
}

func TestServiceProviderMetadata(t *testing.T) {
	t.Parallel()
	const acs = "https://sp.example.com/saml/post"
	consumer := func(prefix, binding, location string) string {
		return `<` + prefix + `:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:` + binding + `" Location="` + location + `"/>`
	}
	role := func(prefix, attributes, content string) string {
		return `<` + prefix + `:SPSSODescriptor` + attributes + `>` + content + `</` + prefix + `:SPSSODescriptor>`
	}
	entity := func(content string) string {
		return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:x="urn:example" entityID=" https://sp.example.com ">` + content + `</md:EntityDescriptor>`
	}
	post := consumer("md", "HTTP-POST", acs)
	for name, c := range map[string]struct {
		metadata string
		want     *saml.ServiceProviderMetadata // nil if it is refused
	}{
		"true":  {entity(role("md", ` WantAssertionsSigned="true"`, post)), &saml.ServiceProviderMetadata{ConsumerURLs: []string{acs}, WantAssertionsSigned: true}},
		"1":     {entity(role("md", ` WantAssertionsSigned=" 1 "`, post)), &saml.ServiceProviderMetadata{ConsumerURLs: []string{acs}, WantAssertionsSigned: true}},
		"false": {entity(role("md", ` WantAssertionsSigned="false"`, post)), &saml.ServiceProviderMetadata{ConsumerURLs: []string{acs}}},
		"0":     {entity(role("md", ` WantAssertionsSigned="0"`, post)), &saml.ServiceProviderMetadata{ConsumerURLs: []string{acs}}},
		"formats and other bindings": {entity(role("md", "", "<md:NameIDFormat>urn:a</md:NameIDFormat>"+consumer("md", "HTTP-Redirect", "https://sp.example.com/redirect")+post+post)),
			&saml.ServiceProviderMetadata{NameIDFormats: []string{"urn:a"}, ConsumerURLs: []string{acs}}},
		"several roles": {entity(role("md", ` WantAssertionsSigned="false"`, "<md:NameIDFormat>urn:a</md:NameIDFormat>"+post) + role("md", ` WantAssertionsSigned="true"`, "<md:NameIDFormat>urn:b</md:NameIDFormat>"+consumer("md", "HTTP-POST", acs+"/2"))),
			&saml.ServiceProviderMetadata{NameIDFormats: []string{"urn:a", "urn:b"}, ConsumerURLs: []string{acs, acs + "/2"}, WantAssertionsSigned: true}},
		"role in a comment":               {entity(`<!-- <md:SPSSODescriptor WantAssertionsSigned="true"/> -->` + role("md", "", post)), &saml.ServiceProviderMetadata{ConsumerURLs: []string{acs}}},
		"no boolean":                      {entity(role("md", ` WantAssertionsSigned="TRUE"`, post)), nil},
		"no namespace":                    {strings.ReplaceAll(entity(role("md", "", post)), "md:", ""), nil},
		"foreign root":                    {`<x:EntityDescriptor xmlns:x="urn:example" entityID="x">` + entity(role("md", "", post)) + `</x:EntityDescriptor>`, nil},
		"foreign role":                    {entity(role("x", "", post)), nil},
		"foreign role after a valid one":  {entity(role("md", "", post) + role("x", "", consumer("x", "HTTP-POST", "https://evil.example.com"))), nil},
		"foreign role before a valid one": {entity(role("x", ` WantAssertionsSigned="true"`, "") + role("md", "", post)), nil},
		"foreign consumer":                {entity(role("md", "", consumer("x", "HTTP-POST", "https://evil.example.com")+post)), nil},
		"foreign format":                  {entity(role("md", "", "<x:NameIDFormat>urn:x</x:NameIDFormat><md:NameIDFormat>urn:a</md:NameIDFormat>"+post)), nil},
		"no role":                         {entity(""), nil},
		"no entity id":                    {strings.Replace(entity(role("md", "", post)), " https://sp.example.com ", " ", 1), nil},
		"fragment":                        {entity(role("md", "", consumer("md", "HTTP-POST", acs+"#x"))), nil},
		"empty fragment":                  {entity(role("md", "", consumer("md", "HTTP-POST", acs+"#"))), nil},
		"relative consumer":               {entity(role("md", "", consumer("md", "HTTP-POST", "/saml/acs"))), nil},
		"no XML":                          {"<EntityDescriptor><SPSSODescriptor>", nil},
		"document type":                   {`<!DOCTYPE x>` + entity(role("md", "", post)), nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := saml.ParseServiceProvider(c.metadata)
			if c.want == nil {
				if err == nil {
					t.Errorf("accepted as %+v", got)
				}
				return
			}
			c.want.EntityID = "https://sp.example.com"
			if err != nil || !reflect.DeepEqual(got, c.want) {
				t.Errorf("%+v, want %+v, error %v", got, c.want, err)
			}
		})
	}
}
