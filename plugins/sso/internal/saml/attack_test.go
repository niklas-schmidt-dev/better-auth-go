package saml

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// cut returns the first element with the local name, which must not contain
// another one, as text.
func cut(t *testing.T, xml, name string) string {
	t.Helper()
	s := regexp.MustCompile(`(?s)<(\w+):` + name + `[ >].*?</(\w+):` + name + `>`).FindString(xml)
	if s == "" {
		t.Fatalf("no %s", name)
	}
	return s
}

func replace(t *testing.T, xml, old, with string) string {
	t.Helper()
	if !strings.Contains(xml, old) {
		t.Fatalf("no %q", old)
	}
	return strings.Replace(xml, old, with, 1)
}

const (
	nsAttrs   = ` xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"`
	extension = `<samlp:Extensions>%s</samlp:Extensions>`
	object    = `<ds:Object>%s</ds:Object></ds:Signature>`
)

// TestSignatureWrapping moves the signed part of a response elsewhere and puts a
// forged one in its place (XSW1 to XSW8 of Somorovsky et al. and variants).
//
// ParseResponse already refuses a second assertion. The test also runs without
// that check: then a message is either refused or read as it was signed.
func TestSignatureWrapping(t *testing.T) {
	t.Parallel()
	v := load(t)
	assertionSigned, responseSigned := v.response(t, "assertion signed").XML, v.response(t, "response signed").XML
	forge := func(xml string) string { return strings.ReplaceAll(xml, "ada@example.com", "eve@example.com") }
	unsigned := func(xml string) string { return strings.Replace(xml, cut(t, xml, "Signature"), "", 1) }
	id := func(xml, id string) string { return strings.Replace(xml, `ID="_assertion"`, `ID="`+id+`"`, 1) }

	assertion := cut(t, assertionSigned, "Assertion")
	signature := cut(t, assertionSigned, "Signature")
	evil := forge(unsigned(assertion))
	evilSigned := func(change func(signature string) string) string {
		return strings.Replace(id(forge(assertion), "_evil"), signature, change(signature), 1)
	}
	put := func(content string) string { return strings.Replace(assertionSigned, assertion, content, 1) }
	bare := unsigned(responseSigned)
	inner := regexp.MustCompile(`^<samlp:Response`).ReplaceAllString(bare, "<samlp:Response"+nsAttrs)
	inner = strings.Replace(inner, ` xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"`, "", 1)

	for name, xml := range map[string]string{
		"forged response around the signed one":  strings.Replace(forge(strings.Replace(responseSigned, `ID="_response"`, `ID="_evil"`, 1)), "</ds:Signature>", fmt.Sprintf(object, inner), 1),
		"signed response in an extension":        strings.Replace(forge(strings.Replace(responseSigned, `ID="_response"`, `ID="_evil"`, 1)), "<samlp:Status>", fmt.Sprintf(extension, inner)+"<samlp:Status>", 1),
		"forged assertion first":                 put(id(evil, "_evil") + assertion),
		"forged assertion last":                  put(assertion + id(evil, "_evil")),
		"forged assertion around the signed one": put(strings.Replace(id(evil, "_evil"), "</saml:Assertion>", assertion+"</saml:Assertion>", 1)),
		"forged assertion with the signature, original in it": put(evilSigned(func(s string) string {
			return strings.Replace(s, "</ds:Signature>", fmt.Sprintf(object, unsigned(assertion)), 1)
		})),
		"forged assertion with the signature, original next to it":  put(evilSigned(func(s string) string { return s }) + unsigned(assertion)),
		"original in an extension":                                  put(fmt.Sprintf(extension, unsigned(assertion)) + evilSigned(func(s string) string { return s })),
		"original in the confirmation":                              put(strings.Replace(evilSigned(func(s string) string { return s }), `InResponseTo="_request"/>`, `InResponseTo="_request">`+unsigned(assertion)+`</saml:SubjectConfirmationData>`, 1)),
		"signature of the assertion at the response":                strings.Replace(put(evil), "<samlp:Status>", signature+"<samlp:Status>", 1),
		"forged assertion in the usual place, signed one elsewhere": strings.Replace(put(id(evil, "_evil")), "<samlp:Status>", fmt.Sprintf(extension, assertion)+"<samlp:Status>", 1),
		"same id twice":                  put(evil + assertion),
		"empty reference":                put(evilSigned(func(s string) string { return strings.Replace(s, `URI="#_assertion"`, `URI=""`, 1) })),
		"assertion in another namespace": put(strings.ReplaceAll(id(evil, "_evil"), "saml:", "x:") + assertion),
		"second signature":               put(strings.Replace(id(forge(assertion), "_evil"), signature, signature+strings.ReplaceAll(signature, "_assertion", "_evil"), 1)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if xml == assertionSigned || xml == responseSigned {
				t.Fatal("the message was not changed")
			}
			res, err := v.sp(t).ParseResponse(v.idp(t), encode(xml), v.Now)
			if err == nil {
				t.Fatalf("accepted for %q", res.NameID)
			}
			root, err := parse([]byte(xml))
			if err != nil {
				return
			}
			got, err := v.sp(t).authenticate(v.idp(t), root)
			if err != nil {
				return
			}
			read, err := got.read()
			if err == nil && (read.NameID != "ada@example.com" || read.AssertionID != "_assertion") {
				t.Errorf("without the count of assertions, %q is accepted", read.NameID)
			}
		})
	}
}

// TestSignatureForm covers signatures that verify, or would in a lenient
// implementation, but do not have the form that SAML prescribes.
func TestSignatureForm(t *testing.T) {
	t.Parallel()
	v := load(t)
	xml := v.response(t, "assertion signed").XML
	reference := cut(t, xml, "Reference")
	value := cut(t, xml, "SignatureValue")
	for name, changed := range map[string]string{
		"no signature value":        replace(t, xml, value, ""),
		"empty signature value":     replace(t, xml, value, "<ds:SignatureValue/>"),
		"two signature values":      replace(t, xml, value, value+value),
		"two references":            replace(t, xml, reference, reference+strings.Replace(reference, "_assertion", "_response", 1)),
		"no reference":              replace(t, xml, reference, ""),
		"stylesheet transform":      replace(t, xml, `<ds:Transforms>`, `<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116"/>`),
		"path transform":            replace(t, xml, `<ds:Transforms>`, `<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"/>`),
		"weaker digest":             replace(t, xml, SHA256, SHA1),
		"weaker signature":          replace(t, xml, RSASHA256, RSASHA1),
		"unknown signature":         replace(t, xml, RSASHA256, "http://www.w3.org/2000/09/xmldsig#dsa-sha1"),
		"unknown digest":            replace(t, xml, SHA256, "http://www.w3.org/2001/04/xmldsig-more#md5"),
		"other canonicalization":    replace(t, xml, `CanonicalizationMethod Algorithm="`+c14nExclusive, `CanonicalizationMethod Algorithm="http://www.w3.org/2006/12/xml-c14n11`),
		"signature in no namespace": replace(t, xml, `xmlns:ds="`+nsDSig+`"`, `xmlns:ds="urn:example"`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := v.sp(t).ParseResponse(v.idp(t), encode(changed), v.Now); !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v", err)
			}
		})
	}
}

// TestDocuments covers XML that parsers read in different ways.
func TestDocuments(t *testing.T) {
	t.Parallel()
	v := load(t)
	xml := v.response(t, "assertion signed").XML
	name := "ada@example.com</saml:NameID>"
	for label, changed := range map[string]string{
		"document type":                `<!DOCTYPE Response>` + xml,
		"entity":                       `<!DOCTYPE Response [<!ENTITY x "ada@example.com">]>` + replace(t, xml, name, "&x;</saml:NameID>"),
		"external entity":              `<!DOCTYPE Response [<!ENTITY x SYSTEM "file:///etc/passwd">]>` + replace(t, xml, name, "&x;</saml:NameID>"),
		"entities that multiply":       `<!DOCTYPE Response [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>` + replace(t, xml, name, "&b;</saml:NameID>"),
		"default attributes":           `<!DOCTYPE Response [<!ATTLIST Response ID CDATA "_x">]>` + xml,
		"undefined entity":             replace(t, xml, name, "&nbsp;"+name),
		"attribute twice":              replace(t, xml, `ID="_assertion"`, `ID="_assertion" ID="_evil"`),
		"attribute twice by namespace": replace(t, xml, `ID="_assertion"`, `ID="_assertion" xmlns:a="urn:x" xmlns:b="urn:x" a:c="" b:c=""`),
		"id twice":                     replace(t, xml, "<samlp:Status>", `<samlp:Status Id="_assertion">`),
		"two roots":                    xml + `<x/>`,
		"text after the root":          xml + `x`,
		"text before the root":         `x` + xml,
		"undeclared prefix":            replace(t, xml, "<samlp:Status>", `<samlp:Status><evil:x/>`),
		"prefix of nothing":            replace(t, xml, "<samlp:Status>", `<samlp:Status xmlns:evil="">`),
		"reserved prefix":              replace(t, xml, "<samlp:Status>", `<samlp:Status xmlns:xml="urn:x">`),
		"two colons":                   replace(t, xml, "<samlp:Status>", `<samlp:Status><a:b:c/>`),
		"wrong end":                    replace(t, xml, "</samlp:Status>", `</samlp:Statuses>`),
		"cut off":                      xml[:len(xml)-20],
		"invalid UTF-8":                replace(t, xml, name, "\xff"+name),
		"control character":            replace(t, xml, name, "&#1;"+name),
		"deep nesting":                 replace(t, xml, "<samlp:Status>", strings.Repeat("<a>", 20_000)+strings.Repeat("</a>", 20_000)+"<samlp:Status>"),
		"many attributes":              replace(t, xml, "<samlp:Status>", "<samlp:Status "+manyAttributes("x%d=\"\" ", 20_000)+">"),
		"many namespaces":              replace(t, xml, "<samlp:Status>", "<samlp:Status><a "+manyAttributes("xmlns:n%d=\"urn:x\" ", 150)+"/>"),
		"other protocol":               strings.ReplaceAll(xml, nsProtocol, "urn:oasis:names:tc:SAML:1.0:protocol"),
	} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			if _, err := v.sp(t).ParseResponse(v.idp(t), encode(changed), v.Now); !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v", err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %v", d)
			}
		})
	}
}

func manyAttributes(format string, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, format, i)
	}
	return b.String()
}

// TestUnsignedParts changes what the signature of an assertion does not cover.
func TestUnsignedParts(t *testing.T) {
	t.Parallel()
	v := load(t)
	xml := v.response(t, "assertion signed").XML
	outer := `InResponseTo="_request"><saml:Issuer>`
	for name, c := range map[string]struct {
		xml      string
		accepted bool
	}{
		"another request":             {replace(t, xml, outer, `InResponseTo="_other"><saml:Issuer>`), false},
		"another destination":         {replace(t, xml, `Destination="`+v.ACS, `Destination="https://evil.example.com/acs`), false},
		"no destination":              {replace(t, xml, `Destination="`+v.ACS+`"`, ""), true},
		"the request is still known":  {replace(t, xml, outer, `><saml:Issuer>`), true},
		"comment between the letters": {replace(t, xml, "ada@example.com</saml:NameID>", "ada@<!---->example.com</saml:NameID>"), true},
		"instruction in the name":     {replace(t, xml, "ada@example.com</saml:NameID>", "ada@<?x?>example.com</saml:NameID>"), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			res, err := v.sp(t).ParseResponse(v.idp(t), encode(c.xml), v.Now)
			if (err == nil) != c.accepted {
				t.Fatalf("error %v", err)
			}
			if err == nil && (res.InResponseTo != "_request" || res.NameID != "ada@example.com") {
				t.Errorf("read request %q and name %q", res.InResponseTo, res.NameID)
			}
		})
	}
}

// TestDecryptionOracle makes sure that a changed ciphertext always fails with one
// and the same error, whether the padding, the XML or only the signature is wrong.
func TestDecryptionOracle(t *testing.T) {
	t.Parallel()
	v := load(t)
	for _, name := range []string{"encrypted with aes128-cbc", "encrypted with aes256-gcm", "encrypted, not signed", "encrypted, signed by somebody else"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			xml := v.response(t, name).XML
			idp, sp := v.idp(t), v.sp(t)
			idp.EncryptedAssertions = true
			values := regexp.MustCompile(`<(?:\w+:)?CipherValue>([^<]+)<`).FindAllStringSubmatch(xml, -1)
			if len(values) != 2 {
				t.Fatalf("%d cipher values", len(values))
			}
			want := fmt.Errorf("%w: %w", ErrInvalid, errDecryption).Error()
			check := func(encoded string, change func([]byte)) {
				t.Helper()
				data, err := base64.StdEncoding.DecodeString(encoded)
				if err != nil {
					t.Fatal(err)
				}
				change(data)
				_, err = sp.ParseResponse(idp, encode(strings.Replace(xml, encoded, base64.StdEncoding.EncodeToString(data), 1)), v.Now)
				if err == nil || err.Error() != want {
					t.Fatalf("error %v", err)
				}
			}
			for _, value := range values {
				for i := range 32 {
					// The last byte of the padding becomes valid and invalid.
					check(value[1], func(b []byte) { b[len(b)-17] ^= byte(i); b[0] ^= 1 })
				}
				check(value[1], func(b []byte) { b[len(b)/2] ^= 1 })
				check(value[1], func(b []byte) { clear(b) })
			}
		})
	}
}

func TestPlainText(t *testing.T) {
	t.Parallel()
	c := ciphertext{method: dataCipher{keyLength: 16}, data: make([]byte, 16)}
	if _, err := c.decrypt(testKey(t)); !errors.Is(err, errDecryption) {
		t.Errorf("error %v", err)
	}
}

// TestDefaultPrefix covers "#default" in an inclusive prefix list. The
// canonicalizer ignores it, which only matters if it changes the result.
func TestDefaultPrefix(t *testing.T) {
	t.Parallel()
	method, err := parse([]byte(`<m Algorithm="` + c14nExclusive + `"><InclusiveNamespaces xmlns="` + c14nExclusive + `" PrefixList="#default"/></m>`))
	if err != nil {
		t.Fatal(err)
	}
	for document, want := range map[string]string{
		`<a xmlns="x"><b/></a>`:                 `<a xmlns="x"><b></b></a>`,
		`<p:a xmlns:p="x"><p:b/></p:a>`:         `<p:a xmlns:p="x"><p:b></p:b></p:a>`,
		`<a xmlns="x"><b xmlns="y"/></a>`:       "",
		`<p:a xmlns:p="x" xmlns="y"/>`:          "",
		`<p:a xmlns:p="x"><b xmlns="y"/></p:a>`: "",
	} {
		e, err := parse([]byte(document))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := canonicalize(e, nil, method); string(got) != want || (err != nil) != (want == "") {
			t.Errorf("%s: %s, error %v", document, got, err)
		}
	}
}
