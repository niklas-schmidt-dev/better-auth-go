// Package samltest is a SAML identity provider for tests. It signs with
// goxmldsig and can produce messages that a real one would not.
package samltest

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha1" // for the tests of old algorithms
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// Key is an RSA key with a certificate of its own.
type Key struct {
	Private *rsa.PrivateKey
	// PEM is the private key and Certificate the certificate.
	PEM, Certificate string
}

// NewKey creates a key.
func NewKey(name string) *Key {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC), NotAfter: time.Date(2021, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		panic(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		panic(err)
	}
	encode := func(kind string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
	}
	return &Key{private, encode("PRIVATE KEY", pkcs8), encode("CERTIFICATE", der)}
}

// Keys that all tests share, since they take a while to make. Their certificates
// have expired, which does not matter.
var (
	IDPKey   = sync.OnceValue(func() *Key { return NewKey("idp") })
	OtherKey = sync.OnceValue(func() *Key { return NewKey("other") })
	SPKey    = sync.OnceValue(func() *Key { return NewKey("sp") })
)

// Body returns the certificate as it is written into metadata.
func (k *Key) Body() string {
	return regexp.MustCompile(`-----[^-]+-----|\s`).ReplaceAllString(k.Certificate, "")
}

// IDP is an identity provider.
type IDP struct {
	EntityID, SignOnURL, LogoutURL string
	Key                            *Key
	WantsSignedRequests            bool
}

// New returns an identity provider at https://saml.example.com.
func New() *IDP {
	return &IDP{
		EntityID: "https://saml.example.com/metadata", SignOnURL: "https://saml.example.com/sso", LogoutURL: "https://saml.example.com/slo", Key: IDPKey(),
	}
}

// Bindings and algorithms.
const (
	Redirect  = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	Post      = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	Email     = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	RSASHA1   = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
	RSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	sha1URI   = "http://www.w3.org/2000/09/xmldsig#sha1"
	sha256URI = "http://www.w3.org/2001/04/xmlenc#sha256"
	exclusive = "http://www.w3.org/2001/10/xml-exc-c14n#"
	enveloped = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
)

// Metadata describes the identity provider with the given signing keys, by
// default its own.
func (idp *IDP) Metadata(keys ...*Key) string {
	if keys == nil {
		keys = []*Key{idp.Key}
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="%s"><md:IDPSSODescriptor WantAuthnRequestsSigned="%t" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`, idp.EntityID, idp.WantsSignedRequests)
	for _, k := range keys {
		fmt.Fprintf(&b, `<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`, k.Body())
	}
	if idp.LogoutURL != "" {
		fmt.Fprintf(&b, `<md:SingleLogoutService Binding="%s" Location="%s"/><md:SingleLogoutService Binding="%s" Location="%[2]s"/>`, Redirect, idp.LogoutURL, Post)
	}
	fmt.Fprintf(&b, `<md:SingleSignOnService Binding="%s" Location="%s"/><md:SingleSignOnService Binding="%s" Location="%[2]s"/></md:IDPSSODescriptor></md:EntityDescriptor>`, Redirect, idp.SignOnURL, Post)
	return b.String()
}

// Part is a part of a response that can be signed.
type Part string

const (
	Assertion Part = "Assertion"
	Response  Part = "Response"
)

// Answer describes a response. ACS and Audience are required.
type Answer struct {
	ACS, Audience string
	InResponseTo  string
	NameID        string // default ada@example.com
	NameIDFormat  string // default Email
	Attributes    [][2]string
	SessionIndex  string
	AssertionID   string // random by default

	// Offsets from now. The defaults are a minute ago and in five minutes.
	NotBefore, NotOnOrAfter time.Duration
	// NoConditionTimes leaves the times out of the conditions.
	NoConditionTimes bool

	// Sign lists the parts to sign, in this order. By default it is the assertion.
	Sign     []Part
	Unsigned bool
	SignWith SignOptions
	// EncryptFor encrypts the assertion after signing. SignEncrypted signs the
	// response after that.
	EncryptFor    *Key
	SignEncrypted bool

	// Edit changes the message before it is signed and Tamper afterwards.
	Edit, Tamper func(xml string) string
}

// Time formats a time like SAML.
func Time(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

var escape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")

// XML returns the message.
func (idp *IDP) XML(tb testing.TB, a Answer) string {
	tb.Helper()
	or := func(s, d string) string {
		if s == "" {
			return d
		}
		return s
	}
	now := time.Now()
	if a.NotBefore == 0 {
		a.NotBefore = -time.Minute
	}
	if a.NotOnOrAfter == 0 {
		a.NotOnOrAfter = 5 * time.Minute
	}
	a.NameID = or(a.NameID, "ada@example.com")
	if a.Attributes == nil {
		a.Attributes = [][2]string{{"email", a.NameID}, {"givenName", "Ada"}, {"surname", "Lovelace"}}
	}
	request := ""
	if a.InResponseTo != "" {
		request = ` InResponseTo="` + a.InResponseTo + `"`
	}
	times := fmt.Sprintf(` NotBefore="%s" NotOnOrAfter="%s"`, Time(now.Add(a.NotBefore)), Time(now.Add(a.NotOnOrAfter)))
	if a.NoConditionTimes {
		times = ""
	}
	var attributes strings.Builder
	for _, at := range a.Attributes {
		fmt.Fprintf(&attributes, `<saml:Attribute Name="%s"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute>`, escape.Replace(at[0]), escape.Replace(at[1]))
	}
	xml := fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r%[1]s" Version="2.0" IssueInstant="%[2]s" Destination="%[3]s"%[4]s><saml:Issuer>%[5]s</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>`+
		`<saml:Assertion ID="%[6]s" Version="2.0" IssueInstant="%[2]s"><saml:Issuer>%[5]s</saml:Issuer><saml:Subject><saml:NameID Format="%[7]s">%[8]s</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="%[9]s" Recipient="%[3]s"%[4]s/></saml:SubjectConfirmation></saml:Subject><saml:Conditions%[10]s><saml:AudienceRestriction><saml:Audience>%[11]s</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="%[2]s" SessionIndex="%[12]s"/><saml:AttributeStatement>%[13]s</saml:AttributeStatement></saml:Assertion></samlp:Response>`,
		uuid.New(), Time(now), a.ACS, request, idp.EntityID, or(a.AssertionID, "_a"+uuid.New().String()), or(a.NameIDFormat, Email), escape.Replace(a.NameID),
		Time(now.Add(a.NotOnOrAfter)), times, a.Audience, or(a.SessionIndex, "_session"), attributes.String())
	if a.Edit != nil {
		xml = a.Edit(xml)
	}
	if a.Sign == nil && !a.Unsigned {
		a.Sign = []Part{Assertion}
	}
	for _, part := range a.Sign {
		xml = idp.Sign(tb, xml, part, a.SignWith)
	}
	if a.EncryptFor != nil {
		xml = encrypt(tb, xml, a.EncryptFor)
		if a.SignEncrypted {
			xml = idp.Sign(tb, xml, Response, a.SignWith)
		}
	}
	if a.Tamper != nil {
		xml = a.Tamper(xml)
	}
	return xml
}

// Respond returns the message as the value of SAMLResponse.
func (idp *IDP) Respond(tb testing.TB, a Answer) string { return Encode(idp.XML(tb, a)) }

// Encode returns a message for the POST binding.
func Encode(xml string) string { return base64.StdEncoding.EncodeToString([]byte(xml)) }

// SignOptions change the signature. The zero value is what identity providers
// do.
type SignOptions struct {
	Key  *Key // default that of the identity provider
	SHA1 bool
	// URI replaces the reference to the element, and NoEnveloped leaves out the
	// transform. The digest is right nevertheless.
	URI         string
	NoEnveloped bool
	// EmptyURI refers to the whole document.
	EmptyURI bool
	// NoKeyInfo leaves out the certificate.
	NoKeyInfo bool
}

// Sign signs the first element with the name of the part.
func (idp *IDP) Sign(tb testing.TB, xml string, part Part, o SignOptions) string {
	tb.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		tb.Fatal(err)
	}
	target := doc.Root()
	if target.Tag != string(part) {
		target = target.FindElement("./" + string(part))
	}
	if target == nil {
		tb.Fatalf("no %s to sign", part)
	}
	key := o.Key
	if key == nil {
		key = idp.Key
	}
	method, digest, hash := RSASHA256, sha256URI, crypto.SHA256
	if o.SHA1 {
		method, digest, hash = RSASHA1, sha1URI, crypto.SHA1
	}
	sum := func(b []byte) []byte { h := hash.New(); h.Write(b); return h.Sum(nil) }

	c := target.Copy()
	for _, a := range doc.Root().Attr {
		if a.Space == "xmlns" && c.SelectAttr("xmlns:"+a.Key) == nil {
			c.CreateAttr("xmlns:"+a.Key, a.Value)
		}
	}
	canonical, err := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("").Canonicalize(c)
	if err != nil {
		tb.Fatal(err)
	}
	uri := o.URI
	if uri == "" {
		uri = "#" + target.SelectAttrValue("ID", "")
	}
	if o.EmptyURI {
		uri = ""
	}
	transforms := `<ds:Transform Algorithm="` + enveloped + `"></ds:Transform>`
	if o.NoEnveloped {
		transforms = ""
	}
	// This text is in canonical form already.
	info := `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="` + exclusive + `"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="` + method +
		`"></ds:SignatureMethod><ds:Reference URI="` + uri + `"><ds:Transforms>` + transforms + `<ds:Transform Algorithm="` + exclusive + `"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="` + digest +
		`"></ds:DigestMethod><ds:DigestValue>` + base64.StdEncoding.EncodeToString(sum(canonical)) + `</ds:DigestValue></ds:Reference></ds:SignedInfo>`
	value, err := rsa.SignPKCS1v15(rand.Reader, key.Private, hash, sum([]byte(info)))
	if err != nil {
		tb.Fatal(err)
	}
	keyInfo := `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + key.Body() + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`
	if o.NoKeyInfo {
		keyInfo = ""
	}
	signature := etree.NewDocument()
	if err := signature.ReadFromString(`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` + strings.Replace(info, ` xmlns:ds="http://www.w3.org/2000/09/xmldsig#"`, "", 1) +
		`<ds:SignatureValue>` + base64.StdEncoding.EncodeToString(value) + `</ds:SignatureValue>` + keyInfo + `</ds:Signature>`); err != nil {
		tb.Fatal(err)
	}
	target.InsertChildAt(1, signature.Root()) // after the issuer
	out, err := doc.WriteToString()
	if err != nil {
		tb.Fatal(err)
	}
	return out
}

// encrypt replaces the assertion with its encrypted form: AES-256-GCM with
// RSA-OAEP.
func encrypt(tb testing.TB, xml string, key *Key) string {
	tb.Helper()
	plain := regexp.MustCompile(`(?s)<saml:Assertion .*</saml:Assertion>`).FindString(xml)
	if plain == "" {
		tb.Fatal("no assertion to encrypt")
	}
	content := strings.Replace(plain, "<saml:Assertion ", `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" `, 1)
	secret, nonce := make([]byte, 32), make([]byte, 12)
	_, _ = rand.Read(secret)
	_, _ = rand.Read(nonce)
	block, err := aes.NewCipher(secret)
	if err != nil {
		tb.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		tb.Fatal(err)
	}
	wrapped, err := rsa.EncryptOAEP(crypto.SHA1.New(), rand.Reader, &key.Private.PublicKey, secret, nil)
	if err != nil {
		tb.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	return strings.Replace(xml, plain, `<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/><xenc:CipherData><xenc:CipherValue>`+
		b64(wrapped)+`</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>`+b64(aead.Seal(nonce, nonce, []byte(content), nil))+
		`</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>`, 1)
}

// LogoutRequest returns a request to end the sessions of a user. An empty index
// means all of them.
func (idp *IDP) LogoutRequest(destination, nameID, sessionIndex string) string {
	index := ""
	if sessionIndex != "" {
		index = `<samlp:SessionIndex>` + sessionIndex + `</samlp:SessionIndex>`
	}
	return fmt.Sprintf(`<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_l%s" Version="2.0" IssueInstant="%s" Destination="%s"><saml:Issuer>%s</saml:Issuer><saml:NameID Format="%s">%s</saml:NameID>%s</samlp:LogoutRequest>`,
		uuid.New(), Time(time.Now()), destination, idp.EntityID, Email, nameID, index)
}

// LogoutResponse returns the answer to a logout request.
func (idp *IDP) LogoutResponse(destination, inResponseTo, status string) string {
	return fmt.Sprintf(`<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_l%s" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s"><saml:Issuer>%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:%s"/></samlp:Status></samlp:LogoutResponse>`,
		uuid.New(), Time(time.Now()), destination, inResponseTo, idp.EntityID, status)
}

// Query returns a message for the redirect binding, signed if key is not nil.
func Query(parameter, xml, relayState string, key *Key) string {
	var b bytes.Buffer
	w, _ := flate.NewWriter(&b, flate.DefaultCompression)
	_, _ = io.WriteString(w, xml)
	_ = w.Close()
	query := parameter + "=" + url.QueryEscape(base64.StdEncoding.EncodeToString(b.Bytes()))
	if relayState != "" {
		query += "&RelayState=" + url.QueryEscape(relayState)
	}
	if key != nil {
		query += "&SigAlg=" + url.QueryEscape(RSASHA256)
		sum := sha256.Sum256([]byte(query))
		value, err := rsa.SignPKCS1v15(rand.Reader, key.Private, crypto.SHA256, sum[:])
		if err != nil {
			panic(err)
		}
		query += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(value))
	}
	return query
}

// Received is a message that this server has sent with the redirect binding.
type Received struct {
	XML        string
	ID         string
	RelayState string
	Query      url.Values
}

// Receive reads a message from the URL a browser was sent to.
func Receive(tb testing.TB, target, parameter string) Received {
	tb.Helper()
	u, err := url.Parse(target)
	if err != nil {
		tb.Fatal(err)
	}
	q := u.Query()
	raw, err := base64.StdEncoding.DecodeString(q.Get(parameter))
	if err != nil || len(raw) == 0 {
		tb.Fatalf("no %s in %s", parameter, target)
	}
	xml, err := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	if err != nil {
		tb.Fatal(err)
	}
	id := regexp.MustCompile(` ID="([^"]+)"`).FindSubmatch(xml)
	if id == nil {
		tb.Fatalf("no id in %s", xml)
	}
	return Received{XML: string(xml), ID: string(id[1]), RelayState: q.Get("RelayState"), Query: q}
}
