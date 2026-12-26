package saml

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := parsePrivateKey(load(t).Keys["sp"].Key, "")
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestPrivateKeys(t *testing.T) {
	t.Parallel()
	v := load(t)
	want := testKey(t)
	indented := "\n   " + strings.ReplaceAll(v.Keys["sp"].Key, "\n", "\n\t  ") + "  "
	for name, c := range map[string]struct{ pem, passphrase string }{
		"PKCS #8":                  {v.Keys["sp"].Key, ""},
		"PKCS #1":                  {v.TraditionalKey, ""},
		"unneeded passphrase":      {v.Keys["sp"].Key, "secret"},
		"indented":                 {indented, ""},
		"encrypted, AES-256":       {v.EncryptedKeys["pkcs8 aes-256"], "secret"},
		"encrypted, SHA-512":       {v.EncryptedKeys["pkcs8 aes-128 sha512"], "secret"},
		"encrypted, Triple DES":    {v.EncryptedKeys["pkcs8 3des sha1"], "secret"},
		"encrypted, traditionally": {v.EncryptedKeys["traditional aes"], "secret"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			key, err := parsePrivateKey(c.pem, c.passphrase)
			if err != nil {
				t.Fatal(err)
			}
			if !key.Equal(want) {
				t.Error("another key")
			}
		})
	}
	for name, c := range map[string]struct{ pem, passphrase string }{
		"empty": {}, "not PEM": {"hello", ""}, "certificate": {v.Keys["sp"].Cert, ""}, "not RSA": {v.Keys["ec"].Key, ""},
		"wrong passphrase":              {v.EncryptedKeys["pkcs8 aes-256"], "wrong"},
		"wrong passphrase, traditional": {v.EncryptedKeys["traditional aes"], "wrong"},
		"missing passphrase":            {v.EncryptedKeys["pkcs8 aes-256"], ""},
		"damaged encryption parameters": {"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMAA=\n-----END ENCRYPTED PRIVATE KEY-----", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := parsePrivateKey(c.pem, c.passphrase); !errors.Is(err, errPrivateKey) {
				t.Errorf("error %v", err)
			}
		})
	}
}

func TestPublicKey(t *testing.T) {
	t.Parallel()
	v := load(t)
	body, err := certificateBody("  " + strings.ReplaceAll(v.Keys["idp"].Cert, "\n", "\r\n\t"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := publicKey(body)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := base64.StdEncoding.DecodeString(body)
	if other, ok := subjectKey(der); !ok || !key.(*rsa.PublicKey).Equal(other) {
		t.Error("the fallback finds another key")
	}
	// A negative serial number, which some servers put into their certificates.
	serial := bytes.Index(der, []byte{0x02, 0x14}) + 2
	der[serial] |= 0x80
	if _, err := x509.ParseCertificate(der); err == nil {
		t.Fatal("the certificate is still regular")
	}
	if _, err := publicKey(base64.StdEncoding.EncodeToString(der)); err != nil {
		t.Errorf("negative serial number: %v", err)
	}
	for _, bad := range []string{"", "x!", "AAAA", base64.StdEncoding.EncodeToString(der[:100])} {
		body, err := certificateBody(bad)
		if err == nil {
			_, err = publicKey(body)
		}
		if !errors.Is(err, errCertificate) {
			t.Errorf("%q: error %v", bad, err)
		}
	}
}

func TestECDSA(t *testing.T) {
	t.Parallel()
	v := load(t)
	block, _ := pem.Decode([]byte(v.Keys["ec"].Key))
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key := parsed.(*ecdsa.PrivateKey)
	message := []byte("message")
	sum := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	if !checkSignature(ECDSASHA256, key.Public(), message, signature) {
		t.Error("a valid signature is refused")
	}
	for name, ok := range map[string]bool{
		"another algorithm": checkSignature(RSASHA256, key.Public(), message, signature),
		"another hash":      checkSignature(ECDSASHA512, key.Public(), message, signature),
		"another message":   checkSignature(ECDSASHA256, key.Public(), []byte("other"), signature),
		"another length":    checkSignature(ECDSASHA256, key.Public(), message, signature[:63]),
		"zeros":             checkSignature(ECDSASHA256, key.Public(), message, make([]byte, 64)),
	} {
		if ok {
			t.Errorf("%s is accepted", name)
		}
	}
}

func TestResponseRules(t *testing.T) {
	t.Parallel()
	v := load(t)
	xml := v.response(t, "assertion signed").XML
	for name, c := range map[string]struct {
		change func(*ServiceProviderConfig)
		idp    func(*IdentityProvider)
		now    time.Duration
		ok     bool
	}{
		"as it is":             {ok: true},
		"other audience":       {change: func(c *ServiceProviderConfig) { c.EntityID = "https://other.example.com" }},
		"other consumer":       {change: func(c *ServiceProviderConfig) { c.ConsumerURL = "https://other.example.com/acs" }},
		"other issuer":         {idp: func(idp *IdentityProvider) { idp.EntityID = "https://other.example.com" }},
		"no certificates":      {idp: func(idp *IdentityProvider) { idp.certificates = nil }},
		"last moment":          {now: 5*time.Minute - time.Millisecond, ok: true},
		"expired":              {now: 5 * time.Minute},
		"expired, within skew": {now: 5 * time.Minute, ok: true, change: func(c *ServiceProviderConfig) { c.ClockSkew = time.Second }},
		"expired, beyond skew": {now: 5*time.Minute + time.Second, change: func(c *ServiceProviderConfig) { c.ClockSkew = time.Second }},
		"first moment":         {now: -10 * time.Second, ok: true},
		"too early":            {now: -10*time.Second - time.Millisecond},
		"early, within skew":   {now: -11 * time.Second, ok: true, change: func(c *ServiceProviderConfig) { c.ClockSkew = time.Second }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			change, idp := c.change, v.idp(t)
			if change == nil {
				change = func(*ServiceProviderConfig) {}
			}
			if c.idp != nil {
				c.idp(idp)
			}
			_, err := v.sp(t, change).ParseResponse(idp, encode(xml), v.Now.Add(c.now))
			if (err == nil) != c.ok || err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v", err)
			}
		})
	}
}

func TestResponseShape(t *testing.T) {
	t.Parallel()
	v := load(t)
	xml := v.response(t, "assertion signed").XML
	assertion := cut(t, xml, "Assertion")
	encrypted := `<saml:EncryptedAssertion>x</saml:EncryptedAssertion>`
	for name, c := range map[string]struct{ message, code, text string }{
		"empty":                     {"", "SAML_INVALID_ENCODING", "Invalid base64-encoded SAML response"},
		"not base64":                {"%%%", "SAML_INVALID_ENCODING", "Invalid base64-encoded SAML response"},
		"not XML":                   {encode("not xml"), "SAML_INVALID_ENCODING", "Invalid base64-encoded SAML response"},
		"no assertion":              {encode(replace(t, xml, assertion, "")), "SAML_NO_ASSERTION", "SAML response contains no assertions"},
		"similar element":           {encode(replace(t, xml, assertion, `<saml:AssertionConsumerService/>`)), "SAML_NO_ASSERTION", "SAML response contains no assertions"},
		"two assertions":            {encode(replace(t, xml, assertion, assertion+strings.ReplaceAll(assertion, "_assertion", "_b"))), "SAML_MULTIPLE_ASSERTIONS", "SAML response contains 2 assertions, expected exactly 1"},
		"two encrypted":             {encode(replace(t, xml, assertion, encrypted+encrypted)), "SAML_MULTIPLE_ASSERTIONS", "SAML response contains 2 assertions, expected exactly 1"},
		"one of each":               {encode(replace(t, xml, assertion, assertion+encrypted)), "SAML_MULTIPLE_ASSERTIONS", "SAML response contains 2 assertions, expected exactly 1"},
		"one in an extension":       {encode(replace(t, xml, "<samlp:Status>", "<samlp:Extensions><saml:Assertion/></samlp:Extensions><samlp:Status>")), "SAML_MULTIPLE_ASSERTIONS", "SAML response contains 2 assertions, expected exactly 1"},
		"one in an unknown element": {encode(replace(t, xml, "<samlp:Status>", "<x><y><z><Assertion/></z></y></x><samlp:Status>")), "SAML_MULTIPLE_ASSERTIONS", "SAML response contains 2 assertions, expected exactly 1"},
		"two in broken XML":         {encode("<a><saml:Assertion/><Assertion>"), "SAML_MULTIPLE_ASSERTIONS", "SAML response contains 2 assertions, expected exactly 1"},
		"none in broken XML":        {encode("<a><b>"), "SAML_NO_ASSERTION", "SAML response contains no assertions"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := v.sp(t).ParseResponse(v.idp(t), c.message, v.Now)
			if e, ok := errors.AsType[*Error](err); !ok || e.Code != c.code || e.Message != c.text {
				t.Errorf("error %v", err)
			}
		})
	}
	t.Run("lines", func(t *testing.T) {
		t.Parallel()
		message := encode(xml)
		var lines strings.Builder
		for part := range slices.Chunk([]byte(message), 76) {
			lines.Write(part)
			lines.WriteString("\r\n")
		}
		if _, err := v.sp(t).ParseResponse(v.idp(t), lines.String(), v.Now); err != nil {
			t.Error(err)
		}
	})
	t.Run("one assertion in a comment and one in text", func(t *testing.T) {
		t.Parallel()
		changed := replace(t, xml, "<samlp:Status>", "<!--<saml:Assertion/>--><samlp:Status>")
		if _, err := v.sp(t).ParseResponse(v.idp(t), encode(changed), v.Now); err != nil {
			t.Error(err)
		}
	})
}

func TestBinding(t *testing.T) {
	t.Parallel()
	v := load(t)
	sp := v.sp(t)
	read := func(name string) *Response {
		res, err := sp.ParseResponse(v.idp(t), encode(v.response(t, name).XML), v.Now)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	here := []string{v.ACS}
	for name, c := range map[string]struct {
		res  *Response
		b    Binding
		code string
	}{
		"assertion signed":                 {read("assertion signed"), Binding{true, here}, ""},
		"both signed":                      {read("both signed"), Binding{true, here}, ""},
		"both signed, inherited prefixes":  {read("both signed, inherited prefixes"), Binding{true, here}, ""},
		"response signed":                  {read("response signed"), Binding{false, here}, ""},
		"response signed is not enough":    {read("response signed"), Binding{true, here}, "SAML_ASSERTION_SIGNATURE_REQUIRED"},
		"wrong signature of the assertion": {read("both signed, but the assertion was changed in between"), Binding{true, here}, "SAML_ASSERTION_SIGNATURE_REQUIRED"},
		"another recipient":                {read("assertion signed"), Binding{false, []string{"https://other.example.com"}}, "SAML_RECIPIENT_MISMATCH"},
		"no recipient":                     {&Response{}, Binding{false, here}, "SAML_RECIPIENT_MISSING"},
		"another destination":              {&Response{recipients: here, destination: "https://other.example.com"}, Binding{false, here}, "SAML_DESTINATION_MISMATCH"},
		"no destination":                   {&Response{recipients: here}, Binding{false, here}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code := ""
			if e, ok := errors.AsType[*Error](sp.CheckBinding(c.res, c.b)); ok {
				code = e.Code
			}
			if code != c.code {
				t.Errorf("code %q, want %q", code, c.code)
			}
		})
	}
	res := &Response{audiences: [][]string{{"a", "b"}, {"b"}}}
	if !res.HasAudience("a") || res.HasAudience("c") {
		t.Error("HasAudience is wrong")
	}
}

func TestPolicy(t *testing.T) {
	t.Parallel()
	signature := func(uri string) Algorithms { return Algorithms{Signature: []string{uri}} }
	digest := func(uri string) Algorithms { return Algorithms{Digest: []string{uri}} }
	key := func(uri string) Algorithms { return Algorithms{KeyEncryption: uri} }
	data := func(uri string) Algorithms { return Algorithms{DataEncryption: uri} }
	for name, c := range map[string]struct {
		p      Policy
		used   Algorithms
		code   string
		warned bool
	}{
		"nothing":                    {used: Algorithms{}},
		"secure signature":           {used: signature(RSASHA256)},
		"deprecated signature":       {used: signature(RSASHA1), warned: true},
		"rejected signature":         {p: Policy{Deprecated: Reject}, used: signature(RSASHA1), code: codeDeprecated},
		"allowed signature":          {p: Policy{Deprecated: Allow}, used: signature(RSASHA1)},
		"listed signature":           {p: Policy{Signature: []string{RSASHA1}, Deprecated: Reject}, used: signature(RSASHA1)},
		"signature not listed":       {p: Policy{Signature: []string{RSASHA512}}, used: signature(RSASHA256), code: codeNotAllowed},
		"unknown signature":          {used: signature("urn:x"), code: codeUnknown},
		"one of several signatures":  {p: Policy{Deprecated: Reject}, used: Algorithms{Signature: []string{RSASHA256, RSASHA1}}, code: codeDeprecated},
		"deprecated digest":          {used: digest(SHA1), warned: true},
		"rejected digest":            {p: Policy{Deprecated: Reject}, used: digest(SHA1), code: codeDeprecated},
		"digest not listed":          {p: Policy{Digest: []string{SHA512}}, used: digest(SHA256), code: codeNotAllowed},
		"secure encryption":          {used: Algorithms{KeyEncryption: RSAOAEP, DataEncryption: AES256GCM}},
		"deprecated key encryption":  {used: key(RSA15), warned: true},
		"rejected key encryption":    {p: Policy{Deprecated: Reject}, used: key(RSA15), code: codeDeprecated},
		"deprecated data encryption": {used: data(TripleDESCBC), warned: true},
		"rejected data encryption":   {p: Policy{Deprecated: Reject}, used: data(TripleDESCBC), code: codeDeprecated},
		"encryption not listed":      {p: Policy{DataEncryption: []string{AES256GCM}}, used: data(AES256CBC), code: codeNotAllowed},
		"key not listed":             {p: Policy{KeyEncryption: []string{RSAOAEPSHA256}}, used: key(RSAOAEP), code: codeNotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var log bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&log, nil))
			err := errors.Join(c.p.CheckSignature(c.used, logger), c.p.checkEncryption(c.used, logger))
			code := ""
			if e, ok := errors.AsType[*Error](err); ok {
				code = e.Code
			}
			if code != c.code {
				t.Errorf("error %v, want %q", err, c.code)
			}
			if warned := strings.Contains(log.String(), "deprecated"); warned != c.warned {
				t.Errorf("logged %q", log.String())
			}
		})
	}
}

func TestConfiguredAlgorithms(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		p                 Policy
		signature, digest string
		code              string
		warned            bool
	}{
		"nothing":               {},
		"secure":                {signature: RSASHA256, digest: SHA256},
		"short names":           {signature: "rsa-sha512", digest: "SHA512"},
		"digest as signature":   {signature: "sha256"},
		"elliptic curve":        {signature: "ecdsa-sha384"},
		"deprecated signature":  {signature: RSASHA1, warned: true},
		"deprecated short name": {signature: "sha1", warned: true},
		"deprecated digest":     {digest: "sha1", warned: true},
		"allowed":               {p: Policy{Deprecated: Allow}, signature: RSASHA1, digest: SHA1},
		"rejected signature":    {p: Policy{Deprecated: Reject}, signature: RSASHA1, digest: SHA256, code: codeDeprecatedConfig},
		"rejected digest":       {p: Policy{Deprecated: Reject}, signature: RSASHA256, digest: SHA1, code: codeDeprecatedConfig},
		"signature not listed":  {p: Policy{Signature: []string{RSASHA512}}, signature: RSASHA256, code: codeNotAllowed},
		"digest not listed":     {p: Policy{Digest: []string{SHA512}}, digest: SHA256, code: codeNotAllowed},
		"short names in lists":  {p: Policy{Signature: []string{"rsa-sha256"}, Digest: []string{"sha256"}}, signature: RSASHA256, digest: "SHA256"},
		"unknown signature":     {signature: "rsa-sha257", code: codeUnknown},
		"unknown digest":        {digest: "sha-256", code: codeUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var log bytes.Buffer
			err := c.p.CheckConfig(c.signature, c.digest, slog.New(slog.NewTextHandler(&log, nil)))
			code := ""
			if e, ok := errors.AsType[*Error](err); ok {
				code = e.Code
			}
			if code != c.code {
				t.Errorf("error %v, want %q", err, c.code)
			}
			if warned := strings.Contains(log.String(), "deprecated"); warned != c.warned {
				t.Errorf("logged %q", log.String())
			}
		})
	}
}

// TestPolicyOnMessages makes sure that the policy sees the algorithms of real
// messages, and refuses an encryption before the key is used.
func TestPolicyOnMessages(t *testing.T) {
	t.Parallel()
	v := load(t)
	res, err := v.sp(t).ParseResponse(v.idp(t), encode(v.response(t, "assertion signed with sha1").XML), v.Now)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Algorithms.Signature, []string{RSASHA1}) || !slices.Equal(res.Algorithms.Digest, []string{SHA1}) {
		t.Errorf("algorithms %+v", res.Algorithms)
	}
	idp := v.idp(t)
	idp.EncryptedAssertions = true
	for name, code := range map[string]string{
		"encrypted with RSA 1.5":    codeDeprecated,
		"encrypted with Triple DES": codeDeprecated,
		"encrypted with aes256-cbc": codeNotAllowed,
	} {
		sp := v.sp(t, func(c *ServiceProviderConfig) {
			c.Policy = Policy{Deprecated: Reject}
			if code == codeNotAllowed {
				c.Policy.DataEncryption = []string{AES256GCM}
			}
			c.DecryptionKey = "never used"
		})
		_, err := sp.ParseResponse(idp, encode(v.response(t, name).XML), v.Now)
		if e, ok := errors.AsType[*Error](err); !ok || e.Code != code {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

func decodeRedirect(t *testing.T, target, parameter string) (message string, query url.Values, raw string) {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	compressed, err := base64.StdEncoding.DecodeString(u.Query().Get(parameter))
	if err != nil {
		t.Fatal(err)
	}
	xml, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	if err != nil {
		t.Fatal(err)
	}
	return string(xml), u.Query(), u.RawQuery
}

func TestAuthnRequest(t *testing.T) {
	t.Parallel()
	v := load(t)
	idp := v.idp(t)
	req, err := v.sp(t).AuthnRequest(idp, "state & more", v.Now)
	if err != nil {
		t.Fatal(err)
	}
	xml, query, _ := decodeRedirect(t, req.URL, "SAMLRequest")
	want := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` + req.ID +
		`" Version="2.0" IssueInstant="2026-01-15T12:00:00.000Z" Destination="https://idp.example.com/sso" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="https://sp.example.com/acs"><saml:Issuer>https://sp.example.com</saml:Issuer><samlp:NameIDPolicy Format="` + NameIDEmail + `" AllowCreate="true"/></samlp:AuthnRequest>`
	if xml != want {
		t.Errorf("got\n%s\nwant\n%s", xml, want)
	}
	if query.Get("RelayState") != "state & more" || query.Has("Signature") || query.Has("SigAlg") {
		t.Errorf("query %v", query)
	}

	t.Run("signed", func(t *testing.T) {
		t.Parallel()
		sp := v.sp(t, func(c *ServiceProviderConfig) { c.SignRequests, c.SigningKey = true, v.Keys["sp"].Key })
		if _, err := sp.AuthnRequest(idp, "", v.Now); err == nil {
			t.Error("the identity provider does not want signed requests, and nothing says so")
		}
		idp := v.idp(t)
		idp.WantsSignedRequests = true
		req, err := sp.AuthnRequest(idp, "state", v.Now)
		if err != nil {
			t.Fatal(err)
		}
		_, query, raw := decodeRedirect(t, req.URL, "SAMLRequest")
		signature, err := base64.StdEncoding.DecodeString(query.Get("Signature"))
		if err != nil {
			t.Fatal(err)
		}
		covered, _, _ := strings.Cut(raw, "&Signature=")
		sum := sha256.Sum256([]byte(covered))
		if err := rsa.VerifyPKCS1v15(&testKey(t).PublicKey, crypto.SHA256, sum[:], signature); err != nil {
			t.Error(err)
		}
		if query.Get("SigAlg") != RSASHA256 || query.Get("RelayState") != "state" {
			t.Errorf("query %v", query)
		}
		sp.SigningKey = ""
		if _, err := sp.AuthnRequest(idp, "state", v.Now); !errors.Is(err, errPrivateKey) {
			t.Errorf("without a key: error %v", err)
		}
	})
	t.Run("target with a query", func(t *testing.T) {
		t.Parallel()
		idp, err := NewIdentityProvider(IdentityProviderConfig{EntityID: "idp", SignOn: []Service{{BindingRedirect, "https://idp.example.com/sso?tenant=1"}}})
		if err != nil {
			t.Fatal(err)
		}
		req, err := v.sp(t).AuthnRequest(idp, "", v.Now)
		if err != nil || !strings.HasPrefix(req.URL, "https://idp.example.com/sso?tenant=1&SAMLRequest=") {
			t.Errorf("%v, error %v", req, err)
		}
	})
	t.Run("no redirect binding", func(t *testing.T) {
		t.Parallel()
		idp, err := NewIdentityProvider(IdentityProviderConfig{EntityID: "idp", SignOn: []Service{{BindingPost, "https://idp.example.com/sso"}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.sp(t).AuthnRequest(idp, "", v.Now); err == nil {
			t.Error("no error")
		}
	})
}

func TestLogoutMessages(t *testing.T) {
	t.Parallel()
	v := load(t)
	sp, idp := v.sp(t), v.idp(t)
	req, err := sp.LogoutRequest(idp, `ada&"<b>`, "_session", "/bye", v.Now)
	if err != nil {
		t.Fatal(err)
	}
	xml, query, _ := decodeRedirect(t, req.URL, "SAMLRequest")
	for _, part := range []string{`ID="` + req.ID + `"`, `Destination="https://idp.example.com/slo"`, `>ada&amp;&quot;&lt;b&gt;</saml:NameID><samlp:SessionIndex>_session</samlp:SessionIndex></samlp:LogoutRequest>`} {
		if !strings.Contains(xml, part) {
			t.Errorf("%s\nlacks %s", xml, part)
		}
	}
	if query.Get("RelayState") != "/bye" {
		t.Errorf("query %v", query)
	}
	req, err = sp.LogoutRequest(idp, "ada", "", "", v.Now)
	if err != nil {
		t.Fatal(err)
	}
	if xml, _, _ := decodeRedirect(t, req.URL, "SAMLRequest"); strings.Contains(xml, "SessionIndex") {
		t.Errorf("empty session in %s", xml)
	}

	in := &LogoutRequest{ID: "_1"}
	res, err := sp.LogoutResponse(idp, in, BindingRedirect, "x", v.Now)
	if err != nil {
		t.Fatal(err)
	}
	if xml, _, _ := decodeRedirect(t, res.URL, "SAMLResponse"); !strings.Contains(xml, `InResponseTo="_1"`) || !strings.Contains(xml, statusSuccess) {
		t.Errorf("response %s", xml)
	}
	res, err = sp.LogoutResponse(idp, in, BindingPost, "x", v.Now)
	if err != nil || res.Action != "https://idp.example.com/slo-post" || res.URL != "" {
		t.Errorf("response %+v, error %v", res, err)
	}
	none, err := NewIdentityProvider(IdentityProviderConfig{EntityID: "idp", SignOn: []Service{{BindingRedirect, "https://idp.example.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.LogoutResponse(none, in, BindingPost, "", v.Now); !errors.Is(err, ErrNoLogoutService) {
		t.Errorf("error %v", err)
	}
	if _, err := sp.LogoutRequest(none, "ada", "", "", v.Now); err == nil {
		t.Error("no error without a logout service")
	}
}

func TestLogoutLimits(t *testing.T) {
	t.Parallel()
	v := load(t)
	i := slices.IndexFunc(v.Logouts, func(l logoutVector) bool { return l.Name == "LogoutRequest, post" })
	raw, _ := base64.StdEncoding.DecodeString(v.Logouts[i].Message)
	xml := string(raw)
	parse := func(m Received) error {
		_, err := v.sp(t).ParseLogoutRequest(v.idp(t), m, false, v.Now)
		return err
	}
	post := func(xml string) error { return parse(Received{Binding: BindingPost, Message: encode(xml)}) }
	limit := func(d time.Duration) string {
		return replace(t, xml, `Version="2.0"`, `Version="2.0" NotOnOrAfter="`+instant(v.Now.Add(d))+`"`)
	}
	if err := post(limit(time.Second)); err != nil {
		t.Errorf("not expired: %v", err)
	}
	if err := post(limit(-time.Second)); !errors.Is(err, ErrInvalid) {
		t.Errorf("expired: %v", err)
	}
	response := v.response(t, "response signed").XML
	if err := post(response); !errors.Is(err, ErrInvalid) {
		t.Errorf("a login response: %v", err)
	}
	var bomb bytes.Buffer
	w, _ := flate.NewWriter(&bomb, flate.BestCompression)
	_, _ = io.CopyN(w, zeros{}, 1<<28)
	_ = w.Close()
	if err := parse(Received{Binding: BindingRedirect, Message: base64.StdEncoding.EncodeToString(bomb.Bytes())}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "too large") {
		t.Errorf("a message that expands to 256 MiB: %v", err)
	}
	for _, garbage := range []string{"garbage", "%", ""} {
		if err := parse(Received{Binding: BindingRedirect, Message: garbage}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", garbage, err)
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
