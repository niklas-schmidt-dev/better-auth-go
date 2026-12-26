package saml

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// Transforms and canonicalization methods.
const (
	transformEnveloped = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	c14nExclusive      = "http://www.w3.org/2001/10/xml-exc-c14n#"
	c14nInclusive      = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
)

var (
	errUnsigned  = errors.New("saml: element has no signature")
	errSignature = errors.New("saml: signature is not valid")
)

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errSignature, fmt.Sprintf(format, args...))
}

// signed is an element whose signature was verified.
type signed struct {
	// element was read from the very bytes the signature covers. Nothing
	// outside them, such as the document the element came from or the content of
	// the signature itself, may be used as if it were signed.
	element   *etree.Element
	algorithm string
	digest    string
}

// verify checks the signature that is a direct child of e and signs e.
//
// It accepts the one shape SAML allows (SAML Core 5.4): a single reference to
// the parent of the signature, with the enveloped-signature transform and a
// canonicalization. That leaves no room for signature wrapping, in which a valid
// signature covers another element than the one that is read.
//
// The value of the signature is checked first, so that only documents of the
// identity provider cause the work of canonicalizing them.
func verify(e *etree.Element, certificates []string) (*signed, error) {
	signature, err := only(e, nsDSig, "Signature")
	if err != nil {
		return nil, err
	}
	if signature == nil {
		return nil, errUnsigned
	}
	info, err := only(signature, nsDSig, "SignedInfo")
	if err != nil || info == nil {
		return nil, refuse("SignedInfo is missing or ambiguous")
	}
	method, err := only(info, nsDSig, "CanonicalizationMethod")
	if err != nil || method == nil {
		return nil, refuse("CanonicalizationMethod is missing or ambiguous")
	}
	canonical, err := canonicalize(info, nil, method)
	if err != nil {
		return nil, err
	}
	// From here on SignedInfo is what was signed, not what the document has.
	if info, err = parse(canonical); err != nil || !is(info, nsDSig, "SignedInfo") {
		return nil, refuse("SignedInfo cannot be read")
	}
	algorithm, err := only(info, nsDSig, "SignatureMethod")
	if err != nil || algorithm == nil {
		return nil, refuse("SignatureMethod is missing or ambiguous")
	}
	value, err := only(signature, nsDSig, "SignatureValue")
	if err != nil || value == nil {
		return nil, refuse("SignatureValue is missing or ambiguous")
	}
	raw, err := decodeBase64(text(value))
	if err != nil {
		return nil, refuse("SignatureValue is not base64")
	}
	keys, err := verificationKeys(signature, certificates)
	if err != nil {
		return nil, err
	}
	out := &signed{algorithm: attr(algorithm, "Algorithm")}
	if !slices.ContainsFunc(keys, func(key crypto.PublicKey) bool { return checkSignature(out.algorithm, key, canonical, raw) }) {
		return nil, refuse("no configured certificate verifies it")
	}

	covered, err := dereference(e, signature, info, out)
	if err != nil {
		return nil, err
	}
	if out.element, err = parse(covered); err != nil {
		return nil, refuse("the signed content cannot be read")
	}
	if out.element.Tag != e.Tag || out.element.NamespaceURI() != e.NamespaceURI() || attr(out.element, "ID") != attr(e, "ID") {
		return nil, refuse("it covers another element")
	}
	return out, nil
}

// dereference returns the bytes of e that info refers to, after comparing their
// digest.
func dereference(e, signature, info *etree.Element, out *signed) ([]byte, error) {
	reference, err := only(info, nsDSig, "Reference")
	if err != nil || reference == nil {
		return nil, refuse("it needs exactly one reference")
	}
	id := attr(e, "ID")
	uri, ok := lookup(reference, "URI")
	switch {
	case id == "" || !ok:
		return nil, refuse("the element or the reference has no id")
	case uri == "" && isRoot(e):
		// The whole document.
	case uri != "#"+id:
		return nil, refuse("it refers to another element")
	}

	enveloped, canonicalization := false, (*etree.Element)(nil)
	transforms, err := only(reference, nsDSig, "Transforms")
	if err != nil {
		return nil, err
	}
	for t := range children(transforms, nsDSig, "Transform") {
		switch algorithm := attr(t, "Algorithm"); {
		case canonicalization != nil:
			return nil, refuse("a transform follows the canonicalization")
		case algorithm == transformEnveloped && !enveloped:
			enveloped = true
		case algorithm == transformEnveloped:
			return nil, refuse("a transform is repeated")
		default:
			canonicalization = t // which refuses unknown ones
		}
	}
	if !enveloped {
		return nil, refuse("the enveloped-signature transform is missing")
	}
	covered, err := canonicalize(e, signature, canonicalization)
	if err != nil {
		return nil, err
	}

	method, err := only(reference, nsDSig, "DigestMethod")
	if err != nil {
		return nil, err
	}
	out.digest = attr(method, "Algorithm")
	sum, ok := digestMethods[out.digest]
	if !ok {
		return nil, refuse("unsupported digest %q", out.digest)
	}
	value, err := only(reference, nsDSig, "DigestValue")
	if err != nil {
		return nil, err
	}
	want, err := decodeBase64(text(value))
	if err != nil {
		return nil, refuse("DigestValue is not base64")
	}
	h := sum.New()
	h.Write(covered)
	if subtle.ConstantTimeCompare(h.Sum(nil), want) != 1 {
		return nil, refuse("the content was changed")
	}
	return covered, nil
}

// canonicalize serializes e without its child drop, which may be nil, with the
// algorithm that method names. Comments are always left out: a reference within
// a document does not include them (XML Signature 4.4.3.3). A nil method is
// inclusive canonicalization, the default for a reference without any.
func canonicalize(e *etree.Element, drop etree.Token, method *etree.Element) ([]byte, error) {
	algorithm := c14nInclusive
	if method != nil {
		algorithm = strings.TrimSuffix(attr(method, "Algorithm"), "WithComments")
	}
	switch algorithm {
	case c14nInclusive, c14nInclusive + "#":
		return dsig.MakeC14N10RecCanonicalizer().Canonicalize(detach(e, drop, true))
	case c14nExclusive:
		inclusive, err := only(method, c14nExclusive, "InclusiveNamespaces")
		if err != nil {
			return nil, err
		}
		prefixes := attr(inclusive, "PrefixList")
		c := detach(e, drop, false)
		if slices.Contains(strings.Fields(prefixes), "#default") && redeclaresDefault(c) {
			return nil, refuse("a default namespace in PrefixList is not supported")
		}
		return dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList(prefixes).Canonicalize(c)
	}
	return nil, refuse("unsupported canonicalization %q", algorithm)
}

// detach returns a copy of e that declares all namespaces in scope, so that it
// can be canonicalized on its own. With inherit it also gets the xml attributes
// of its ancestors, which belong to the inclusive form.
func detach(e *etree.Element, drop etree.Token, inherit bool) *etree.Element {
	c := e.Copy()
	if drop != nil {
		c.RemoveChildAt(slices.Index(e.Child, drop))
	}
	has := func(space, key string) bool {
		return slices.ContainsFunc(c.Attr, func(a etree.Attr) bool { return a.Space == space && a.Key == key })
	}
	for p := e.Parent(); p != nil; p = p.Parent() {
		for _, a := range p.Attr {
			namespace := a.Space == "xmlns" || a.Space == "" && a.Key == "xmlns"
			if (namespace || inherit && a.Space == "xml") && !has(a.Space, a.Key) {
				c.Attr = append(c.Attr, etree.Attr{Space: a.Space, Key: a.Key, Value: a.Value})
			}
		}
	}
	// Undoing a default namespace has no effect on the outermost element and is
	// not part of its canonical form.
	c.Attr = slices.DeleteFunc(c.Attr, func(a etree.Attr) bool { return a.Space == "" && a.Key == "xmlns" && a.Value == "" })
	return c
}

// redeclaresDefault reports whether treating the default namespace of e as an
// inclusive one changes the canonical form, which the canonicalizer cannot do.
func redeclaresDefault(e *etree.Element) bool {
	for d := range descendants(e) {
		if _, ok := lookup(d, "xmlns"); ok && (d != e || e.Space != "") {
			return true
		}
	}
	return false
}

// verificationKeys returns the keys that may have made a signature. All of them
// come from the configuration. A certificate inside the signature only selects
// one, since whoever writes the message chooses it.
func verificationKeys(signature *etree.Element, certificates []string) ([]crypto.PublicKey, error) {
	named := ""
	for d := range descendants(signature) {
		if is(d, nsDSig, "X509Certificate") {
			body, err := certificateBody(text(d))
			if err != nil {
				return nil, err
			}
			named = body
			break
		}
	}
	var keys []crypto.PublicKey
	var failed error
	for _, body := range certificates {
		if named != "" && body != named {
			continue
		}
		key, err := publicKey(body)
		if err != nil {
			failed = err
			continue
		}
		keys = append(keys, key)
	}
	switch {
	case len(keys) > 0:
		return keys, nil
	case failed != nil:
		return nil, failed
	}
	return nil, refuse("its certificate is not one of the identity provider")
}

// checkSignature verifies a signature value.
func checkSignature(algorithm string, key crypto.PublicKey, message, signature []byte) bool {
	m, ok := signatureMethods[algorithm]
	if !ok {
		return false
	}
	h := m.hash.New()
	h.Write(message)
	sum := h.Sum(nil)
	switch key := key.(type) {
	case *rsa.PublicKey:
		switch m.scheme {
		case pkcs1:
			return rsa.VerifyPKCS1v15(key, m.hash, sum, signature) == nil
		case pss:
			return rsa.VerifyPSS(key, m.hash, sum, signature, nil) == nil
		}
	case *ecdsa.PublicKey:
		size := (key.Curve.Params().BitSize + 7) / 8
		if m.scheme != ecdsaRaw || len(signature) != 2*size {
			return false
		}
		r, s := new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:])
		return ecdsa.Verify(key, sum, r, s)
	}
	return false
}

// signQuery signs the query of a redirect with RSA-SHA256.
func signQuery(key *rsa.PrivateKey, query string) ([]byte, error) {
	h := crypto.SHA256.New()
	h.Write([]byte(query))
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h.Sum(nil))
}

// decodeBase64 ignores white space, with which most senders wrap lines.
func decodeBase64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.Join(strings.Fields(s), ""), "=")
	if strings.ContainsAny(s, "-_") {
		return base64.RawURLEncoding.DecodeString(s)
	}
	return base64.RawStdEncoding.DecodeString(s)
}
