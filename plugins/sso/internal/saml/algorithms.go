package saml

import (
	"crypto"
	"log/slog"
	"slices"
	"strings"

	_ "crypto/sha1" // for signatures of old identity providers, see Policy
	_ "crypto/sha256"
	_ "crypto/sha512"
)

// Signature algorithms.
const (
	RSASHA1     = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
	RSASHA256   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	RSASHA384   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	RSASHA512   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	RSAPSS256   = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"
	ECDSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	ECDSASHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
	ECDSASHA512 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"
)

// Digest algorithms.
const (
	SHA1   = "http://www.w3.org/2000/09/xmldsig#sha1"
	SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
	SHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	SHA512 = "http://www.w3.org/2001/04/xmlenc#sha512"
)

// Key encryption algorithms. RSA15 is never decrypted, whatever the policy says:
// its padding lets a sender read messages of others.
const (
	RSA15         = "http://www.w3.org/2001/04/xmlenc#rsa-1_5"
	RSAOAEP       = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
	RSAOAEPSHA256 = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
)

// Data encryption algorithms. TripleDESCBC is never decrypted either.
const (
	TripleDESCBC = "http://www.w3.org/2001/04/xmlenc#tripledes-cbc"
	AES128CBC    = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"
	AES192CBC    = "http://www.w3.org/2001/04/xmlenc#aes192-cbc"
	AES256CBC    = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
	AES128GCM    = "http://www.w3.org/2009/xmlenc11#aes128-gcm"
	AES192GCM    = "http://www.w3.org/2009/xmlenc11#aes192-gcm"
	AES256GCM    = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
)

type scheme uint8

const (
	pkcs1 scheme = iota
	pss
	ecdsaRaw
)

type signatureMethod struct {
	scheme scheme
	hash   crypto.Hash
}

// signatureMethods are those that are verified at all. HMAC is missing on
// purpose: it would accept the public certificate as the key.
var signatureMethods = map[string]signatureMethod{
	RSASHA1: {pkcs1, crypto.SHA1}, RSASHA256: {pkcs1, crypto.SHA256}, RSASHA384: {pkcs1, crypto.SHA384}, RSASHA512: {pkcs1, crypto.SHA512},
	RSAPSS256:   {pss, crypto.SHA256},
	ECDSASHA256: {ecdsaRaw, crypto.SHA256}, ECDSASHA384: {ecdsaRaw, crypto.SHA384}, ECDSASHA512: {ecdsaRaw, crypto.SHA512},
}

var digestMethods = map[string]crypto.Hash{SHA1: crypto.SHA1, SHA256: crypto.SHA256, SHA384: crypto.SHA384, SHA512: crypto.SHA512}

// Deprecation says what happens to a deprecated algorithm.
type Deprecation uint8

const (
	// Warn accepts it and writes to the log.
	Warn Deprecation = iota
	// Reject refuses it.
	Reject
	// Allow accepts it silently.
	Allow
)

// Policy restricts algorithms. A list replaces the default rules for its kind,
// so a deprecated algorithm in it is accepted.
type Policy struct {
	Deprecated     Deprecation
	Signature      []string
	Digest         []string
	KeyEncryption  []string
	DataEncryption []string
}

const (
	codeNotAllowed       = "SAML_ALGORITHM_NOT_ALLOWED"
	codeUnknown          = "SAML_UNKNOWN_ALGORITHM"
	codeDeprecated       = "SAML_DEPRECATED_ALGORITHM"
	codeDeprecatedConfig = "SAML_DEPRECATED_CONFIG_ALGORITHM"
)

// Algorithms are those a message was protected with.
type Algorithms struct {
	Signature      []string
	Digest         []string
	KeyEncryption  string
	DataEncryption string
}

// rule judges one kind of algorithm.
type rule struct {
	kind       string // "signature"
	allowed    []string
	deprecated string
	known      []string // nil if others were refused before
	advice     string
}

func (p *Policy) signature() rule {
	return rule{"signature", p.Signature, RSASHA1, []string{RSASHA256, RSASHA384, RSASHA512, RSAPSS256, ECDSASHA256, ECDSASHA384, ECDSASHA512}, "Please configure your IdP to use SHA-256 or stronger."}
}

func (p *Policy) digest() rule {
	return rule{"digest", p.Digest, SHA1, []string{SHA256, SHA384, SHA512}, "Please configure your IdP to use SHA-256 or stronger."}
}

// CheckSignature judges the algorithms that sign a message. Warnings go to log.
// Those that encrypt it are judged before it is decrypted.
func (p *Policy) CheckSignature(a Algorithms, log *slog.Logger) error {
	for _, s := range a.Signature {
		if err := p.check(p.signature(), s, log); err != nil {
			return err
		}
	}
	for _, s := range a.Digest {
		if err := p.check(p.digest(), s, log); err != nil {
			return err
		}
	}
	return nil
}

func (p *Policy) checkEncryption(a Algorithms, log *slog.Logger) error {
	if err := p.check(rule{"key encryption", p.KeyEncryption, RSA15, nil, "Please configure your IdP to use RSA-OAEP."}, a.KeyEncryption, log); err != nil {
		return err
	}
	return p.check(rule{"data encryption", p.DataEncryption, TripleDESCBC, nil, "Please configure your IdP to use AES-GCM."}, a.DataEncryption, log)
}

func (p *Policy) check(r rule, algorithm string, log *slog.Logger) error {
	switch {
	case algorithm == "":
	case r.allowed != nil:
		if !slices.Contains(r.allowed, algorithm) {
			return &Error{codeNotAllowed, "SAML " + r.kind + " algorithm not in allow-list: " + algorithm}
		}
	case algorithm == r.deprecated:
		return p.deprecated(log, codeDeprecated, "SAML response uses deprecated "+r.kind+" algorithm: "+algorithm+". "+r.advice)
	case r.known != nil && !slices.Contains(r.known, algorithm):
		return &Error{codeUnknown, "SAML " + r.kind + " algorithm not recognized: " + algorithm}
	}
	return nil
}

func (p *Policy) deprecated(log *slog.Logger, code, message string) error {
	switch p.Deprecated {
	case Reject:
		return &Error{code, message}
	case Warn:
		log.Warn(message)
	}
	return nil
}

// Short names that configurations use for algorithms.
var (
	signatureNames = map[string]string{
		"sha1": RSASHA1, "sha256": RSASHA256, "sha384": RSASHA384, "sha512": RSASHA512,
		"rsa-sha1": RSASHA1, "rsa-sha256": RSASHA256, "rsa-sha384": RSASHA384, "rsa-sha512": RSASHA512,
		"ecdsa-sha256": ECDSASHA256, "ecdsa-sha384": ECDSASHA384, "ecdsa-sha512": ECDSASHA512,
	}
	digestNames = map[string]string{"sha1": SHA1, "sha256": SHA256, "sha384": SHA384, "sha512": SHA512}
)

// CheckConfig judges the algorithms a provider is configured with. Both may be
// empty or a short name such as "rsa-sha256".
func (p *Policy) CheckConfig(signature, digest string, log *slog.Logger) error {
	check := func(r rule, names map[string]string, given string) error {
		if given == "" {
			return nil
		}
		uri := func(name string) string {
			if long, ok := names[strings.ToLower(name)]; ok {
				return long
			}
			return name
		}
		algorithm := uri(given)
		switch {
		case r.allowed != nil:
			if !slices.ContainsFunc(r.allowed, func(name string) bool { return uri(name) == algorithm }) {
				return &Error{codeNotAllowed, "SAML " + r.kind + " algorithm not in allow-list: " + given}
			}
		case algorithm == r.deprecated:
			return p.deprecated(log, codeDeprecatedConfig, "SAML config uses deprecated "+r.kind+" algorithm: "+given+". Consider using SHA-256 or stronger.")
		case !slices.Contains(r.known, algorithm):
			return &Error{codeUnknown, "SAML " + r.kind + " algorithm not recognized: " + given}
		}
		return nil
	}
	if err := check(p.signature(), signatureNames, signature); err != nil {
		return err
	}
	return check(p.digest(), digestNames, digest)
}
