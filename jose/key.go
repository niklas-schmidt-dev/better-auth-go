package jose

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256" // hashes named in the algorithm table
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"

	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Algorithm is a JWS signature algorithm.
type Algorithm string

// Supported algorithms. EdDSA and Ed25519 name the same signature.
const (
	EdDSA   Algorithm = "EdDSA"
	Ed25519 Algorithm = "Ed25519"
	ES256   Algorithm = "ES256"
	ES384   Algorithm = "ES384"
	ES512   Algorithm = "ES512"
	RS256   Algorithm = "RS256"
	RS384   Algorithm = "RS384"
	RS512   Algorithm = "RS512"
	PS256   Algorithm = "PS256"
	PS384   Algorithm = "PS384"
	PS512   Algorithm = "PS512"
	HS256   Algorithm = "HS256"
	HS384   Algorithm = "HS384"
	HS512   Algorithm = "HS512"
)

// RSA keys below minRSABits are refused, as the RFC demands; the upper bound
// keeps a hostile key set from buying expensive verifications.
const (
	defaultRSABits = 3072
	minRSABits     = 2048
	maxRSABits     = 8192
)

type family uint8

const (
	familyEd25519 family = iota
	familyECDSA
	familyRSA
	familyPSS
	familyHMAC
)

type algorithmSpec struct {
	family  family
	keyType string // JWK kty
	hash    crypto.Hash
	curve   elliptic.Curve
}

func (s *algorithmSpec) curveName() string {
	switch s.family {
	case familyEd25519:
		return "Ed25519"
	case familyECDSA:
		return s.curve.Params().Name
	}
	return ""
}

var algorithms = map[Algorithm]*algorithmSpec{
	EdDSA:   {familyEd25519, "OKP", 0, nil},
	Ed25519: {familyEd25519, "OKP", 0, nil},
	ES256:   {familyECDSA, "EC", crypto.SHA256, elliptic.P256()},
	ES384:   {familyECDSA, "EC", crypto.SHA384, elliptic.P384()},
	ES512:   {familyECDSA, "EC", crypto.SHA512, elliptic.P521()},
	RS256:   {familyRSA, "RSA", crypto.SHA256, nil},
	RS384:   {familyRSA, "RSA", crypto.SHA384, nil},
	RS512:   {familyRSA, "RSA", crypto.SHA512, nil},
	PS256:   {familyPSS, "RSA", crypto.SHA256, nil},
	PS384:   {familyPSS, "RSA", crypto.SHA384, nil},
	PS512:   {familyPSS, "RSA", crypto.SHA512, nil},
	HS256:   {familyHMAC, "oct", crypto.SHA256, nil},
	HS384:   {familyHMAC, "oct", crypto.SHA384, nil},
	HS512:   {familyHMAC, "oct", crypto.SHA512, nil},
}

// Symmetric reports whether a is an HMAC algorithm.
func (a Algorithm) Symmetric() bool {
	spec := algorithms[a]
	return spec != nil && spec.family == familyHMAC
}

// Key is a signing or verification key bound to one algorithm. It is immutable
// and safe for concurrent use. A Key is also the [KeySource] that always
// returns itself.
type Key struct {
	id     string
	alg    Algorithm
	spec   *algorithmSpec
	public crypto.PublicKey         // nil for HMAC
	signer crypto.Signer            // nil for public keys and HMAC
	mac    func(data []byte) []byte // HMAC only
}

// NewKey binds key to alg. The key is an ed25519, *ecdsa or *rsa public key,
// or a crypto.Signer with such a public key: a private key, or one that lives
// in an HSM or a KMS.
func NewKey(alg Algorithm, key any) (*Key, error) {
	spec := algorithms[alg]
	if spec == nil {
		return nil, unsupportedAlgorithm(alg)
	}
	k := &Key{alg: alg, spec: spec, public: key}
	if signer, ok := key.(crypto.Signer); ok {
		k.signer, k.public = signer, signer.Public()
	}
	fits := false
	switch public := k.public.(type) {
	case ed25519.PublicKey:
		fits = spec.family == familyEd25519 && len(public) == ed25519.PublicKeySize
	case *ecdsa.PublicKey:
		if spec.family == familyECDSA && public.Curve == spec.curve {
			_, err := public.Bytes() // refuses points off the curve
			fits = err == nil
		}
	case *rsa.PublicKey:
		if spec.family != familyRSA && spec.family != familyPSS {
			break
		}
		if bits := public.N.BitLen(); bits < minRSABits {
			return nil, invalidKey(string(alg) + " requires key modulusLength to be 2048 bits or larger")
		} else if bits > maxRSABits {
			return nil, invalidKey("RSA key is too large")
		}
		fits = true
	}
	if !fits {
		return nil, invalidKey(fmt.Sprintf("%T does not fit the %s algorithm", key, alg))
	}
	return k, nil
}

// GenerateKey creates a private key for alg. RSA keys have 3072 bits.
func GenerateKey(alg Algorithm) (*Key, error) {
	spec := algorithms[alg]
	if spec == nil || spec.family == familyHMAC {
		return nil, unsupportedAlgorithm(alg)
	}
	var signer crypto.Signer
	var err error
	switch spec.family {
	case familyEd25519:
		_, signer, err = ed25519.GenerateKey(nil)
	case familyECDSA:
		signer, err = ecdsa.GenerateKey(spec.curve, rand.Reader)
	default:
		return GenerateRSAKey(alg, defaultRSABits)
	}
	if err != nil {
		return nil, err
	}
	return NewKey(alg, signer)
}

// GenerateRSAKey creates an RSA key with the given modulus size, at least 2048
// bits.
func GenerateRSAKey(alg Algorithm, bits int) (*Key, error) {
	if spec := algorithms[alg]; spec == nil || spec.keyType != "RSA" {
		return nil, unsupportedAlgorithm(alg)
	}
	if bits < minRSABits || bits > maxRSABits {
		return nil, invalidKey("Invalid or unsupported modulusLength option provided, 2048 bits or larger keys must be used")
	}
	private, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, err
	}
	return NewKey(alg, private)
}

// ParsePEM reads a PKCS #8 "PRIVATE KEY" or an SPKI "PUBLIC KEY" block.
func ParsePEM(alg Algorithm, data []byte) (*Key, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, invalidKey("no PEM block found")
	}
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "PUBLIC KEY":
		key, err = x509.ParsePKIXPublicKey(block.Bytes)
	default:
		return nil, invalidKey("PEM block is neither a PKCS #8 private key nor an SPKI public key")
	}
	if err != nil {
		return nil, &kindError{kind: ErrInvalidKey, text: "malformed PEM key", cause: err}
	}
	return NewKey(alg, key)
}

// NewHMACKey returns a symmetric key for HS256, HS384 or HS512.
func NewHMACKey(alg Algorithm, key []byte) (*Key, error) {
	if !alg.Symmetric() {
		return nil, unsupportedAlgorithm(alg)
	}
	if len(key) == 0 {
		return nil, invalidKey("Zero-length key is not supported")
	}
	key = append([]byte(nil), key...)
	spec := algorithms[alg]
	return &Key{alg: alg, spec: spec, mac: func(data []byte) []byte {
		h := hmac.New(spec.hash.New, key)
		h.Write(data)
		return h.Sum(nil)
	}}, nil
}

// SecretKey returns the HS256 key made of the keyring's current secret. It
// signs verification links and the "jwt" session cache.
func SecretKey(keys *secret.Keyring) *Key {
	return &Key{alg: HS256, spec: algorithms[HS256], mac: keys.Sign}
}

// ID returns the key id, or "".
func (k *Key) ID() string { return k.id }

// Algorithm returns the algorithm the key is bound to.
func (k *Key) Algorithm() Algorithm { return k.alg }

// Public returns the public key, or nil for an HMAC key.
func (k *Key) Public() crypto.PublicKey { return k.public }

// CanSign reports whether the key can create signatures.
func (k *Key) CanSign() bool { return k.signer != nil || k.mac != nil }

// WithID returns a copy of the key with another key id.
func (k *Key) WithID(id string) *Key {
	c := *k
	c.id = id
	return &c
}

// VerificationKey implements [KeySource]. The header's kid is ignored.
func (k *Key) VerificationKey(context.Context, Header) (*Key, error) { return k, nil }

// String describes the key without its material.
func (k *Key) String() string { return "jose.Key(" + string(k.alg) + " " + k.id + ")" }

// GoString keeps key material out of %#v.
func (k *Key) GoString() string { return k.String() }

func (k *Key) sign(data []byte) ([]byte, error) {
	if k.mac != nil {
		return k.mac(data), nil
	}
	if k.signer == nil {
		return nil, invalidKey("a public key cannot sign")
	}
	if k.spec.family == familyEd25519 {
		return k.signer.Sign(rand.Reader, data, crypto.Hash(0))
	}
	h := k.spec.hash.New()
	h.Write(data)
	digest := h.Sum(nil)
	switch k.spec.family {
	case familyPSS:
		return k.signer.Sign(rand.Reader, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: k.spec.hash})
	case familyRSA:
		return k.signer.Sign(rand.Reader, digest, k.spec.hash)
	}
	// crypto.Signer returns ECDSA signatures in ASN.1; JWS wants r || s.
	der, err := k.signer.Sign(rand.Reader, digest, k.spec.hash)
	if err != nil {
		return nil, err
	}
	var parsed struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &parsed); err != nil || len(rest) > 0 {
		return nil, invalidKey("signer returned a malformed ECDSA signature")
	}
	size := k.coordinateSize()
	signature := make([]byte, 2*size)
	parsed.R.FillBytes(signature[:size])
	parsed.S.FillBytes(signature[size:])
	return signature, nil
}

func (k *Key) verify(data, signature []byte) bool {
	if k.mac != nil {
		return hmac.Equal(k.mac(data), signature)
	}
	if public, ok := k.public.(ed25519.PublicKey); ok {
		return ed25519.Verify(public, data, signature)
	}
	h := k.spec.hash.New()
	h.Write(data)
	digest := h.Sum(nil)
	switch public := k.public.(type) {
	case *rsa.PublicKey:
		if k.spec.family == familyPSS {
			return rsa.VerifyPSS(public, k.spec.hash, digest, signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
		return rsa.VerifyPKCS1v15(public, k.spec.hash, digest, signature) == nil
	case *ecdsa.PublicKey:
		size := k.coordinateSize()
		if len(signature) != 2*size {
			return false
		}
		return ecdsa.Verify(public, digest, new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:]))
	}
	return false
}

func (k *Key) coordinateSize() int { return (k.spec.curve.Params().BitSize + 7) / 8 }

func unsupportedAlgorithm(alg Algorithm) error {
	return &kindError{kind: ErrAlgorithm, text: "alg " + string(alg) + " is not supported"}
}
