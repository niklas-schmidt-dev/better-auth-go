package jose

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strings"
)

// JWK is a JSON Web Key as it is stored and published. [JWK.Key] turns it into
// a usable [Key].
type JWK struct {
	Type       string    `json:"kty"`
	ID         string    `json:"kid,omitzero"`
	Algorithm  Algorithm `json:"alg,omitzero"`
	Use        string    `json:"use,omitzero"`
	Operations []string  `json:"key_ops,omitzero"`
	Curve      string    `json:"crv,omitzero"`
	X          string    `json:"x,omitzero"`
	Y          string    `json:"y,omitzero"`
	N          string    `json:"n,omitzero"`
	E          string    `json:"e,omitzero"`
	K          string    `json:"k,omitzero"`
	D          string    `json:"d,omitzero"`
	P          string    `json:"p,omitzero"`
	Q          string    `json:"q,omitzero"`
	DP         string    `json:"dp,omitzero"`
	DQ         string    `json:"dq,omitzero"`
	QI         string    `json:"qi,omitzero"`
	// Extra holds all other members, such as x5c, as one JSON object.
	Extra jsontext.Value `json:",embed"`
}

// Private reports whether the JWK carries private or symmetric key material.
func (j JWK) Private() bool {
	if j.Type == "oct" || j.K+j.D+j.P+j.Q+j.DP+j.DQ+j.QI != "" {
		return true
	}
	var extra struct {
		Other jsontext.Value `json:"oth"`
		Seed  jsontext.Value `json:"priv"`
	}
	return len(j.Extra) > 0 && (json.Unmarshal(j.Extra, &extra) != nil || extra.Other != nil || extra.Seed != nil)
}

// String describes the JWK without private material.
func (j JWK) String() string {
	return strings.Join(strings.Fields(fmt.Sprint("jose.JWK(", j.Type, " ", j.Curve, " ", string(j.Algorithm), " ", j.ID, ")")), " ")
}

// GoString keeps key material out of %#v.
func (j JWK) GoString() string { return j.String() }

// Thumbprint returns the RFC 7638 SHA-256 thumbprint in base64url.
func (j JWK) Thumbprint() (string, error) {
	var members any
	missing := false
	switch j.Type {
	case "EC":
		missing = j.Curve == "" || j.X == "" || j.Y == ""
		members = struct {
			Curve string `json:"crv"`
			Type  string `json:"kty"`
			X     string `json:"x"`
			Y     string `json:"y"`
		}{j.Curve, j.Type, j.X, j.Y}
	case "OKP":
		missing = j.Curve == "" || j.X == ""
		members = struct {
			Curve string `json:"crv"`
			Type  string `json:"kty"`
			X     string `json:"x"`
		}{j.Curve, j.Type, j.X}
	case "RSA":
		missing = j.E == "" || j.N == ""
		members = struct {
			E    string `json:"e"`
			Type string `json:"kty"`
			N    string `json:"n"`
		}{j.E, j.Type, j.N}
	case "oct":
		members = struct {
			K    string `json:"k"`
			Type string `json:"kty"`
		}{j.K, j.Type}
	default:
		return "", invalidKey(`"kty" (Key Type) Parameter missing or unsupported`)
	}
	if missing {
		return "", invalidKey("JWK lacks a member that its thumbprint needs")
	}
	input, err := json.Marshal(members)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(input)
	return encodeSegment(sum[:]), nil
}

// Key imports the JWK for alg. An empty alg means the JWK's own, or the only
// one its curve supports; an RSA key without either is an error. The key keeps
// the JWK's kid.
func (j JWK) Key(alg Algorithm) (*Key, error) {
	switch {
	case alg == "" && j.Algorithm != "":
		alg = j.Algorithm
	case alg == "":
		if alg = curveAlgorithms[j.Curve]; alg == "" {
			return nil, invalidKey(`"alg" argument is required when "jwk.alg" is not present`)
		}
	case j.Algorithm != "" && j.Algorithm != alg:
		return nil, invalidKey("JWK alg and alg option value mismatch")
	}
	spec := algorithms[alg]
	if spec == nil {
		return nil, unsupportedAlgorithm(alg)
	}
	if spec.keyType != j.Type || spec.curveName() != j.Curve && spec.curveName() != "" {
		return nil, invalidKey(`Invalid or unsupported JWK "alg" (Algorithm) Parameter value`)
	}

	var material any
	var err error
	switch spec.family {
	case familyHMAC:
		secret, err := decodeMember(j.K)
		if err != nil {
			return nil, err
		}
		key, err := NewHMACKey(alg, secret)
		if err != nil {
			return nil, err
		}
		return key.WithID(j.ID), nil
	case familyEd25519:
		material, err = j.ed25519Key()
	case familyECDSA:
		material, err = j.ecdsaKey(spec)
	default:
		material, err = j.rsaKey()
	}
	if err != nil {
		return nil, err
	}
	key, err := NewKey(alg, material)
	if err != nil {
		return nil, err
	}
	key.id = j.ID
	return key, nil
}

var curveAlgorithms = map[string]Algorithm{"Ed25519": EdDSA, "P-256": ES256, "P-384": ES384, "P-521": ES512}

func (j JWK) ed25519Key() (any, error) {
	x, err := decodeMember(j.X)
	if err != nil || len(x) != ed25519.PublicKeySize {
		return nil, invalidKey("invalid Ed25519 public key")
	}
	if j.D == "" {
		return ed25519.PublicKey(x), nil
	}
	seed, err := decodeMember(j.D)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, invalidKey("invalid Ed25519 private key")
	}
	private := ed25519.NewKeyFromSeed(seed)
	if !private.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(x)) {
		return nil, invalidKey("private and public part of the JWK do not match")
	}
	return private, nil
}

func (j JWK) ecdsaKey(spec *algorithmSpec) (any, error) {
	x, errX := decodeMember(j.X)
	y, errY := decodeMember(j.Y)
	size := (spec.curve.Params().BitSize + 7) / 8
	if errX != nil || errY != nil || len(x) != size || len(y) != size {
		return nil, invalidKey("invalid EC public key")
	}
	public, err := ecdsa.ParseUncompressedPublicKey(spec.curve, slices.Concat([]byte{4}, x, y))
	if err != nil {
		return nil, invalidKey("invalid EC public key")
	}
	if j.D == "" {
		return public, nil
	}
	d, err := decodeMember(j.D)
	if err != nil {
		return nil, err
	}
	private, err := ecdsa.ParseRawPrivateKey(spec.curve, d)
	if err != nil {
		return nil, invalidKey("invalid EC private key")
	}
	if !private.PublicKey.Equal(public) {
		return nil, invalidKey("private and public part of the JWK do not match")
	}
	return private, nil
}

func (j JWK) rsaKey() (any, error) {
	n, errN := decodeMember(j.N)
	e, errE := decodeMember(j.E)
	exponent := new(big.Int).SetBytes(e)
	if errN != nil || errE != nil || len(n)*8 > maxRSABits+8 || !exponent.IsInt64() || exponent.Int64() > math.MaxInt32 || exponent.Int64() < 3 {
		return nil, invalidKey("invalid RSA public key")
	}
	public := rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exponent.Int64())}
	if j.D == "" {
		return &public, nil
	}
	private := &rsa.PrivateKey{PublicKey: public}
	private.Primes = make([]*big.Int, 2)
	for _, member := range []struct {
		encoded string
		to      **big.Int
	}{{j.D, &private.D}, {j.P, &private.Primes[0]}, {j.Q, &private.Primes[1]}} {
		raw, err := decodeMember(member.encoded)
		if err != nil {
			return nil, err
		}
		*member.to = new(big.Int).SetBytes(raw)
	}
	private.Precompute()
	if err := private.Validate(); err != nil {
		return nil, invalidKey("invalid RSA private key")
	}
	return private, nil
}

// decodeMember tolerates padding, which some providers add against the RFC.
func decodeMember(s string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil || len(raw) == 0 {
		return nil, invalidKey("JWK member is missing or not base64url")
	}
	return raw, nil
}

// PublicJWK exports the public part of an asymmetric key with its kid and alg.
func (k *Key) PublicJWK() (JWK, error) {
	j := JWK{Type: k.spec.keyType, ID: k.id, Algorithm: k.alg}
	switch public := k.public.(type) {
	case ed25519.PublicKey:
		j.Curve, j.X = "Ed25519", encodeSegment(public)
	case *ecdsa.PublicKey:
		point, err := public.Bytes()
		if err != nil {
			return JWK{}, invalidKey("invalid EC public key")
		}
		size := (len(point) - 1) / 2
		j.Curve, j.X, j.Y = k.spec.curveName(), encodeSegment(point[1:1+size]), encodeSegment(point[1+size:])
	case *rsa.PublicKey:
		j.N, j.E = encodeInt(public.N), encodeInt(big.NewInt(int64(public.E)))
	default:
		return JWK{}, invalidKey("a symmetric key has no public JWK")
	}
	return j, nil
}

// PrivateJWK exports the key including its private part, for encrypted
// storage. Keys held by an external signer cannot be exported.
func (k *Key) PrivateJWK() (JWK, error) {
	j, err := k.PublicJWK()
	if err != nil {
		return JWK{}, err
	}
	switch private := k.signer.(type) {
	case ed25519.PrivateKey:
		j.D = encodeSegment(private.Seed())
	case *ecdsa.PrivateKey:
		d, err := private.Bytes()
		if err != nil {
			return JWK{}, invalidKey("invalid EC private key")
		}
		j.D = encodeSegment(d)
	case *rsa.PrivateKey:
		if len(private.Primes) != 2 {
			return JWK{}, invalidKey("multi-prime RSA keys are not supported")
		}
		private.Precompute()
		j.D, j.P, j.Q = encodeInt(private.D), encodeInt(private.Primes[0]), encodeInt(private.Primes[1])
		j.DP, j.DQ, j.QI = encodeInt(private.Precomputed.Dp), encodeInt(private.Precomputed.Dq), encodeInt(private.Precomputed.Qinv)
	default:
		return JWK{}, invalidKey("the private key cannot be exported")
	}
	return j, nil
}

func encodeInt(n *big.Int) string { return encodeSegment(n.Bytes()) }

// KeySet is a JWKS document. As a [KeySource] it selects the single key that
// fits the token's alg and kid.
type KeySet struct {
	Keys []JWK `json:"keys"`
}

// UnmarshalJSONFrom implements json.UnmarshalerFrom. Entries that are objects
// but not understood are dropped, as RFC 7517 asks for.
func (s *KeySet) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var document struct {
		Keys []jsontext.Value `json:"keys"`
	}
	if err := json.UnmarshalDecode(dec, &document); err != nil {
		return &kindError{kind: ErrKeySet, text: "JSON Web Key Set malformed", cause: err}
	}
	if document.Keys == nil {
		return &kindError{kind: ErrKeySet, text: "JSON Web Key Set malformed"}
	}
	s.Keys = make([]JWK, 0, len(document.Keys))
	for _, raw := range document.Keys {
		if raw.Kind() != '{' {
			return &kindError{kind: ErrKeySet, text: "JSON Web Key Set malformed"}
		}
		var key JWK
		if json.Unmarshal(raw, &key) == nil {
			s.Keys = append(s.Keys, key)
		}
	}
	return nil
}

// Find returns the entry with the kid.
func (s *KeySet) Find(kid string) (JWK, bool) {
	i := slices.IndexFunc(s.Keys, func(j JWK) bool { return j.ID == kid })
	if i < 0 || kid == "" {
		return JWK{}, false
	}
	return s.Keys[i], true
}

// VerificationKey implements [KeySource].
func (s *KeySet) VerificationKey(_ context.Context, h Header) (*Key, error) {
	i, err := s.match(h)
	if err != nil {
		return nil, err
	}
	return s.verificationKey(i, h.Algorithm)
}

func (s *KeySet) verificationKey(i int, alg Algorithm) (*Key, error) {
	if s.Keys[i].Private() {
		return nil, &kindError{kind: ErrKeySet, text: "JSON Web Key Set members must be public keys"}
	}
	return s.Keys[i].Key(alg)
}

// match returns the index of the only key usable for the header.
func (s *KeySet) match(h Header) (int, error) {
	spec := algorithms[h.Algorithm]
	if spec == nil || spec.family == familyHMAC {
		return 0, &kindError{kind: ErrAlgorithm, text: `Unsupported "alg" value for a JSON Web Key Set`}
	}
	found := -1
	for i := range s.Keys {
		j := &s.Keys[i]
		if j.Type != spec.keyType ||
			spec.curveName() != "" && j.Curve != spec.curveName() ||
			h.KeyID != "" && j.ID != h.KeyID ||
			j.Algorithm != "" && j.Algorithm != h.Algorithm ||
			j.Use != "" && j.Use != "sig" ||
			j.Operations != nil && !slices.Contains(j.Operations, "verify") {
			continue
		}
		if found >= 0 {
			return 0, ErrAmbiguousKey
		}
		found = i
	}
	if found < 0 {
		return 0, ErrNoKey
	}
	return found, nil
}
