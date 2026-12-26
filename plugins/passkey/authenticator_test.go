package passkey_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"math/big"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/passkey"
)

// authenticator is a software authenticator that holds one passkey.
type authenticator struct {
	algorithm passkey.Algorithm
	key       crypto.Signer
	id        []byte
	aaguid    []byte
	counter   uint32
}

func newAuthenticator(t *testing.T, a passkey.Algorithm) *authenticator {
	t.Helper()
	d := &authenticator{algorithm: a, key: newKey(a), id: make([]byte, 16), aaguid: make([]byte, 16)}
	_, _ = rand.Read(d.id)
	return d
}

func newKey(a passkey.Algorithm) (key crypto.Signer) {
	var err error
	switch a {
	case passkey.ES256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case passkey.ES384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case passkey.ES512:
		key, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case passkey.MLDSA44:
		key, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case passkey.MLDSA65:
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case passkey.MLDSA87:
		key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	case passkey.EdDSA:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	default:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		panic(err)
	}
	return key
}

func (d *authenticator) credentialID() string { return encode(d.id) }

// cose returns the public key in the form authenticators use.
func (d *authenticator) cose() map[int]any {
	key := map[int]any{3: int(d.algorithm)}
	switch k := d.key.Public().(type) {
	case *ecdsa.PublicKey:
		curve, size := map[string]int{"P-256": 1, "P-384": 2, "P-521": 3}[k.Curve.Params().Name], (k.Curve.Params().BitSize+7)/8
		point, _ := k.Bytes()
		key[1], key[-1], key[-2], key[-3] = 2, curve, point[1:1+size], point[1+size:]
	case ed25519.PublicKey:
		key[1], key[-1], key[-2] = 1, 6, []byte(k)
	case *mldsa.PublicKey:
		key[1], key[-1] = 7, k.Bytes()
	case *rsa.PublicKey:
		key[1], key[-1], key[-2] = 3, k.N.Bytes(), big.NewInt(int64(k.E)).Bytes()
	}
	return key
}

func (d *authenticator) hash() crypto.Hash {
	switch d.algorithm {
	case passkey.EdDSA, passkey.MLDSA44, passkey.MLDSA65, passkey.MLDSA87:
		return 0
	case passkey.ES384, passkey.RS384, passkey.PS384:
		return crypto.SHA384
	case passkey.ES512, passkey.RS512, passkey.PS512:
		return crypto.SHA512
	case passkey.RS1:
		return crypto.SHA1
	}
	return crypto.SHA256
}

func (d *authenticator) sign(data []byte) []byte {
	var opts crypto.SignerOpts = d.hash()
	switch d.algorithm {
	case passkey.PS256, passkey.PS384, passkey.PS512:
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: d.hash()}
	}
	if h := d.hash(); h != 0 {
		sum := h.New()
		sum.Write(data)
		data = sum.Sum(nil)
	}
	signature, err := d.key.Sign(rand.Reader, data, opts)
	if err != nil {
		panic(err)
	}
	return signature
}

const (
	userPresent    = 0x01
	userVerified   = 0x04
	backupEligible = 0x08
	backedUp       = 0x10
	attested       = 0x40
)

// situation is what surrounds a ceremony: the page and how the user acts.
type situation struct {
	origin     string // default http://localhost:3000
	rpID       string // default localhost
	flags      byte   // default user present and verified
	noCounter  bool
	ceremony   string
	challenge  string
	topOrigin  string
	selfSigned bool // sends an attestation signed with the key itself
	forged     bool // signs with another key
}

func (s situation) clientData(ceremony, challenge string) []byte {
	data := map[string]any{"type": or(s.ceremony, ceremony), "challenge": or(s.challenge, challenge), "origin": or(s.origin, "http://localhost:3000"), "crossOrigin": s.topOrigin != ""}
	if s.topOrigin != "" {
		data["topOrigin"] = s.topOrigin
	}
	b, err := json.Marshal(data)
	if err != nil {
		panic(err)
	}
	return b
}

func (d *authenticator) data(s situation, more byte) []byte {
	flags := s.flags
	if flags == 0 {
		flags = userPresent | userVerified
	}
	id := sha256.Sum256([]byte(or(s.rpID, "localhost")))
	counter := d.counter
	if s.noCounter {
		counter = 0
	}
	return binary.BigEndian.AppendUint32(append(id[:], flags|more), counter)
}

// create answers navigator.credentials.create.
func (d *authenticator) create(challenge string, s situation) map[string]any {
	key, err := webauthncbor.Marshal(d.cose())
	if err != nil {
		panic(err)
	}
	data := d.data(s, attested)
	data = append(data, d.aaguid...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(d.id)))
	data = append(append(data, d.id...), key...)
	client := s.clientData("webauthn.create", challenge)
	format, statement := "none", map[string]any{}
	if s.selfSigned {
		sum := sha256.Sum256(client)
		format, statement = "packed", map[string]any{"alg": int(d.algorithm), "sig": d.signer(s).sign(append(bytes.Clone(data), sum[:]...))}
	}
	object, err := webauthncbor.Marshal(map[string]any{"fmt": format, "attStmt": statement, "authData": data})
	if err != nil {
		panic(err)
	}
	return map[string]any{
		"id": d.credentialID(), "rawId": d.credentialID(), "type": "public-key", "authenticatorAttachment": "platform",
		"clientExtensionResults": map[string]any{"credProps": map[string]any{"rk": true}},
		"response":               map[string]any{"clientDataJSON": encode(client), "attestationObject": encode(object), "transports": []string{"internal", "hybrid"}},
	}
}

func (d *authenticator) signer(s situation) *authenticator {
	if !s.forged {
		return d
	}
	other := *d
	other.key = newKey(d.algorithm)
	return &other
}

// get answers navigator.credentials.get.
func (d *authenticator) get(challenge string, s situation) map[string]any {
	d.counter++
	data, client := d.data(s, 0), s.clientData("webauthn.get", challenge)
	sum := sha256.Sum256(client)
	return map[string]any{
		"id": d.credentialID(), "rawId": d.credentialID(), "type": "public-key", "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON": encode(client), "authenticatorData": encode(data), "userHandle": encode([]byte("user")),
			"signature": encode(d.signer(s).sign(append(bytes.Clone(data), sum[:]...))),
		},
	}
}

func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func or(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
