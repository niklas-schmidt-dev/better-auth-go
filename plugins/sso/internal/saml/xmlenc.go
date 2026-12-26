package saml

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"

	"github.com/beevik/etree"
)

// errDecryption is the only error of everything that depends on decrypted text
// nobody has signed yet.
var errDecryption = errors.New("the assertion cannot be decrypted or is not signed")

// dataCipher is a block cipher for the assertion.
type dataCipher struct {
	keyLength int
	gcm       bool
}

var dataCiphers = map[string]dataCipher{
	AES128CBC: {16, false}, AES192CBC: {24, false}, AES256CBC: {32, false},
	AES128GCM: {16, true}, AES192GCM: {24, true}, AES256GCM: {32, true},
}

// Digests of RSA-OAEP. The second form of a name is one that some senders use by
// mistake.
var (
	oaepDigests = map[string]crypto.Hash{
		"": crypto.SHA1, SHA1: crypto.SHA1, SHA256: crypto.SHA256, SHA384: crypto.SHA384, SHA512: crypto.SHA512,
		nsDSig + "sha256": crypto.SHA256, nsDSig + "sha512": crypto.SHA512,
	}
	oaepMasks = map[string]crypto.Hash{
		"": crypto.SHA1, nsEnc11 + "mgf1sha1": crypto.SHA1, nsEnc11 + "mgf1sha256": crypto.SHA256,
		nsEnc11 + "mgf1sha384": crypto.SHA384, nsEnc11 + "mgf1sha512": crypto.SHA512,
	}
)

// ciphertext is an encrypted element with what is needed to decrypt it, all of
// which the sender chose.
type ciphertext struct {
	method dataCipher
	data   []byte
	key    []byte // encrypted with RSA-OAEP
	oaep   rsa.OAEPOptions
}

// readEncrypted finds the parts of an EncryptedAssertion and records its
// algorithms. RSA PKCS #1 v1.5 and Triple DES are not supported at all.
func readEncrypted(e *etree.Element, used *Algorithms) (*ciphertext, error) {
	data, err := only(e, nsEnc, "EncryptedData")
	if err != nil || data == nil {
		return nil, errors.New("EncryptedData is missing or ambiguous")
	}
	wrapped, err := encryptedKey(e, data)
	if err != nil {
		return nil, err
	}
	dataMethod, err := only(data, nsEnc, "EncryptionMethod")
	if err != nil || dataMethod == nil {
		return nil, errors.New("the method of EncryptedData is missing or ambiguous")
	}
	keyMethod, err := only(wrapped, nsEnc, "EncryptionMethod")
	if err != nil || keyMethod == nil {
		return nil, errors.New("the method of EncryptedKey is missing or ambiguous")
	}
	used.DataEncryption, used.KeyEncryption = attr(dataMethod, "Algorithm"), attr(keyMethod, "Algorithm")

	c := &ciphertext{}
	var ok bool
	if c.method, ok = dataCiphers[used.DataEncryption]; !ok {
		return nil, fmt.Errorf("unsupported data encryption %q", used.DataEncryption)
	}
	digest, mask := attr(first(keyMethod, nsDSig, "DigestMethod"), "Algorithm"), first(keyMethod, nsEnc11, "MGF")
	if c.oaep.Hash, ok = oaepDigests[digest]; !ok {
		return nil, fmt.Errorf("unsupported OAEP digest %q", digest)
	}
	switch used.KeyEncryption {
	case RSAOAEP:
		if mask != nil {
			return nil, errors.New("a mask function does not belong to this key encryption")
		}
		c.oaep.MGFHash = crypto.SHA1
	case RSAOAEPSHA256:
		if c.oaep.MGFHash, ok = oaepMasks[attr(mask, "Algorithm")]; !ok {
			return nil, fmt.Errorf("unsupported mask function %q", attr(mask, "Algorithm"))
		}
	default:
		return nil, fmt.Errorf("unsupported key encryption %q", used.KeyEncryption)
	}
	if c.oaep.Label, err = decodeBase64(text(first(keyMethod, nsEnc, "OAEPparams"))); err != nil {
		return nil, errors.New("OAEPparams is not base64")
	}
	if c.key, err = cipherValue(wrapped); err != nil {
		return nil, err
	}
	c.data, err = cipherValue(data)
	return c, err
}

// encryptedKey returns the key of data. It is inside, or next to it and referred
// to by its id.
func encryptedKey(e, data *etree.Element) (*etree.Element, error) {
	info := first(data, nsDSig, "KeyInfo")
	if key := first(info, nsEnc, "EncryptedKey"); key != nil {
		return key, nil
	}
	id, _ := strings.CutPrefix(attr(first(info, nsDSig, "RetrievalMethod"), "URI"), "#")
	for key := range children(e, nsEnc, "EncryptedKey") {
		if id == "" || attr(key, "Id") == id {
			return key, nil
		}
	}
	return nil, errors.New("EncryptedKey is missing")
}

func cipherValue(e *etree.Element) ([]byte, error) {
	data, err := only(e, nsEnc, "CipherData")
	if err != nil {
		return nil, err
	}
	value, err := only(data, nsEnc, "CipherValue")
	if err != nil || value == nil {
		return nil, errors.New("CipherValue is missing or ambiguous")
	}
	b, err := decodeBase64(text(value))
	if err != nil {
		return nil, errors.New("CipherValue is not base64")
	}
	return b, nil
}

// decrypt returns the plain text. Wrong padding is no error of its own: it
// yields text that cannot be read, in the same time.
func (c *ciphertext) decrypt(private *rsa.PrivateKey) ([]byte, error) {
	key, err := private.Decrypt(nil, c.key, &c.oaep)
	if err != nil || len(key) != c.method.keyLength {
		return nil, errDecryption
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errDecryption
	}
	if c.method.gcm {
		aead, err := cipher.NewGCM(block)
		if err != nil || len(c.data) < aead.NonceSize() {
			return nil, errDecryption
		}
		plain, err := aead.Open(nil, c.data[:aead.NonceSize()], c.data[aead.NonceSize():], nil)
		if err != nil {
			return nil, errDecryption
		}
		return plain, nil
	}
	if len(c.data) < 2*aes.BlockSize || len(c.data)%aes.BlockSize != 0 {
		return nil, errDecryption
	}
	plain := make([]byte, len(c.data)-aes.BlockSize)
	cipher.NewCBCDecrypter(block, c.data[:aes.BlockSize]).CryptBlocks(plain, c.data[aes.BlockSize:])
	// Only the last byte of the padding is defined.
	n := int(plain[len(plain)-1])
	inRange := subtle.ConstantTimeLessOrEq(1, n) & subtle.ConstantTimeLessOrEq(n, aes.BlockSize)
	return plain[:len(plain)-subtle.ConstantTimeSelect(inRange, n, 0)], nil
}

// open decrypts and parses the assertion. The caller must not tell the sender
// why it failed.
func (c *ciphertext) open(private *rsa.PrivateKey) (assertion *etree.Element, plain []byte, err error) {
	if plain, err = c.decrypt(private); err != nil {
		return nil, nil, err
	}
	assertion, err = parse(plain)
	if err != nil || !is(assertion, nsAssertion, "Assertion") {
		return nil, plain, errDecryption
	}
	for e := range descendants(assertion) {
		if e != assertion && (e.Tag == "Assertion" || e.Tag == "EncryptedAssertion") {
			return nil, plain, errDecryption
		}
	}
	return assertion, plain, nil
}
