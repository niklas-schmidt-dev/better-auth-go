package saml

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // decrypts existing key files only
	"crypto/pbkdf2"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"regexp"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	errCertificate = errors.New("saml: invalid certificate")
	errPrivateKey  = errors.New("saml: invalid private key")

	base64Body = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// certificateBody returns the base64 text of a certificate, given as PEM or, as
// in metadata, without the header lines.
func certificateBody(s string) (string, error) {
	s = strings.Replace(s, "-----BEGIN CERTIFICATE-----", "", 1)
	s = strings.Replace(s, "-----END CERTIFICATE-----", "", 1)
	s = strings.Join(strings.Fields(s), "")
	if !base64Body.MatchString(s) {
		return "", errCertificate
	}
	return s, nil
}

// publicKey returns the key in a certificate. Its validity period and issuer do
// not matter: the certificate is trusted because it is configured.
func publicKey(body string) (crypto.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, errCertificate
	}
	cert, err := x509.ParseCertificate(der)
	if err == nil {
		return cert.PublicKey, nil
	}
	// Certificates that identity providers made themselves break rules that do
	// not affect the key, for example with a negative serial number.
	if key, ok := subjectKey(der); ok {
		return key, nil
	}
	return nil, fmt.Errorf("%w: %w", errCertificate, err)
}

// subjectKey reads only the subjectPublicKeyInfo of a certificate.
func subjectKey(der []byte) (crypto.PublicKey, bool) {
	input := cryptobyte.String(der)
	var cert, tbs, info cryptobyte.String
	version := cbasn1.Tag(0).Constructed().ContextSpecific()
	ok := input.ReadASN1(&cert, cbasn1.SEQUENCE) && input.Empty() &&
		cert.ReadASN1(&tbs, cbasn1.SEQUENCE) &&
		tbs.SkipOptionalASN1(version) &&
		tbs.SkipASN1(cbasn1.INTEGER) && // serial number
		tbs.SkipASN1(cbasn1.SEQUENCE) && // signature algorithm
		tbs.SkipASN1(cbasn1.SEQUENCE) && // issuer
		tbs.SkipASN1(cbasn1.SEQUENCE) && // validity
		tbs.SkipASN1(cbasn1.SEQUENCE) && // subject
		tbs.ReadASN1Element(&info, cbasn1.SEQUENCE)
	if !ok {
		return nil, false
	}
	key, err := x509.ParsePKIXPublicKey(info)
	return key, err == nil
}

// parsePrivateKey reads an RSA key in PEM. Lines may be indented, as they are
// after pasting a key into YAML. Errors do not mention the key.
func parsePrivateKey(text, passphrase string) (*rsa.PrivateKey, error) {
	lines := strings.Split(text, "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	block, _ := pem.Decode([]byte(strings.TrimSpace(strings.Join(lines, "\n")) + "\n"))
	if block == nil {
		return nil, fmt.Errorf("%w: not PEM", errPrivateKey)
	}
	der, err := block.Bytes, error(nil)
	switch {
	//lint:ignore SA1019 existing key files use it, and nobody else sees the result
	case x509.IsEncryptedPEMBlock(block):
		//lint:ignore SA1019 as above
		der, err = x509.DecryptPEMBlock(block, []byte(passphrase))
	case block.Type == "ENCRYPTED PRIVATE KEY":
		der, err = decryptPKCS8(der, passphrase)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: cannot decrypt it with the passphrase", errPrivateKey)
	}
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: neither PKCS #1 nor PKCS #8", errPrivateKey)
	}
	if key, ok := key.(*rsa.PrivateKey); ok {
		return key, nil
	}
	return nil, fmt.Errorf("%w: not an RSA key", errPrivateKey)
}

// Object identifiers of password-based encryption (RFC 8018).
var (
	oidPBES2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}

	pbkdf2Hashes = map[string]crypto.Hash{
		"1.2.840.113549.2.7": crypto.SHA1, "1.2.840.113549.2.9": crypto.SHA256,
		"1.2.840.113549.2.10": crypto.SHA384, "1.2.840.113549.2.11": crypto.SHA512,
	}
	pbes2Ciphers = map[string]struct {
		keyLength int
		block     func([]byte) (cipher.Block, error)
	}{
		"2.16.840.1.101.3.4.1.2":  {16, aes.NewCipher},
		"2.16.840.1.101.3.4.1.22": {24, aes.NewCipher},
		"2.16.840.1.101.3.4.1.42": {32, aes.NewCipher},
		"1.2.840.113549.3.7":      {24, des.NewTripleDESCipher},
	}
)

// decryptPKCS8 decrypts the form that "openssl pkcs8 -topk8" writes: PBES2 with
// PBKDF2 and a block cipher in CBC mode.
func decryptPKCS8(der []byte, passphrase string) ([]byte, error) {
	var outer struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		return nil, err
	}
	var params struct{ Derivation, Cipher pkix.AlgorithmIdentifier }
	if !outer.Algorithm.Algorithm.Equal(oidPBES2) {
		return nil, errors.New("unsupported encryption")
	}
	if _, err := asn1.Unmarshal(outer.Algorithm.Parameters.FullBytes, &params); err != nil {
		return nil, err
	}
	var kdf struct {
		Salt       []byte
		Iterations int
		KeyLength  int                      `asn1:"optional"`
		PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
	}
	if !params.Derivation.Algorithm.Equal(oidPBKDF2) {
		return nil, errors.New("unsupported key derivation")
	}
	if _, err := asn1.Unmarshal(params.Derivation.Parameters.FullBytes, &kdf); err != nil {
		return nil, err
	}
	sum := crypto.SHA1
	if len(kdf.PRF.Algorithm) > 0 {
		sum = pbkdf2Hashes[kdf.PRF.Algorithm.String()]
	}
	c, ok := pbes2Ciphers[params.Cipher.Algorithm.String()]
	var iv []byte
	if _, err := asn1.Unmarshal(params.Cipher.Parameters.FullBytes, &iv); err != nil || !ok || sum == 0 || kdf.Iterations < 1 || kdf.Iterations > 10_000_000 {
		return nil, errors.New("unsupported parameters")
	}
	key, err := pbkdf2.Key(func() hash.Hash { return sum.New() }, passphrase, kdf.Salt, kdf.Iterations, c.keyLength)
	if err != nil {
		return nil, err
	}
	block, err := c.block(key)
	if err != nil {
		return nil, err
	}
	size := block.BlockSize()
	if len(iv) != size || len(outer.Data) == 0 || len(outer.Data)%size != 0 {
		return nil, errors.New("malformed ciphertext")
	}
	plain := bytes.Clone(outer.Data)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, plain)
	n := int(plain[len(plain)-1])
	if n == 0 || n > size {
		return nil, errors.New("wrong passphrase")
	}
	return plain[:len(plain)-n], nil
}
