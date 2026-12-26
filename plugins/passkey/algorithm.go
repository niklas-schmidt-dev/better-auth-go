package passkey

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"slices"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// Algorithm is the COSE identifier of a signature algorithm.
type Algorithm int

// ML-DSA is safe from quantum computers. Its keys and signatures have some kilobytes.
// It needs a FIPS 140-3 module of Go that has it, which v1.0.0 has not.
const (
	MLDSA44 = Algorithm(webauthncose.AlgMLDSA44)
	MLDSA65 = Algorithm(webauthncose.AlgMLDSA65)
	MLDSA87 = Algorithm(webauthncose.AlgMLDSA87)

	EdDSA = Algorithm(webauthncose.AlgEdDSA)
	ES256 = Algorithm(webauthncose.AlgES256)
	ES384 = Algorithm(webauthncose.AlgES384)
	ES512 = Algorithm(webauthncose.AlgES512)
	PS256 = Algorithm(webauthncose.AlgPS256)
	PS384 = Algorithm(webauthncose.AlgPS384)
	PS512 = Algorithm(webauthncose.AlgPS512)
	RS256 = Algorithm(webauthncose.AlgRS256)
	RS384 = Algorithm(webauthncose.AlgRS384)
	RS512 = Algorithm(webauthncose.AlgRS512)
	RS1   = Algorithm(webauthncose.AlgRS1)
)

var classical = []Algorithm{EdDSA, ES256, ES384, ES512, PS256, PS384, PS512, RS256, RS384, RS512, RS1}

func (a Algorithm) postQuantum() bool { return a == MLDSA44 || a == MLDSA65 || a == MLDSA87 }

// verifiesMLDSA reports whether this binary can check signatures of ML-DSA.
func verifiesMLDSA() bool {
	_, err := mldsa.GenerateKey(mldsa.MLDSA44())
	return err == nil
}

// defaultAlgorithms are what authenticators are offered without a list.
func defaultAlgorithms(postQuantum bool) []Algorithm {
	list := []Algorithm{EdDSA, ES256, ES384, RS256}
	if postQuantum {
		list = slices.Insert(list, 0, MLDSA44)
	}
	return list
}

// String returns the name, such as "ES256".
func (a Algorithm) String() string { return webauthncose.COSEAlgorithmIdentifier(a).String() }

// checkAlgorithms refuses algorithms that a sign-in could not verify later.
func checkAlgorithms(list []Algorithm, postQuantum bool) error {
	if len(list) == 0 {
		return errors.New("Registration.Algorithms must not be empty; leave it nil for the default")
	}
	for i, a := range list {
		if !a.postQuantum() && !slices.Contains(classical, a) {
			return fmt.Errorf("Registration.Algorithms: %d is not supported", a)
		}
		if a.postQuantum() && !postQuantum {
			return fmt.Errorf("Registration.Algorithms: the FIPS 140-3 module in use cannot verify %v", a)
		}
		if slices.Contains(list[:i], a) {
			return fmt.Errorf("Registration.Algorithms: %v is listed twice", a)
		}
	}
	return nil
}
