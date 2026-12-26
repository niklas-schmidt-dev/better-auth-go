package passkey

import (
	"errors"
	"fmt"
	"slices"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// Algorithm is the COSE identifier of a signature algorithm.
type Algorithm int

const (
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

var (
	offered  = []Algorithm{EdDSA, ES256, RS256}
	accepted = []Algorithm{EdDSA, ES256, ES512, PS256, PS384, PS512, RS256, RS384, RS512, RS1}
)

// String returns the name, such as "ES256".
func (a Algorithm) String() string { return webauthncose.COSEAlgorithmIdentifier(a).String() }

// checkAlgorithms refuses algorithms that a sign-in could not verify later.
func checkAlgorithms(list []Algorithm) error {
	if len(list) == 0 {
		return errors.New("Registration.Algorithms must not be empty; leave it nil for the default")
	}
	for i, a := range list {
		if a != ES384 && !slices.Contains(accepted, a) {
			return fmt.Errorf("Registration.Algorithms: %d is not supported", a)
		}
		if slices.Contains(list[:i], a) {
			return fmt.Errorf("Registration.Algorithms: %v is listed twice", a)
		}
	}
	return nil
}
