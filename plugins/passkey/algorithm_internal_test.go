package passkey

import (
	"slices"
	"strings"
	"testing"
)

// A binary with an old FIPS 140-3 module has no ML-DSA. Building one takes too long for
// a test; GOFIPS140=v1.0.0 go test ./plugins/passkey does.
func TestWithoutMLDSA(t *testing.T) {
	t.Parallel()
	if got := defaultAlgorithms(false); !slices.Equal(got, []Algorithm{EdDSA, ES256, ES384, RS256}) {
		t.Errorf("default %v", got)
	}
	for _, a := range []Algorithm{MLDSA44, MLDSA65, MLDSA87} {
		if err := checkAlgorithms([]Algorithm{ES256, a}, true); err != nil {
			t.Error(err)
		}
		if err := checkAlgorithms([]Algorithm{ES256, a}, false); err == nil || !strings.Contains(err.Error(), "cannot verify "+a.String()) {
			t.Errorf("%v: %v", a, err)
		}
	}
}
