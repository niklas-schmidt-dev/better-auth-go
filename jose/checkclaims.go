package jose

import "encoding/json/v2"

// CheckClaims applies the checks to claims that did not arrive in a JWT, such
// as a token introspection response. Type and Algorithms are not checked.
func (want Expect) CheckClaims(claims map[string]any) error {
	payload, err := json.Marshal(claims)
	if err != nil {
		return err
	}
	want.Type = ""
	return want.check(Header{}, payload)
}
