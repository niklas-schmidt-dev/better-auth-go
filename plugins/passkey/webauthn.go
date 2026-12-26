package passkey

import (
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

func encodeBase64URL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// expectation is what the response of an authenticator has to match.
type expectation struct {
	challenge  string
	origins    []string
	rpID       string
	verifyUser bool
}

// response is the part of a credential in JSON that both ceremonies have.
type response[T any] struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response T      `json:"response"`
}

type attestation struct {
	ClientDataJSON    string   `json:"clientDataJSON"`
	AttestationObject string   `json:"attestationObject"`
	Transports        []string `json:"transports"`
}

type assertion struct {
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
}

// decode reads what the client sent. Members the server does not need may hold
// anything.
func decode[T any](v map[string]any) (*response[T], *protocol.PublicKeyCredential, error) {
	raw, err := jsonx.Marshal(v)
	if err != nil {
		return nil, nil, err
	}
	out := &response[T]{}
	if err := jsonx.Unmarshal(raw, out); err != nil {
		return nil, nil, err
	}
	id, err := decodeBase64URL(out.RawID)
	if err != nil {
		return nil, nil, fmt.Errorf("credential id: %w", err)
	}
	if out.ID != out.RawID {
		return nil, nil, errors.New("the credential id is not in base64url")
	}
	return out, &protocol.PublicKeyCredential{Credential: protocol.Credential{ID: out.ID, Type: out.Type}, RawID: id}, nil
}

// decodeAll decodes several members in base64url.
func decodeAll(members ...string) ([]protocol.URLEncodedBase64, error) {
	out := make([]protocol.URLEncodedBase64, len(members))
	for i, m := range members {
		b, err := decodeBase64URL(m)
		if err != nil {
			return nil, err
		}
		out[i] = b
	}
	return out, nil
}

// checkOrigin compares character by character. The library is more lenient.
func (want *expectation) checkOrigin(data *protocol.CollectedClientData) error {
	if !slices.Contains(want.origins, data.Origin) {
		return fmt.Errorf("origin %q is not one of %q", data.Origin, want.origins)
	}
	return nil
}

func checkBackup(f protocol.AuthenticatorFlags) error {
	if f.HasBackupState() && !f.HasBackupEligible() {
		return errors.New("a passkey for a single device claims to be backed up")
	}
	return nil
}

// registered is a valid new credential.
type registered struct {
	passkey      Passkey // without owner, name and time
	userVerified bool
	format       string
}

// checkRegistration verifies the answer to navigator.credentials.create. The
// origins of embedding pages are accepted.
func checkRegistration(v map[string]any, want *expectation, algorithms []Algorithm) (*registered, error) {
	in, credential, err := decode[attestation](v)
	if err != nil {
		return nil, err
	}
	parts, err := decodeAll(in.Response.ClientDataJSON, in.Response.AttestationObject)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.CredentialCreationResponse{
		PublicKeyCredential: *credential,
		AttestationResponse: protocol.AuthenticatorAttestationResponse{
			AuthenticatorResponse: protocol.AuthenticatorResponse{ClientDataJSON: parts[0]}, AttestationObject: parts[1],
		},
	}.Parse()
	if err != nil {
		return nil, err
	}
	data := &parsed.Response.CollectedClientData
	if err := want.checkOrigin(data); err != nil {
		return nil, err
	}
	params := make([]protocol.CredentialParameter, len(algorithms))
	for i, a := range algorithms {
		params[i] = protocol.CredentialParameter{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.COSEAlgorithmIdentifier(a)}
	}
	origin := []string{data.Origin}
	_, err = parsed.Verify(want.challenge, want.rpID, origin, origin, []string{data.TopOrigin}, protocol.TopOriginExplicitVerificationMode, true,
		want.verifyUser, true, nil, params, protocol.AttestationPolicy{}, protocol.SignaturePolicy{})
	if err != nil {
		return nil, err
	}
	auth := &parsed.Response.AttestationObject.AuthData
	if err := checkBackup(auth.Flags); err != nil {
		return nil, err
	}
	deviceType := "singleDevice"
	if auth.Flags.HasBackupEligible() {
		deviceType = "multiDevice"
	}
	transports, aaguid := strings.Join(in.Response.Transports, ","), formatAAGUID(auth.AttData.AAGUID)
	return &registered{
		passkey: Passkey{
			CredentialID: encodeBase64URL(auth.AttData.CredentialID), PublicKey: base64.StdEncoding.EncodeToString(auth.AttData.CredentialPublicKey),
			Counter: int64(auth.Counter), DeviceType: deviceType, BackedUp: auth.Flags.HasBackupState(), Transports: &transports, AAGUID: &aaguid,
		},
		userVerified: auth.Flags.HasUserVerified(), format: parsed.Response.AttestationObject.Format,
	}, nil
}

func formatAAGUID(b []byte) string {
	s := hex.EncodeToString(b)
	return strings.Join([]string{s[:8], s[8:12], s[12:16], s[16:20], s[20:]}, "-")
}

// errSignature means that a well-formed signature was made with another key or
// for other data.
var errSignature = errors.New("the signature does not match")

// checkAuthentication verifies the answer to navigator.credentials.get and
// returns the flags and the counter of the authenticator.
func checkAuthentication(v map[string]any, want *expectation, pk *Passkey) (*protocol.AuthenticatorData, error) {
	in, credential, err := decode[assertion](v)
	if err != nil {
		return nil, err
	}
	parts, err := decodeAll(in.Response.ClientDataJSON, in.Response.AuthenticatorData, in.Response.Signature)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.CredentialAssertionResponse{
		PublicKeyCredential: *credential,
		AssertionResponse: protocol.AuthenticatorAssertionResponse{
			AuthenticatorResponse: protocol.AuthenticatorResponse{ClientDataJSON: parts[0]}, AuthenticatorData: parts[1], Signature: parts[2],
		},
	}.Parse()
	if err != nil {
		return nil, err
	}
	data, auth := &parsed.Response.CollectedClientData, &parsed.Response.AuthenticatorData
	if err := want.checkOrigin(data); err != nil {
		return nil, err
	}
	if err := checkBackup(auth.Flags); err != nil {
		return nil, err
	}
	if counter := int64(auth.Counter); (counter > 0 || pk.Counter > 0) && counter <= pk.Counter {
		return nil, fmt.Errorf("the counter is %d after %d; the passkey may have been cloned", counter, pk.Counter)
	}
	key, err := base64.RawStdEncoding.DecodeString(strings.NewReplacer("-", "+", "_", "/", "=", "").Replace(pk.PublicKey))
	if err != nil {
		return nil, fmt.Errorf("stored public key: %w", err)
	}
	if err := checkSignatureFormat(key, parts[2]); err != nil {
		return nil, err
	}
	origin := []string{data.Origin}
	err = parsed.Verify(want.challenge, want.rpID, "", origin, origin, []string{data.TopOrigin}, protocol.TopOriginExplicitVerificationMode, true,
		want.verifyUser, true, key, protocol.SignaturePolicy{})
	if e, ok := errors.AsType[*protocol.Error](err); ok && e.Type == protocol.ErrAssertionSignature.Type {
		return nil, errSignature
	}
	return auth, err
}

// checkSignatureFormat finds a stored key that cannot be used and signatures that
// are none, which are errors of another kind than a wrong signature.
func checkSignatureFormat(key, signature []byte) error {
	parsed, err := webauthncose.ParsePublicKey(key)
	if err != nil {
		return fmt.Errorf("stored public key: %w", err)
	}
	if _, ok := parsed.(webauthncose.EC2PublicKeyData); ok {
		var s struct{ R, S *big.Int }
		if rest, err := asn1.Unmarshal(signature, &s); err != nil || len(rest) > 0 {
			return errors.New("the signature is not in ASN.1")
		}
	}
	return nil
}
