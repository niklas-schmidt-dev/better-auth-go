package saml

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/beevik/etree"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// Bindings.
const (
	BindingRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	BindingPost     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
)

// NameIDEmail is the default format of the name of a user.
const NameIDEmail = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"

// maxInflated bounds the size of a message in a URL, which is compressed.
const maxInflated = 1 << 20

// Request is a message for the identity provider.
type Request struct {
	ID string
	// URL carries the message with the redirect binding.
	URL string
}

const xmlns = `xmlns:samlp="` + nsProtocol + `" xmlns:saml="` + nsAssertion + `"`

func newID() string { return "_" + uuid.New().String() }

func instant(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// message starts a message and writes its issuer.
func (sp *ServiceProvider) message(b *builder, name, id, destination string, now time.Time, attributes ...string) {
	b.open("samlp:"+name+" "+xmlns, append([]string{
		"ID", id, "Version", "2.0", "IssueInstant", instant(now), "Destination", destination,
	}, attributes...)...)
	b.leaf("saml:Issuer", sp.EntityID)
}

// AuthnRequest asks the identity provider to authenticate a user. It is signed if
// the metadata of the service provider announces that.
func (sp *ServiceProvider) AuthnRequest(idp *IdentityProvider, relayState string, now time.Time) (*Request, error) {
	if sp.SignsRequests != idp.WantsSignedRequests {
		return nil, errors.New("saml: the service provider and the identity provider disagree on whether requests are signed; make authnRequestsSigned equal to WantAuthnRequestsSigned in the metadata of the identity provider")
	}
	target := idp.signOn[BindingRedirect]
	if target == "" {
		return nil, errors.New("saml: the identity provider has no single sign-on service with the redirect binding")
	}
	id := newID()
	var b builder
	sp.message(&b, "AuthnRequest", id, target, now, "ProtocolBinding", BindingPost, "AssertionConsumerServiceURL", sp.consumer)
	b.empty("samlp:NameIDPolicy", "Format", sp.nameIDFormat, "AllowCreate", "true")
	b.close("samlp:AuthnRequest")
	url, err := sp.redirect(target, "SAMLRequest", b.String(), relayState, sp.SignsRequests)
	return &Request{id, url}, err
}

// LogoutRequest asks the identity provider to end the session of a user.
func (sp *ServiceProvider) LogoutRequest(idp *IdentityProvider, nameID, sessionIndex, relayState string, now time.Time) (*Request, error) {
	target := idp.logout[BindingRedirect]
	if target == "" {
		return nil, errors.New("saml: the identity provider has no single logout service with the redirect binding")
	}
	id := newID()
	var b builder
	sp.message(&b, "LogoutRequest", id, target, now)
	b.leaf("saml:NameID", nameID, "Format", sp.nameIDFormat)
	if sessionIndex != "" {
		b.leaf("samlp:SessionIndex", sessionIndex)
	}
	b.close("samlp:LogoutRequest")
	url, err := sp.redirect(target, "SAMLRequest", b.String(), relayState, false)
	return &Request{id, url}, err
}

// LogoutResponse is the answer to a logout request.
type LogoutResponse struct {
	// URL carries the answer with the redirect binding.
	URL string
	// Action and Message are the target and the SAMLResponse of a form for the
	// POST binding.
	Action, Message string
}

// ErrNoLogoutService means that the identity provider cannot receive an answer.
var ErrNoLogoutService = errors.New("saml: the identity provider has no single logout service for the binding")

// LogoutResponse confirms that a session has ended, with the binding of the
// request.
func (sp *ServiceProvider) LogoutResponse(idp *IdentityProvider, req *LogoutRequest, binding, relayState string, now time.Time) (*LogoutResponse, error) {
	target := idp.logout[binding]
	if target == "" {
		return nil, ErrNoLogoutService
	}
	var b builder
	sp.message(&b, "LogoutResponse", newID(), target, now, "InResponseTo", req.ID)
	b.open("samlp:Status")
	b.empty("samlp:StatusCode", "Value", statusSuccess)
	b.close("samlp:Status")
	b.close("samlp:LogoutResponse")
	if binding == BindingPost {
		return &LogoutResponse{Action: target, Message: base64.StdEncoding.EncodeToString([]byte(b.String()))}, nil
	}
	url, err := sp.redirect(target, "SAMLResponse", b.String(), relayState, false)
	return &LogoutResponse{URL: url}, err
}

// redirect returns the URL for a message (SAML Bindings 3.4.4).
func (sp *ServiceProvider) redirect(target, parameter, message, relayState string, sign bool) (string, error) {
	var compressed bytes.Buffer
	w, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		return "", err
	}
	if _, err := io.WriteString(w, message); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	query := parameter + "=" + netx.EscapeComponent(base64.StdEncoding.EncodeToString(compressed.Bytes()))
	if relayState != "" {
		query += "&RelayState=" + netx.EscapeComponent(relayState)
	}
	if sign {
		key, err := parsePrivateKey(sp.SigningKey, sp.SigningPassphrase)
		if err != nil {
			return "", err
		}
		query += "&SigAlg=" + netx.EscapeComponent(RSASHA256)
		signature, err := signQuery(key, query)
		if err != nil {
			return "", err
		}
		query += "&Signature=" + netx.EscapeComponent(base64.StdEncoding.EncodeToString(signature))
	}
	if _, rest, found := strings.Cut(target, "?"); found && rest != "" {
		return target + "&" + query, nil
	}
	return strings.TrimSuffix(target, "?") + "?" + query, nil
}

// Received is a logout message as it arrived.
type Received struct {
	// Binding is BindingPost or BindingRedirect.
	Binding string
	// Message is the parameter SAMLRequest or SAMLResponse, decoded once.
	Message string
	// Query is the undecoded query of a redirect, which its signature covers.
	Query string
}

// LogoutRequest is the wish of the identity provider to end a session.
type LogoutRequest struct {
	ID             string
	NameID         string
	SessionIndexes []string
}

// ParseLogoutRequest reads a logout request. With signed it has to have a valid
// signature. Errors match [ErrInvalid].
func (sp *ServiceProvider) ParseLogoutRequest(idp *IdentityProvider, m Received, signed bool, now time.Time) (*LogoutRequest, error) {
	root, err := sp.logoutMessage(idp, m, "SAMLRequest", "LogoutRequest", signed)
	if err != nil {
		return nil, invalid("%w", err)
	}
	end, err := parseTime(attr(root, "NotOnOrAfter"))
	if err != nil {
		return nil, invalid("%w", err)
	}
	if !sp.valid(time.Time{}, end, now) {
		return nil, invalid("the request has expired")
	}
	name, err := only(root, nsAssertion, "NameID")
	if err != nil {
		return nil, invalid("%w", err)
	}
	req := &LogoutRequest{ID: attr(root, "ID"), NameID: text(name)}
	for index := range children(root, nsProtocol, "SessionIndex") {
		req.SessionIndexes = append(req.SessionIndexes, text(index))
	}
	return req, nil
}

// ParseLogoutResponse reads the answer to a logout request and returns the id of
// that request. An answer that reports a failure is invalid.
func (sp *ServiceProvider) ParseLogoutResponse(idp *IdentityProvider, m Received, signed bool) (inResponseTo string, err error) {
	root, err := sp.logoutMessage(idp, m, "SAMLResponse", "LogoutResponse", signed)
	if err != nil {
		return "", invalid("%w", err)
	}
	if err := checkStatus(root); err != nil {
		return "", err
	}
	return attr(root, "InResponseTo"), nil
}

// logoutMessage returns the root of a logout message after the checks that both
// kinds have in common.
func (sp *ServiceProvider) logoutMessage(idp *IdentityProvider, m Received, parameter, name string, sign bool) (*etree.Element, error) {
	raw, err := decodeBase64(m.Message)
	if err != nil {
		return nil, errors.New("the message is not base64")
	}
	if m.Binding == BindingRedirect {
		if raw, err = inflate(raw); err != nil {
			return nil, err
		}
	}
	root, err := parse(raw)
	if err != nil {
		return nil, err
	}
	if !is(root, nsProtocol, name) {
		return nil, errors.New("the message is no " + name)
	}
	if sign {
		if m.Binding == BindingRedirect {
			err = sp.verifyQuery(idp, m, parameter)
		} else {
			var s *signed
			if s, err = verify(root, idp.certificates); err == nil {
				root = s.element
				err = sp.Policy.CheckSignature(Algorithms{Signature: []string{s.algorithm}, Digest: []string{s.digest}}, sp.Log)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if issuer := text(first(root, nsAssertion, "Issuer")); issuer != idp.EntityID {
		return nil, errors.New("the issuer is another one")
	}
	if d := attr(root, "Destination"); d != "" && !slices.Contains(sp.logout, d) {
		return nil, errors.New("the destination is another one")
	}
	return root, nil
}

func inflate(data []byte) ([]byte, error) {
	r := flate.NewReader(bytes.NewReader(data))
	defer r.Close()
	out, err := io.ReadAll(io.LimitReader(r, maxInflated+1))
	if err != nil {
		return nil, errors.New("the message is not compressed correctly")
	}
	if len(out) > maxInflated {
		return nil, errors.New("the message is too large")
	}
	return out, nil
}

// verifyQuery checks the signature of the redirect binding. It covers the
// parameters exactly as they were sent, in a fixed order (SAML Bindings
// 3.4.4.1).
func (sp *ServiceProvider) verifyQuery(idp *IdentityProvider, m Received, parameter string) error {
	raw := map[string]string{}
	for pair := range strings.SplitSeq(m.Query, "&") {
		name, value, _ := strings.Cut(pair, "=")
		if _, twice := raw[name]; twice {
			return refuse("%s is given twice", name)
		}
		raw[name] = value
	}
	covered := parameter + "=" + raw[parameter]
	if relay, ok := raw["RelayState"]; ok {
		covered += "&RelayState=" + relay
	}
	covered += "&SigAlg=" + raw["SigAlg"]

	query := netx.ParseQuery(covered + "&Signature=" + raw["Signature"])
	if message, _ := query.Get(parameter); message != m.Message {
		return refuse("it covers another message")
	}
	algorithm, _ := query.Get("SigAlg")
	encoded, _ := query.Get("Signature")
	signature, err := decodeBase64(encoded)
	if err != nil || len(signature) == 0 {
		return errUnsigned
	}
	for _, body := range idp.certificates {
		if key, err := publicKey(body); err == nil && checkSignature(algorithm, key, []byte(covered), signature) {
			return sp.Policy.CheckSignature(Algorithms{Signature: []string{algorithm}}, sp.Log)
		}
	}
	return refuse("no configured certificate verifies it")
}
