package saml

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"
)

const (
	statusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success"
	methodBearer  = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
)

// ErrInvalid is matched by every message that was refused. The text of the
// error says why. It is for logs only: telling the sender more would help to
// forge a message or to decrypt one.
var ErrInvalid = errors.New("saml: message refused")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %w", ErrInvalid, fmt.Errorf(format, args...))
}

// Error is a refusal whose reason the user may see.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }

// Response is a verified answer to an authentication request. Unless noted, all
// fields come from the signed part.
type Response struct {
	// InResponseTo is the id of the answered request, or empty for a response
	// that nobody asked for.
	InResponseTo string

	AssertionID  string
	Issuer       string
	NameID       string
	NameIDFormat string // may be empty
	SessionIndex string
	Attributes   []Attribute
	Algorithms   Algorithms

	// notBefore and notOnOrAfter are those of the Conditions element, which may
	// lack both.
	notBefore, notOnOrAfter time.Time
	expiresAt               time.Time // the earliest limit of any kind
	destination             string    // not signed if only the assertion is
	audiences               [][]string
	recipients              []string
	// unsignedAssertion is why the assertion has no valid signature of its own.
	unsignedAssertion error
}

// Attribute is a statement about the user.
type Attribute struct {
	Name   string
	Values []string
	// Single is false for an attribute without values or with several.
	Single bool
}

// ParseResponse decodes and verifies the SAMLResponse of the POST binding.
//
// The sender is not authenticated before the signature is checked, so everything
// up to there works on bounded input. Errors are an [*Error] for a message of
// the wrong shape, else they match [ErrInvalid].
func (sp *ServiceProvider) ParseResponse(idp *IdentityProvider, encoded string, now time.Time) (*Response, error) {
	raw, err := decodeBase64(encoded)
	if err != nil || !strings.Contains(string(raw), "<") {
		return nil, &Error{"SAML_INVALID_ENCODING", "Invalid base64-encoded SAML response"}
	}
	root, parseErr := parse(raw)
	if err := singleAssertion(root, raw); err != nil {
		return nil, err
	}
	if parseErr != nil {
		return nil, invalid("%w", parseErr)
	}
	if !is(root, nsProtocol, "Response") {
		return nil, invalid("the message is no Response")
	}
	if err := checkStatus(root); err != nil {
		return nil, err
	}

	v, err := sp.authenticate(idp, root)
	if refused, ok := errors.AsType[*Error](err); ok {
		return nil, refused
	}
	if err != nil {
		return nil, invalid("%w", err)
	}
	res, err := v.read()
	if err != nil {
		return nil, invalid("%w", err)
	}
	if err := sp.checkResponse(idp, res, v, now); err != nil {
		return nil, invalid("%w", err)
	}
	return res, nil
}

var assertionTag = regexp.MustCompile(`<(?:[\w.-]+:)?(?:Encrypted)?Assertion[\s/>]`)

// singleAssertion makes sure that there is one assertion in the whole document,
// at whatever place and in whatever namespace. A second one is how a signed
// assertion is smuggled past a reader that picks the other.
func singleAssertion(root *etree.Element, raw []byte) error {
	n := 0
	if root == nil {
		// The document is refused in any case. This only chooses the reason.
		n = len(assertionTag.FindAllIndex(raw, -1))
	} else {
		for e := range descendants(root) {
			if e.Tag == "Assertion" || e.Tag == "EncryptedAssertion" {
				n++
			}
		}
	}
	switch {
	case n == 0:
		return &Error{"SAML_NO_ASSERTION", "SAML response contains no assertions"}
	case n > 1:
		return &Error{"SAML_MULTIPLE_ASSERTIONS", fmt.Sprintf("SAML response contains %d assertions, expected exactly 1", n)}
	}
	return nil
}

func checkStatus(root *etree.Element) error {
	status, err := only(root, nsProtocol, "Status")
	if err != nil {
		return invalid("%w", err)
	}
	code, err := only(status, nsProtocol, "StatusCode")
	if err != nil || code == nil {
		return invalid("the status is missing or ambiguous")
	}
	if value := attr(code, "Value"); value != statusSuccess {
		return invalid("the status is %q, %q", value, attr(first(code, nsProtocol, "StatusCode"), "Value"))
	}
	return nil
}

// verified is a response after its signatures were checked.
type verified struct {
	response  *etree.Element // the signed one if messageSigned
	assertion *etree.Element // from signed bytes
	// messageSigned tells whether the attributes of response can be trusted.
	messageSigned     bool
	algorithms        Algorithms
	unsignedAssertion error
}

func (v *verified) protect(s *signed) {
	v.algorithms.Signature = append(v.algorithms.Signature, s.algorithm)
	v.algorithms.Digest = append(v.algorithms.Digest, s.digest)
}

// authenticate checks the signatures of a response and finds the assertion in
// what they cover. If the message is signed, that signature has to be valid, and
// it is enough. Else the assertion needs one.
func (sp *ServiceProvider) authenticate(idp *IdentityProvider, root *etree.Element) (*verified, error) {
	v := &verified{response: root}
	if idp.EncryptedAssertions {
		return v, sp.authenticateEncrypted(idp, root, v)
	}
	if first(root, nsAssertion, "Assertion") == nil {
		return nil, errors.New("the response has no assertion in the usual place")
	}
	if err := v.authenticate(root, idp.certificates); err != nil {
		return nil, err
	}
	return v, nil
}

// authenticate checks a response with a plaintext assertion.
func (v *verified) authenticate(root *etree.Element, certificates []string) error {
	message, err := verify(root, certificates)
	if err != nil && !errors.Is(err, errUnsigned) {
		return fmt.Errorf("response: %w", err)
	}
	plain, err := only(root, nsAssertion, "Assertion")
	if err != nil {
		return err
	}
	own, unsigned := (*signed)(nil), errUnsigned
	if plain != nil {
		// The signature may depend on namespaces that only the original
		// document declares, so it is not checked in the canonical form.
		own, unsigned = verify(plain, certificates)
	}
	if message != nil {
		v.protect(message)
		v.response, v.messageSigned = message.element, true
		if v.assertion, err = only(message.element, nsAssertion, "Assertion"); err != nil {
			return err
		}
		if v.assertion == nil {
			return errors.New("the signed response has no assertion")
		}
		if v.unsignedAssertion = unsigned; unsigned == nil {
			v.protect(own)
		}
		return nil
	}
	if unsigned != nil {
		return fmt.Errorf("assertion: %w", unsigned)
	}
	v.protect(own)
	v.assertion = own.element
	return nil
}

// authenticateEncrypted does the same for a provider that encrypts assertions.
// The response may have been signed before or after the encryption.
//
// From the decryption on, everything that is not signed yet fails in the same
// way, whatever the reason, and after about the same work: CBC mode has no
// integrity, and a sender who learns whether a changed ciphertext still makes
// sense can read the original (XML Encryption 1.1, 6.1.1).
func (sp *ServiceProvider) authenticateEncrypted(idp *IdentityProvider, root *etree.Element, v *verified) error {
	encrypted, err := only(root, nsAssertion, "EncryptedAssertion")
	if err != nil {
		return err
	}
	if encrypted == nil {
		return errors.New("the assertion is not encrypted")
	}
	message, err := verify(root, idp.certificates)
	if err == nil {
		v.protect(message)
		if encrypted, err = only(message.element, nsAssertion, "EncryptedAssertion"); err != nil || encrypted == nil {
			return errors.New("the signed response has no assertion")
		}
	}
	content, err := readEncrypted(encrypted, &v.algorithms)
	// The policy comes before the key is used, since a refusal is public.
	if refused := sp.Policy.checkEncryption(v.algorithms, sp.Log); refused != nil {
		return refused
	}
	if err != nil {
		return err
	}
	key, err := parsePrivateKey(sp.DecryptionKey, sp.DecryptionPassphrase)
	if err != nil {
		return err
	}
	assertion, plaintext, err := content.open(key)
	var document *etree.Element
	if err == nil {
		document, err = substitute(root, assertion)
	}
	if err != nil {
		idp.pretend(plaintext)
		return errDecryption
	}
	if message == nil {
		if err := v.authenticate(document, idp.certificates); err != nil {
			return errDecryption
		}
		return nil
	}
	v.response, v.assertion, v.messageSigned = message.element, assertion, true
	own, err := verify(first(document, nsAssertion, "Assertion"), idp.certificates)
	if v.unsignedAssertion = err; err == nil {
		v.protect(own)
	}
	return nil
}

// pretend takes as long as checking a signature that turns out to be wrong.
func (idp *IdentityProvider) pretend(content []byte) {
	for _, body := range idp.certificates {
		if key, err := publicKey(body); err == nil {
			_ = checkSignature(RSASHA256, key, content, make([]byte, 256))
		}
	}
}

// substitute returns a copy of a response with the decrypted assertion in its
// place, where its signature was made.
func substitute(root, assertion *etree.Element) (*etree.Element, error) {
	doc := etree.NewDocument()
	doc.SetRoot(root.Copy())
	c := doc.Root()
	for i, t := range c.Child {
		if e, ok := t.(*etree.Element); ok && is(e, nsAssertion, "EncryptedAssertion") {
			c.RemoveChildAt(i)
			c.InsertChildAt(i, assertion.Copy())
			break
		}
	}
	return c, wellFormed(c)
}

// read takes everything of interest out of the assertion.
func (v *verified) read() (*Response, error) {
	a := v.assertion
	res := &Response{
		AssertionID: attr(a, "ID"), Issuer: text(first(a, nsAssertion, "Issuer")),
		Algorithms: v.algorithms, unsignedAssertion: v.unsignedAssertion,
		destination: attr(v.response, "Destination"),
	}
	if res.AssertionID == "" {
		return nil, errors.New("the assertion has no id")
	}
	subject, err := only(a, nsAssertion, "Subject")
	if err != nil {
		return nil, err
	}
	name, err := only(subject, nsAssertion, "NameID")
	if err != nil {
		return nil, err
	}
	res.NameID, res.NameIDFormat = text(name), attr(name, "Format")
	for statement := range children(a, nsAssertion, "AuthnStatement") {
		if index := attr(statement, "SessionIndex"); index != "" && res.SessionIndex == "" {
			res.SessionIndex = index
		}
	}

	conditions, err := only(a, nsAssertion, "Conditions")
	if err != nil {
		return nil, err
	}
	if res.notBefore, err = parseTime(attr(conditions, "NotBefore")); err != nil {
		return nil, err
	}
	if res.notOnOrAfter, err = parseTime(attr(conditions, "NotOnOrAfter")); err != nil {
		return nil, err
	}
	res.expiresAt = res.notOnOrAfter
	for restriction := range children(conditions, nsAssertion, "AudienceRestriction") {
		var group []string
		for audience := range children(restriction, nsAssertion, "Audience") {
			group = append(group, text(audience))
		}
		res.audiences = append(res.audiences, group)
	}
	for statement := range children(a, nsAssertion, "AttributeStatement") {
		for e := range children(statement, nsAssertion, "Attribute") {
			res.addAttribute(e)
		}
	}
	return res, nil
}

func (res *Response) addAttribute(e *etree.Element) {
	name := attr(e, "Name")
	if name == "" {
		return
	}
	var values []string
	for value := range children(e, nsAssertion, "AttributeValue") {
		if slices.ContainsFunc(value.Child, func(t etree.Token) bool { _, ok := t.(*etree.CharData); return ok }) {
			values = append(values, text(value))
		}
	}
	i := slices.IndexFunc(res.Attributes, func(a Attribute) bool { return a.Name == name })
	if i < 0 {
		res.Attributes = append(res.Attributes, Attribute{name, values, len(values) == 1})
		return
	}
	a := &res.Attributes[i]
	a.Values, a.Single = append(a.Values, values...), false
}

// checkResponse makes sure that the response is meant for this service provider
// and valid now (SAML Profiles 4.1.4.2 and 4.1.4.3).
func (sp *ServiceProvider) checkResponse(idp *IdentityProvider, res *Response, v *verified, now time.Time) error {
	if res.Issuer != idp.EntityID {
		return fmt.Errorf("the issuer is %q", res.Issuer)
	}
	if len(res.audiences) == 0 {
		return errors.New("the audience is not restricted")
	}
	for _, group := range res.audiences {
		if !slices.Contains(group, sp.EntityID) && (sp.Audience == "" || !slices.Contains(group, sp.Audience)) {
			return fmt.Errorf("the audience is %q", group)
		}
	}
	if res.destination != "" && !slices.Contains(sp.consumers, res.destination) {
		return fmt.Errorf("the destination is %q", res.destination)
	}
	if err := sp.checkBearer(res, v, now); err != nil {
		return err
	}
	for statement := range children(v.assertion, nsAssertion, "AuthnStatement") {
		end, err := parseTime(attr(statement, "SessionNotOnOrAfter"))
		if err != nil {
			return err
		}
		if !sp.valid(time.Time{}, end, now) {
			return errors.New("the session has expired")
		}
	}
	if !sp.valid(res.notBefore, res.notOnOrAfter, now) {
		return errors.New("the assertion is not valid now")
	}
	return nil
}

func (sp *ServiceProvider) checkBearer(res *Response, v *verified, now time.Time) error {
	var answered []string
	bearer := 0
	for confirmation := range children(first(v.assertion, nsAssertion, "Subject"), nsAssertion, "SubjectConfirmation") {
		data, err := only(confirmation, nsAssertion, "SubjectConfirmationData")
		if err != nil {
			return err
		}
		if id := attr(data, "InResponseTo"); id != "" && !slices.Contains(answered, id) {
			answered = append(answered, id)
		}
		if attr(confirmation, "Method") != methodBearer {
			continue
		}
		bearer++
		if data == nil {
			return errors.New("a bearer confirmation has no data")
		}
		start, err := parseTime(attr(data, "NotBefore"))
		if err != nil {
			return err
		}
		end, err := parseTime(attr(data, "NotOnOrAfter"))
		if err != nil {
			return err
		}
		if end.IsZero() && res.notOnOrAfter.IsZero() {
			return errors.New("the assertion is valid forever")
		}
		if !sp.valid(start, end, now) {
			return errors.New("the confirmation is not valid now")
		}
		if !end.IsZero() && (res.expiresAt.IsZero() || end.Before(res.expiresAt)) {
			res.expiresAt = end
		}
		if recipient := attr(data, "Recipient"); recipient != "" {
			if !slices.Contains(sp.consumers, recipient) {
				return fmt.Errorf("the recipient is %q", recipient)
			}
			res.recipients = append(res.recipients, recipient)
		}
	}
	if bearer == 0 {
		return errors.New("the assertion has no bearer confirmation")
	}

	// The id in the response element is not signed if only the assertion is.
	// Without this comparison it could be exchanged or removed to use the
	// assertion for another request.
	outer := attr(v.response, "InResponseTo")
	switch {
	case len(answered) > 1 || outer != "" && len(answered) == 1 && answered[0] != outer:
		return errors.New("it answers several requests")
	case outer != "" && len(answered) == 0 && !v.messageSigned:
		return errors.New("the answered request is not signed")
	case len(answered) == 1:
		res.InResponseTo = answered[0]
	default:
		res.InResponseTo = outer
	}
	return nil
}

// valid reports whether now is in a period, with the allowed clock skew. A zero
// limit does not count.
func (sp *ServiceProvider) valid(notBefore, notOnOrAfter, now time.Time) bool {
	return (notBefore.IsZero() || !now.Before(notBefore.Add(-sp.ClockSkew))) &&
		(notOnOrAfter.IsZero() || now.Before(notOnOrAfter.Add(sp.ClockSkew)))
}

// parseTime reads an xs:dateTime. SAML demands UTC, so a time without a zone is
// taken for that.
func parseTime(s string) (time.Time, error) {
	if s = strings.TrimSpace(s); s == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("%q is not a time", s)
}

// HasConditions reports whether the assertion says when it is valid.
func (res *Response) HasConditions() bool {
	return !res.notBefore.IsZero() || !res.notOnOrAfter.IsZero()
}

// ExpiresAt returns when the assertion stops being valid, without clock skew, or
// zero if it does not say.
func (res *Response) ExpiresAt() time.Time { return res.expiresAt }

// Binding is what a response has to be bound to beyond the rules of the
// protocol.
type Binding struct {
	// SignedAssertion demands a signature on the assertion itself, also if the
	// response is signed.
	SignedAssertion bool
	// Recipients are the URLs at which responses may arrive.
	Recipients []string
}

// CheckBinding applies b to a parsed response. The error is an [*Error].
func (sp *ServiceProvider) CheckBinding(res *Response, b Binding) error {
	accepted := func(url string) bool { return slices.Contains(b.Recipients, url) }
	switch {
	case b.SignedAssertion && res.unsignedAssertion != nil:
		return &Error{"SAML_ASSERTION_SIGNATURE_REQUIRED", "SAML assertion signature is required"}
	case len(res.recipients) == 0:
		return &Error{"SAML_RECIPIENT_MISSING", "SAML bearer SubjectConfirmationData is missing a Recipient"}
	case !slices.ContainsFunc(res.recipients, accepted):
		return &Error{"SAML_RECIPIENT_MISMATCH", "SAML bearer SubjectConfirmationData Recipient does not match this Service Provider"}
	case res.destination != "" && !accepted(res.destination):
		return &Error{"SAML_DESTINATION_MISMATCH", "SAML response Destination does not match this Service Provider"}
	}
	return nil
}

// HasAudience reports whether the assertion names an audience.
func (res *Response) HasAudience(audience string) bool {
	return slices.ContainsFunc(res.audiences, func(group []string) bool { return slices.Contains(group, audience) })
}
