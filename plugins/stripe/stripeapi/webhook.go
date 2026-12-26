package stripeapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// SignatureHeader is the request header with the signature of an event.
const SignatureHeader = "Stripe-Signature"

// SignatureTolerance is how old a signature may be. Whoever records a request
// cannot send it again after that time.
const SignatureTolerance = 5 * time.Minute

var (
	// ErrSignature reports a request that was not signed with the secret.
	ErrSignature = errors.New("stripeapi: the signature does not match the body and the signing secret of the webhook")
	// ErrSignatureExpired reports a signature older than SignatureTolerance.
	ErrSignatureExpired = errors.New("stripeapi: the signature is too old")
)

// ParseEvent checks the signature of a request to a webhook and returns the
// event. The payload is the unchanged body, signature the header
// [SignatureHeader], and secret the signing secret of the endpoint.
func ParseEvent(payload []byte, signature, secret string) (*Event, error) {
	if strings.TrimSpace(secret) == "" {
		return nil, errors.New("stripeapi: no signing secret")
	}
	at, given, err := parseSignature(signature)
	if err != nil {
		return nil, err
	}
	want := sign(payload, secret, at)
	match := false
	for _, s := range given { // several while a secret is being replaced
		match = hmac.Equal(s, want) || match
	}
	if !match {
		return nil, ErrSignature
	}
	if time.Since(time.Unix(at, 0)) >= SignatureTolerance+time.Second {
		return nil, ErrSignatureExpired
	}
	e := &Event{}
	if err := jsonx.Unmarshal(payload, e); err != nil {
		return nil, fmt.Errorf("stripeapi: invalid event: %w", err)
	}
	if e.Type == "" {
		return nil, errors.New("stripeapi: the body is not an event")
	}
	e.Raw = slices.Clone(payload)
	return e, nil
}

// SignPayload returns the header Stripe sends with an event, for tests.
func SignPayload(payload []byte, secret string, at time.Time) string {
	return fmt.Sprintf("t=%d,v1=%x", at.Unix(), sign(payload, secret, at.Unix()))
}

func sign(payload []byte, secret string, at int64) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(strconv.AppendInt(nil, at, 10))
	mac.Write([]byte{'.'})
	mac.Write(payload)
	return mac.Sum(nil)
}

// parseSignature reads "t=<seconds>,v1=<hex>,v1=...". Other schemes are ignored:
// v0 is not a real signature.
func parseSignature(header string) (at int64, signatures [][]byte, err error) {
	at = -1
	for item := range strings.SplitSeq(header, ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(item), "=")
		switch name {
		case "t":
			if at, err = strconv.ParseInt(value, 10, 64); err != nil || at < 0 {
				return 0, nil, fmt.Errorf("%w: it has no valid time", ErrSignature)
			}
		case "v1":
			if s, err := hex.DecodeString(value); err == nil {
				signatures = append(signatures, s)
			}
		}
	}
	if at < 0 || len(signatures) == 0 {
		return 0, nil, fmt.Errorf("%w: the header is incomplete", ErrSignature)
	}
	return at, signatures, nil
}
