package jose

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Token is a decoded token with claims of type T. T is a struct, usually with
// an embedded [Claims], or map[string]any.
type Token[T any] struct {
	Header Header
	Claims T
}

// KeySource finds the key that has to verify a token. [*Key], [*KeySet] and
// [*RemoteKeySet] implement it.
type KeySource interface {
	VerificationKey(ctx context.Context, h Header) (*Key, error)
}

// KeySourceFunc adapts a function to [KeySource].
type KeySourceFunc func(ctx context.Context, h Header) (*Key, error)

// VerificationKey calls f.
func (f KeySourceFunc) VerificationKey(ctx context.Context, h Header) (*Key, error) {
	return f(ctx, h)
}

// Sign creates a compact JWT. The header may add typ, cty, kid and jwk; alg
// always comes from the key, and so does kid unless the header sets one.
// Times are never added: set them in claims.
func Sign(key *Key, header Header, claims any) (string, error) {
	header.Algorithm = key.alg
	if header.KeyID == "" {
		header.KeyID = key.id
	}
	head, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	if len(payload) == 0 || payload[0] != '{' {
		return "", malformed("JWT Claims Set MUST be an object")
	}
	input := encodeSegment(head) + "." + encodeSegment(payload)
	signature, err := key.sign([]byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + encodeSegment(signature), nil
}

// SignFor signs claims that are valid from now for ttl. It sets iat and exp,
// replacing members of these names.
func SignFor(key *Key, claims any, ttl time.Duration) (string, error) {
	payload, err := withLifetime(claims, ttl, "")
	if err != nil {
		return "", err
	}
	return Sign(key, Header{}, payload)
}

// withLifetime encodes claims and appends iat, exp and, if given, jti.
func withLifetime(claims any, ttl time.Duration, id string) (jsontext.Value, error) {
	raw, err := json.Marshal(claims, json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	if start, err := dec.ReadToken(); err != nil || start.Kind() != '{' {
		return nil, malformed("JWT Claims Set MUST be an object")
	}
	out := append(make(jsontext.Value, 0, len(raw)+96), '{')
	for dec.PeekKind() == '"' {
		name, err := dec.ReadToken()
		if err != nil {
			return nil, err
		}
		key := name.String()
		value, err := dec.ReadValue()
		if err != nil {
			return nil, err
		}
		if key == "iat" || key == "exp" || key == "jti" && id != "" {
			continue
		}
		if out, err = jsontext.AppendQuote(out, key); err != nil {
			return nil, err
		}
		out = append(append(append(out, ':'), value...), ',')
	}
	now := time.Now().Unix()
	out = fmt.Appendf(out, `"iat":%d,"exp":%d`, now, now+int64(ttl/time.Second))
	if id != "" {
		out = fmt.Appendf(out, `,"jti":%q`, id)
	}
	return append(out, '}'), nil
}

// Verify checks the signature and the registered claims of a compact JWT and
// decodes its claims into T.
func Verify[T any](ctx context.Context, token string, keys KeySource, want Expect) (*Token[T], error) {
	header, payload, err := verify(ctx, token, keys, &want)
	if err != nil {
		return nil, err
	}
	return decodeClaims[T](header, payload)
}

// maxKeyRefreshes bounds how often one verification asks a remote key set for
// newer keys.
const maxKeyRefreshes = 2

func verify(ctx context.Context, token string, keys KeySource, want *Expect) (Header, []byte, error) {
	input, encodedPayload, encodedSignature, err := split(token)
	if err != nil {
		return Header{}, nil, err
	}
	header, err := ParseHeader(token)
	if err != nil {
		return Header{}, nil, err
	}
	if header.Algorithm == "" {
		return Header{}, nil, malformed(`JWS "alg" (Algorithm) Header Parameter missing or invalid`)
	}
	if want.Algorithms != nil && !slices.Contains(want.Algorithms, header.Algorithm) {
		return Header{}, nil, ErrAlgorithm
	}
	if algorithms[header.Algorithm] == nil {
		return Header{}, nil, unsupportedAlgorithm(header.Algorithm)
	}
	signature, err := decodeSegment(encodedSignature)
	if err != nil {
		return Header{}, nil, malformed("Failed to base64url decode the signature")
	}

	for refreshes := 0; ; refreshes++ {
		key, err := keys.VerificationKey(ctx, header)
		if err != nil {
			return Header{}, nil, err
		}
		if key == nil {
			return Header{}, nil, ErrNoKey
		}
		if key.alg != header.Algorithm {
			return Header{}, nil, ErrAlgorithm
		}
		if key.verify([]byte(input), signature) {
			break
		}
		// Without a kid the set cannot tell that its key is outdated; only the
		// failed signature can.
		remote, ok := keys.(*RemoteKeySet)
		if !ok || header.KeyID != "" || refreshes == maxKeyRefreshes {
			return Header{}, nil, ErrSignature
		}
		if replaced, err := remote.replace(ctx, key); err != nil {
			return Header{}, nil, err
		} else if !replaced {
			return Header{}, nil, ErrSignature
		}
	}

	payload, err := decodeSegment(encodedPayload)
	if err != nil {
		return Header{}, nil, malformed("Failed to base64url decode the payload")
	}
	if err := want.check(header, payload); err != nil {
		return Header{}, nil, err
	}
	return header, payload, nil
}

// DecodeUnverified decodes a JWT without checking its signature or any claim.
// The result is only as trustworthy as the channel the token came through, for
// example a direct TLS response of the token endpoint.
func DecodeUnverified[T any](token string) (*Token[T], error) {
	_, encodedPayload, _, err := split(token)
	if err != nil {
		return nil, err
	}
	header, err := ParseHeader(token)
	if err != nil {
		return nil, err
	}
	payload, err := decodeSegment(encodedPayload)
	if err != nil {
		return nil, malformed("Failed to base64url decode the payload")
	}
	return decodeClaims[T](header, payload)
}

func decodeClaims[T any](header Header, payload []byte) (*Token[T], error) {
	token := &Token[T]{Header: header}
	if err := json.Unmarshal(payload, &token.Claims); err != nil {
		return nil, &kindError{kind: ErrMalformed, text: "JWT Claims Set does not fit the expected claims", cause: err}
	}
	return token, nil
}

// split cuts a compact JWS into its signing input, payload and signature.
func split(token string) (input, payload, signature string, err error) {
	first, last := strings.IndexByte(token, '.'), strings.LastIndexByte(token, '.')
	if first < 0 || first == last || strings.Count(token, ".") != 2 {
		return "", "", "", malformed("Invalid Compact JWS")
	}
	return token[:last], token[first+1 : last], token[last+1:], nil
}
