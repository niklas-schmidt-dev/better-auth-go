package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// Grant types of the token requests this package sends.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantClientCredentials = "client_credentials"
)

// ClientAssertionType is the client_assertion_type of an RFC 7523 JWT.
const ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// TokenRequest is a token request or a pushed authorization request before it is
// sent. A [ClientAuth] adds the client's credentials to Body or Header.
type TokenRequest struct {
	// URL is that of the token endpoint, also for a pushed authorization request.
	// That one has its own URL only if the token endpoint is not known.
	URL string
	// Pushed is true for a pushed authorization request.
	Pushed bool
	// Issuer is that of the authorization server, if it is known.
	Issuer       string
	GrantType    string
	ClientID     string
	ClientSecret string
	Body         *netx.Query
	Header       http.Header
}

// ClientAuth authenticates the client at the token endpoint and at the one for
// pushed authorization requests, which takes the same credentials. The
// implementations are [AuthMethod], [PrivateKeyJWT] and [ClientAuthFunc].
type ClientAuth interface {
	// Method is the registered token_endpoint_auth_method name, or "custom".
	Method() string
	Authenticate(ctx context.Context, r *TokenRequest) error
}

// AuthMethod is a client authentication method that needs nothing but the
// client id and secret.
type AuthMethod string

const (
	// AuthNone identifies a public client by its id. It rejects a configured
	// secret and the client credentials grant.
	AuthNone AuthMethod = "none"
	// AuthBasic sends id and secret in the Authorization header.
	AuthBasic AuthMethod = "client_secret_basic"
	// AuthPost sends id and secret in the request body.
	AuthPost AuthMethod = "client_secret_post"
	// AuthPrivateKeyJWT is the name of [PrivateKeyJWT] for configurations. It
	// cannot authenticate by itself, since it has no key.
	AuthPrivateKeyJWT AuthMethod = "private_key_jwt"
)

// Method returns the method name.
func (m AuthMethod) Method() string { return string(m) }

// Authenticate implements [ClientAuth].
func (m AuthMethod) Authenticate(_ context.Context, r *TokenRequest) error {
	switch m {
	case AuthNone:
		if err := rejectSecret(m, r); err != nil {
			return err
		}
		if r.GrantType == GrantClientCredentials {
			return errors.New("oauth: none token endpoint authentication cannot be used with client_credentials grant")
		}
	case AuthBasic, AuthPost:
		if m == AuthBasic && r.Body.Has("client_secret") {
			return errors.New("oauth: client_secret_basic token endpoint authentication cannot be combined with client_secret body parameters")
		}
		if r.ClientSecret == "" {
			return fmt.Errorf("oauth: %s token endpoint authentication requires a client secret", m)
		}
	case AuthPrivateKeyJWT:
		return errors.New("oauth: AuthPrivateKeyJWT is only a name; use a PrivateKeyJWT, for example from SignedAssertion")
	default:
		return fmt.Errorf("oauth: unknown token endpoint authentication method %q", string(m))
	}
	if r.ClientID == "" {
		return fmt.Errorf("oauth: %s token endpoint authentication requires a client id", m)
	}
	if m == AuthBasic {
		r.Header.Set("Authorization", EncodeBasicCredentials(r.ClientID, r.ClientSecret))
		return nil
	}
	r.Body.Set("client_id", r.ClientID)
	if m == AuthPost {
		r.Body.Set("client_secret", r.ClientSecret)
	}
	return nil
}

// PrivateKeyJWT authenticates with a signed client assertion (RFC 7523). The
// function is called for every request and returns the assertion. Use
// [SignedAssertion], or a function that fetches a workload identity token.
type PrivateKeyJWT func(ctx context.Context, r AssertionRequest) (string, error)

// AssertionRequest describes the request an assertion is for.
type AssertionRequest struct {
	ClientID string
	// TokenURL is the URL in TokenRequest.
	TokenURL  string
	GrantType string
	// Issuer is that of the authorization server, if it is known.
	Issuer string
}

// Method returns "private_key_jwt".
func (PrivateKeyJWT) Method() string { return string(AuthPrivateKeyJWT) }

// Authenticate implements [ClientAuth].
func (f PrivateKeyJWT) Authenticate(ctx context.Context, r *TokenRequest) error {
	if err := rejectSecret(f, r); err != nil {
		return err
	}
	if r.ClientID == "" {
		return errors.New("oauth: private_key_jwt token endpoint authentication requires a client id")
	}
	if r.URL == "" {
		return errors.New("oauth: private_key_jwt token endpoint authentication requires a token endpoint")
	}
	assertion, err := f(ctx, AssertionRequest{ClientID: r.ClientID, TokenURL: r.URL, GrantType: r.GrantType, Issuer: r.Issuer})
	if err != nil {
		return fmt.Errorf("oauth: client assertion: %w", err)
	}
	r.Body.Set("client_id", r.ClientID)
	r.Body.Set("client_assertion", assertion)
	r.Body.Set("client_assertion_type", ClientAssertionType)
	return nil
}

// ClientAuthFunc is a custom authentication strategy. It may change the whole
// request, and is the only one that can set an Authorization header of its own.
type ClientAuthFunc func(ctx context.Context, r *TokenRequest) error

// Method returns "custom".
func (ClientAuthFunc) Method() string { return "custom" }

// Authenticate implements [ClientAuth].
func (f ClientAuthFunc) Authenticate(ctx context.Context, r *TokenRequest) error { return f(ctx, r) }

// CheckClientAuth reports whether auth fits a client with or without a secret.
// It finds mistakes when a provider is configured, before the first exchange.
func CheckClientAuth(auth ClientAuth, hasSecret bool) error {
	if auth == nil {
		return nil
	}
	switch method := auth.Method(); method {
	case "none", "private_key_jwt":
		if hasSecret {
			return fmt.Errorf("oauth: %s token endpoint authentication cannot be combined with a client secret", method)
		}
	case "client_secret_basic", "client_secret_post":
		if !hasSecret {
			return fmt.Errorf("oauth: %s token endpoint authentication requires a client secret", method)
		}
	}
	return nil
}

func rejectSecret(auth ClientAuth, r *TokenRequest) error {
	if r.ClientSecret != "" || r.Body.Has("client_secret") {
		return fmt.Errorf("oauth: %s token endpoint authentication cannot be combined with a client secret", auth.Method())
	}
	return nil
}

func checkAssertionPair(body *netx.Query) error {
	if body.Has("client_assertion") != body.Has("client_assertion_type") {
		return errors.New("oauth: client_assertion and client_assertion_type must both be provided")
	}
	return nil
}

// authenticate applies auth. An assertion the caller put into the body counts
// as authentication and excludes every other kind.
func authenticate(ctx context.Context, auth ClientAuth, r *TokenRequest) error {
	if err := checkAssertionPair(r.Body); err != nil {
		return err
	}
	if r.Body.Has("client_assertion") {
		if auth != nil {
			return errors.New("oauth: client_assertion body parameters cannot be combined with a client authentication method")
		}
		if err := rejectSecret(PrivateKeyJWT(nil), r); err != nil {
			return err
		}
		if r.ClientID != "" {
			r.Body.Set("client_id", r.ClientID)
		}
		return nil
	}
	switch {
	case auth != nil:
	case r.ClientSecret != "":
		auth = AuthPost
	default:
		auth = AuthNone
	}
	if err := auth.Authenticate(ctx, r); err != nil {
		return err
	}
	return checkAssertionPair(r.Body)
}
