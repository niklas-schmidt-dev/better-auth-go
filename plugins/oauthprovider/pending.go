package oauthprovider

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// This file is what is left to do for the version that the branch follows: options
// that are declared, but not implemented yet, and functions without a body. An
// option in use is an error, since ignoring it would be worse. Whoever implements
// one removes it here, and the file goes when it is empty.

var errPending = errors.New("oauthprovider: not implemented yet")

type option struct {
	name string
	set  bool
}

func firstPending(options []option) error {
	for _, o := range options {
		if o.set {
			return fmt.Errorf("%s: %w", o.name, errPending)
		}
	}
	return nil
}

func (c *Config) pending() error {
	return firstPending([]option{
		// The authorization side.
		{"BeforeAuthorization", c.BeforeAuthorization != nil},
		{"AuthContext", c.AuthContext.Resolve != nil || len(c.AuthContext.Supported) > 0},
		{"PushedRequests", c.PushedRequests.Enabled || c.PushedRequests.Required},
		{"Registration.AllowEndSession", c.Registration.AllowEndSession != nil},
		// The token side.
		{"BeforeIssue", c.BeforeIssue != nil},
		{"PairwiseAccessTokens", c.PairwiseAccessTokens},
		{"AccessTokenFormat", c.AccessTokenFormat != FormatJWT},
		{"Resources: AccessTokenFormat", slices.ContainsFunc(c.Resources, func(r ResourceConfig) bool { return r.AccessTokenFormat != "" })},
		{"RevocableJWTs", c.RevocableJWTs},
		{"DisableRevokeOnPasswordReset", c.DisableRevokeOnPasswordReset},
		{"OnTokenRevoked", c.OnTokenRevoked != nil},
		{"Lifetimes.ForGrant", c.Lifetimes.ForGrant != nil},
		{"Assertions.AcceptEndpoint", c.Assertions.AcceptEndpoint},
		{"DPoP.Nonce", c.DPoP.Nonce.Required},
	})
}

func (e *Extension) pending() error {
	return firstPending([]option{
		// The authorization side.
		{"Extension.BeforeAuthorization", e.BeforeAuthorization != nil},
		{"Extension.Approvals", len(e.Approvals) > 0},
		{"Extension.ClientMetadata", e.ClientMetadata != nil},
		// The token side.
		{"Extension.BeforeIssue", e.BeforeIssue != nil},
		{"Extension.ResponseFields", e.ResponseFields != nil},
	})
}

// The authorization side.
func (g *InitialGrant) pending() error {
	return firstPending([]option{{"InitialGrant.MachineScopes", len(g.MachineScopes) > 0}})
}

// The token side.
func (i *Issue) pending() error {
	return firstPending([]option{
		{"Issue.AuthContext", i.AuthContext.ACR != "" || len(i.AuthContext.AMR) > 0},
		{"Issue.Actor", i.Actor != nil},
		{"Issue.Details", len(i.Details) > 0},
		{"Issue.NotAfter", !i.NotAfter.IsZero()},
		{"Issue.DisableIDToken", i.DisableIDToken},
		{"Issue.Request", i.Request != nil},
		{"Issue.Consume", i.Consume != nil},
	})
}

// CodeInput is an authorization request for which an endpoint of an extension has
// signed the user in by itself.
type CodeInput struct {
	// Query has the parameters of /oauth2/authorize, except request and request_uri.
	// redirect_uri is optional. client_id names the client that the request has to
	// come from.
	Query   netx.Query
	Session *betterauth.SessionUser
	// AMR are the methods the endpoint has checked itself. Never take them from the
	// client.
	AMR []string
	// ServerData is stored with the code, as CodeGrant.ServerData.
	ServerData map[string]any
}

// IssuedCode is an authorization code for the client.
type IssuedCode struct {
	Code      string
	ExpiresAt time.Time
	// RedirectURL is the redirect_uri of the request with the code, if there was one.
	RedirectURL string
}

// IssueCode returns an authorization code without a redirect. The request r has to
// come from the client, with the credentials and the DPoP proof it would send to the
// token endpoint. The user must have consented already. Whatever would need a page of
// the provider is an [Error], such as consent_required.
//
// The authorization side.
func (p *Plugin) IssueCode(ctx context.Context, r *betterauth.Request, in CodeInput) (*IssuedCode, error) {
	return nil, errPending
}

// CheckedAuthorization is an authorization request that is valid.
type CheckedAuthorization struct {
	// Query has the default scopes if the request named none, and no credentials.
	Query  netx.Query
	Client *Client
}

// CheckAuthorization checks a request as [Plugin.IssueCode] will, except for the user
// and the credentials of the client. Call it before the user has to do something.
//
// The authorization side.
func (p *Plugin) CheckAuthorization(ctx context.Context, r *betterauth.Request, q netx.Query) (*CheckedAuthorization, error) {
	return nil, errPending
}

// ResourceRequest says what an access token has to be good for.
type ResourceRequest struct {
	// Audience is the resource. Without one a token for any resource will do.
	Audience string
	Scopes   []string
}

// VerifyRequest checks the access token of a request to an endpoint of an extension:
// against the records of this server, with its DPoP proof. The error is an answer with
// the challenge for the client. The claim sub is the user id.
//
// The token side.
func (p *Plugin) VerifyRequest(ctx context.Context, r *betterauth.Request, in ResourceRequest) (Introspection, error) {
	return nil, errPending
}
