package oauthprovider

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// What is here is for the endpoints and grants of extensions in other packages. They check
// the same things as the provider does, and answer clients in the same way.

// AllowedScopes returns those of the scopes that a token of the client for the resources
// may have. The error is an answer for the client, such as for a resource that does not
// exist. [Plugin.IssueTokens] checks that as well, but a grant should know before it asks
// the user or uses anything up.
func (p *Plugin) AllowedScopes(ctx context.Context, r *betterauth.Request, clientID string, resources, scopes []string) ([]string, error) {
	policy, err := p.policy(ctx, r, clientID, resources, scopes)
	if err != nil {
		return nil, err
	}
	return policy.scopes, nil
}

// CheckScopes refuses scopes that the client is not registered for.
func (c *Client) CheckScopes(scopes []string) error { return c.allowScopes(scopes) }

// Granted is what a user has approved on the consent page.
type Granted struct {
	UserID      string
	ReferenceID string
	Scopes      []string
	Resources   []string
	// UserInfoClaims were requested by name.
	UserInfoClaims []string
}

// RecheckConsent refuses a grant whose consent the user has withdrawn or narrowed since. A
// client that skips consent needs none. Call it before the grant is used up, and again in
// Issue.Recheck.
func (p *Plugin) RecheckConsent(ctx context.Context, c *Client, g Granted) error {
	return p.checkConsent(ctx, c, approved{userID: g.UserID, reference: g.ReferenceID, scopes: g.Scopes, resources: g.Resources, claims: g.UserInfoClaims})
}

// SupportsACR reports whether ID tokens may have the authentication context class. An
// empty one stands for that of a sign-in nobody has judged.
func (p *Plugin) SupportsACR(value string) bool {
	return slices.Contains(p.acrValues(), AuthContext{ACR: value}.acr())
}

// CheckDeliveryURI checks a URI to which the server will send requests although a client
// has chosen it. name is that of the member in the metadata of the client. The host may
// still have an internal address, so send the requests with betterauth.Auth.PublicClient.
func CheckDeliveryURI(name, uri string) error {
	refuse := func(description string) error { return badRequest(codeInvalidMetadata, name+" "+description) }
	u, err := netx.ParseURL(uri)
	switch {
	case err != nil:
		return refuse("must be an absolute URL")
	case strings.Contains(uri, "#"):
		return refuse("must not include a fragment component")
	case u.Scheme != "https":
		return refuse("must use https")
	case u.Username != "" || u.Password != "":
		return refuse("must not contain credentials")
	case !netx.IsPublicHost(u.Hostname):
		return refuse("must not point to a private or reserved address")
	}
	return nil
}

// ReadForm returns a hook for Registry.Before that reads forms like the token endpoint. A
// parameter that is there twice is refused, unless it is one of repeatable, which become
// lists. One without a value counts as not sent (RFC 6749 §3.2).
func ReadForm(repeatable ...string) betterauth.HookFunc {
	return func(_ context.Context, r *betterauth.Request) error { return readForm(r, repeatable) }
}

// InvalidForm returns a function for betterauth.Spec.OnInvalid that answers in the format
// of OAuth. codes are the error codes for parameters with a wrong value, by their names.
// That of others is invalid_request, and of a malformed resource invalid_target.
func InvalidForm(codes map[string]string) func(ctx context.Context, r *betterauth.Request, invalid *bind.Error) error {
	fields := fieldCodes{fields: map[string]fieldCode{}}
	for name, code := range codes {
		fields.fields[name] = fieldCode{any: code}
	}
	return func(ctx context.Context, r *betterauth.Request, invalid *bind.Error) error {
		if description := resourceProblem(invalid, r.Body()); description != "" {
			return uncached(r, badRequest(codeInvalidTarget, description))
		}
		return fields.answer(ctx, r, invalid)
	}
}

// Unauthenticated turns a refusal of [Plugin.AuthenticateClient] into 401 with a challenge,
// for protocols that want this whatever is wrong with the client. unnamed says that the
// request has not even named one. Other errors stay as they are.
func Unauthenticated(err error, unnamed bool) error {
	e, ok := errors.AsType[*betterauth.Error](err)
	if code := ErrorCode(err); !ok || code != codeInvalidClient && (code != codeInvalidRequest || !unnamed) {
		return err
	}
	e = e.WithStatus(http.StatusUnauthorized).WithExtra("error", codeInvalidClient)
	if e.Header.Get(headerChallenge) == "" {
		e = e.WithHeader(headerChallenge, basicChallenge)
	}
	return e.WithHeader(headerExpose, headerChallenge)
}
