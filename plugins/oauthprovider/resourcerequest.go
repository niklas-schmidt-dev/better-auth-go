package oauthprovider

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// ResourceRequest says what an access token has to be good for.
type ResourceRequest struct {
	// Audience is the resource. It is required unless AnyAudience is set.
	Audience string
	// AnyAudience also accepts tokens for other resources, and those for none.
	AnyAudience bool
	Scopes      []string
}

// VerifyRequest checks the access token of a request to an endpoint of an extension:
// against the records of this server, with its DPoP proof. The error is an answer with
// the challenge for the client. The claim sub is the user id.
//
// It cannot check the certificate that a token with the member x5t#S256 in the claim cnf
// is bound to (RFC 8705 §3). Whoever issues such tokens has to compare it.
func (p *Plugin) VerifyRequest(ctx context.Context, r *betterauth.Request, in ResourceRequest) (Introspection, error) {
	if in.Audience == "" && !in.AnyAudience {
		return nil, errors.New("oauthprovider: a ResourceRequest needs an Audience, or AnyAudience")
	}
	found, err := p.verifyRequest(ctx, r, in, presentedToken(r))
	if err != nil {
		return nil, err
	}
	return found.claims, nil
}

// presentedToken returns the access token in the Authorization header. Another scheme
// than those for access tokens is the same as no credentials (RFC 6750 §3.1).
func presentedToken(r *betterauth.Request) oauth.Authorization {
	presented := oauth.ParseAuthorization(r.Header.Get("Authorization"))
	if presented.Scheme == "" {
		return oauth.Authorization{}
	}
	return presented
}

func (p *Plugin) verifyRequest(ctx context.Context, r *betterauth.Request, in ResourceRequest, presented oauth.Authorization) (*foundToken, error) {
	var metadata []string
	if in.Audience != "" {
		// Others than http URLs have no document that a challenge could point to.
		if u, err := ResourceMetadataURL(in.Audience); err == nil {
			metadata = []string{u}
		}
	}
	if presented.Token == "" {
		missing := &oauth.TokenError{Status: http.StatusUnauthorized, Description: "access token not found"}
		return nil, p.challenge(r, Error(missing.Status, codeInvalidRequest, missing.Description), missing, "", metadata, in.Scopes)
	}
	found, err := p.checkRequest(ctx, r, in, presented)
	if rejected, ok := errors.AsType[*oauth.TokenError](err); ok {
		return nil, p.refused(r, rejected, presented.Scheme, metadata)
	}
	return found, err
}

func (p *Plugin) checkRequest(ctx context.Context, r *betterauth.Request, in ResourceRequest, presented oauth.Authorization) (*foundToken, error) {
	refuse := func(description string) error {
		return &oauth.TokenError{Status: http.StatusUnauthorized, Code: oauth.CodeInvalidToken, Description: description}
	}
	found, err := p.accessToken(ctx, r, presented.Token, "")
	if err != nil {
		return nil, err
	}
	if !found.claims.Active() {
		return nil, refuse(invalidAccessToken)
	}
	bound := oauth.ConfirmationThumbprint(found.claims["cnf"]) != ""
	method := http.MethodGet
	if r.HTTP != nil {
		method = r.HTTP.Method
	} else if bound {
		return nil, refuse("DPoP-bound access token requires an HTTP request context") // the proof names its method
	}
	err = p.dpopPolicy(p.replays()).EnforceBinding(ctx, found.claims, presented, oauth.DPoPCheck{
		Proof: dpopProof(r), Method: method, URL: publicURL(r, r.Path), Time: arrival(r),
	})
	if err != nil {
		return nil, err
	}
	if bound {
		p.IssueNonce(r)
	}
	if in.Audience != "" && !slices.Contains(audienceOf(found.claims["aud"]), in.Audience) {
		return nil, refuse("access token audience mismatch") // RFC 9068 §4
	}
	granted := found.claims.Scopes()
	if missing := slices.DeleteFunc(slices.Clone(in.Scopes), func(s string) bool { return slices.Contains(granted, s) }); len(missing) > 0 {
		return nil, oauth.InsufficientScope("", missing...)
	}
	return found, nil
}

// refused turns a refusal of package oauth into the answer of a protected endpoint.
// scheme is how the token was presented.
func (p *Plugin) refused(r *betterauth.Request, e *oauth.TokenError, scheme string, metadata []string) error {
	answer := Error(e.Status, e.Code, e.Description)
	answer.Extra["message"] = e.Description
	if e.Description == invalidAccessToken {
		answer.Extra["message"] = "" // as Better Auth answers
	}
	if n := p.nonces(); n != nil && e.Code == oauth.CodeUseDPoPNonce {
		p.IssueNonce(r)
		answer = answer.WithHeader("Cache-Control", "no-store").WithHeader("Pragma", "no-cache")
	}
	return p.challenge(r, answer, e, strings.TrimSpace(scheme+" x"), metadata, nil)
}

// challenge adds the challenge for e to an answer. Browsers hide the header from scripts
// on other origins unless it is exposed, next to those that hooks have exposed already.
func (p *Plugin) challenge(r *betterauth.Request, answer *betterauth.Error, e *oauth.TokenError, authorization string, metadata, scopes []string) error {
	r.ExposeHeaders(headerChallenge)
	return answer.WithHeader(headerChallenge, e.Challenge(authorization, oauth.ChallengeOptions{
		ResourceMetadata: metadata, Scopes: scopes, DPoPAlgorithms: p.config.DPoP.Algorithms,
	}))
}
