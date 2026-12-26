package oauthprovider

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// UserInfoRequest asks for the claims of a user. The access token is usually in
// the Authorization header.
type UserInfoRequest struct {
	_           struct{}       `check:"optional"`
	AccessToken *string        `json:"access_token"`
	Extra       map[string]any `json:",embed"`
}

// userInfo returns claims about the user of an access token (OpenID Connect Core
// §5.3).
func (p *Plugin) userInfo(ctx context.Context, r *betterauth.Request, in *UserInfoRequest) (map[string]any, error) {
	presented := oauth.ParseAuthorization(r.Header.Get("Authorization"))
	inBody := r.HTTP != nil && r.HTTP.Method == http.MethodPost && text(in.AccessToken) != ""
	switch {
	case inBody && presented.Token != "":
		return nil, badRequest(codeInvalidRequest, "Multiple access token transport methods are not allowed")
	case inBody:
		presented = oauth.Authorization{Scheme: oauth.SchemeBearer, Token: *in.AccessToken}
	case presented.Token == "":
		names := make([]string, 0, 5)
		for _, alg := range p.dpopAlgorithms() {
			names = append(names, string(alg))
		}
		return nil, p.unauthorized(r, codeInvalidRequest, "access token not found", `Bearer, DPoP algs="`+strings.Join(names, " ")+`"`)
	}
	found, err := p.requireAccessToken(ctx, r, presented.Token)
	if err != nil {
		if e, ok := errors.AsType[*betterauth.Error](err); ok && e.Status == http.StatusUnauthorized {
			if presented.Scheme == oauth.SchemeDPoP {
				return nil, p.dpopUnauthorized(r, ErrorCode(err), errorDescription(err))
			}
			return nil, p.unauthorized(r, ErrorCode(err), errorDescription(err), e.Header.Get(headerChallenge))
		}
		return nil, err
	}
	token := found.claims
	if err := p.checkPresentation(ctx, r, token, presented); err != nil {
		return nil, err
	}

	scopes := token.Scopes()
	if !slices.Contains(scopes, scopeOpenID) {
		return nil, badRequest(codeInvalidScope, "Missing required scope")
	}
	var user *betterauth.User
	if id := token.Text("sub"); id != "" {
		if user, err = p.user(ctx, id); err != nil {
			return nil, err
		}
	}
	if user == nil {
		return nil, badRequest(codeInvalidRequest, "user not found")
	}
	return p.userInfoClaims(ctx, user, token, scopes, found.requested)
}

// checkPresentation checks the proof for a token that is bound to a key.
func (p *Plugin) checkPresentation(ctx context.Context, r *betterauth.Request, token Introspection, presented oauth.Authorization) error {
	if oauth.ConfirmationThumbprint(token["cnf"]) != "" && r.HTTP == nil {
		return p.dpopUnauthorized(r, codeInvalidToken, "DPoP-bound access token requires an HTTP request context")
	}
	method := http.MethodGet
	if r.HTTP != nil {
		method = r.HTTP.Method
	}
	err := p.dpopPolicy(p.replays()).EnforceBinding(ctx, token, presented, oauth.DPoPCheck{
		Proof: dpopProof(r), Method: method, URL: publicURL(r, pathUserInfo),
	})
	if rejected, ok := errors.AsType[*oauth.TokenError](err); ok {
		return p.dpopUnauthorized(r, rejected.Code, rejected.Description)
	}
	return err
}

func (p *Plugin) userInfoClaims(ctx context.Context, user *betterauth.User, token Introspection, scopes, requested []string) (map[string]any, error) {
	claims := userClaims(user, scopes, requested)
	in := UserInfoInput{User: user, Scopes: scopes, Token: token, Requested: requested}
	extended := slices.ContainsFunc(p.extensions, func(e *Extension) bool { return e.UserInfoClaims != nil })
	subject := user.ID
	if p.config.PairwiseSecret != "" || extended || p.config.UserInfoClaims != nil {
		var err error
		if in.Client, err = p.Client(ctx, token.Text("client_id")); err != nil {
			return nil, err
		}
		if in.Client != nil {
			if subject, err = p.subject(user.ID, in.Client); err != nil {
				return nil, err
			}
		}
	}
	additional, err := p.extensionClaims(ctx, func(e *Extension) (map[string]any, error) {
		if e.UserInfoClaims == nil {
			return nil, nil
		}
		return e.UserInfoClaims(ctx, in)
	})
	if err != nil {
		return nil, err
	}
	for name, v := range additional {
		// Also not where the user has no value for a claim they asked for.
		if _, taken := claims[name]; !taken && !claimAsked(name, scopes, requested) {
			claims[name] = v
		}
	}
	if p.config.UserInfoClaims != nil {
		custom, err := p.config.UserInfoClaims(ctx, in)
		if err != nil {
			return nil, err
		}
		maps.Copy(claims, custom)
	}
	claims["sub"] = subject // has to equal that of the ID token
	return claims, nil
}

func claimAsked(name string, scopes, requested []string) bool {
	for _, c := range standardClaims {
		if c.name == name {
			return slices.Contains(scopes, c.scope) || slices.Contains(requested, name)
		}
	}
	return false
}

func (p *Plugin) dpopAlgorithms() []jose.Algorithm {
	if list := p.config.DPoP.Algorithms; len(list) > 0 {
		return list
	}
	return oauth.DPoPAlgorithms()
}

// unauthorized answers 401 with a challenge and keeps the names of headers that
// hooks have exposed already.
func (p *Plugin) unauthorized(r *betterauth.Request, code, description, challenge string) error {
	r.ExposeHeaders(headerChallenge)
	return Error(http.StatusUnauthorized, code, description).WithHeader(headerChallenge, challenge)
}

func (p *Plugin) dpopUnauthorized(r *betterauth.Request, code, description string) error {
	e := &oauth.TokenError{Status: http.StatusUnauthorized, Code: code, Description: description}
	return p.unauthorized(r, code, description, e.Challenge(oauth.SchemeDPoP+" x", oauth.ChallengeOptions{DPoPAlgorithms: p.config.DPoP.Algorithms}))
}
