package oauthprovider

import (
	"context"
	"maps"
	"net/http"
	"slices"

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
	presented := presentedToken(r)
	if r.HTTP != nil && r.HTTP.Method == http.MethodPost && text(in.AccessToken) != "" {
		if presented.Token != "" {
			return nil, badRequest(codeInvalidRequest, "Multiple access token transport methods are not allowed")
		}
		presented = oauth.Authorization{Scheme: oauth.SchemeBearer, Token: *in.AccessToken}
	}
	token, err := p.verifyRequest(ctx, r, ResourceRequest{Scopes: []string{scopeOpenID}}, presented)
	if err != nil {
		return nil, err
	}
	var user *betterauth.User
	if id := token.claims.Text("sub"); id != "" {
		if user, err = p.user(ctx, id); err != nil {
			return nil, err
		}
	}
	if user == nil {
		return nil, badRequest(codeInvalidRequest, "user not found")
	}
	return p.userInfoClaims(ctx, user, token)
}

func (p *Plugin) userInfoClaims(ctx context.Context, user *betterauth.User, token *foundToken) (map[string]any, error) {
	in := UserInfoInput{User: user, Scopes: token.claims.Scopes(), Token: token.claims, Requested: token.requested, GrantID: token.grantID}
	claims := userClaims(user, in.Scopes, in.Requested)
	extended := slices.ContainsFunc(p.extensions, func(e *Extension) bool { return e.UserInfoClaims != nil })
	subject := user.ID
	if p.config.PairwiseSecret != "" || extended || p.config.UserInfoClaims != nil {
		var err error
		if in.Client, err = p.Client(ctx, token.claims.Text("client_id")); err != nil {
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
		if _, taken := claims[name]; !taken && !claimAsked(name, in.Scopes, in.Requested) {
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
