package jwt

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

// TokenResult holds a signed token.
type TokenResult struct {
	Token string `json:"token"`
}

// SignInput has the claims of a token for [API.Sign].
type SignInput struct {
	Payload map[string]any `json:"payload" doc:"The claims of the token"`
	// Override replaces settings of the plugin for this token.
	Override *OverrideOptions `json:"overrideOptions"`
}

// OverrideOptions are settings for one token.
type OverrideOptions struct {
	JWT *TokenDefaults `json:"jwt"`
}

// TokenDefaults are claims for a token whose payload does not contain them.
type TokenDefaults struct {
	Issuer    string   `json:"issuer" check:"optional"`
	Audience  []string `json:"audience" check:"optional,single"`
	ExpiresAt int64    `json:"expirationTime" check:"optional" doc:"The exp claim, in seconds since 1970"`
}

// VerifyInput is a token for [API.Verify].
type VerifyInput struct {
	Token string `json:"token"`
	// Issuer is expected instead of the configured one.
	Issuer *string `json:"issuer"`
}

// VerifyResult holds the claims of a valid token. They are nil for any other.
type VerifyResult struct {
	Payload Claims `json:"payload"`
}

// Claims are the decoded claims of a token.
type Claims map[string]any

// MarshalJSONTo implements json.MarshalerTo. No claims are null, not {}.
func (c Claims) MarshalJSONTo(enc *jsontext.Encoder) error {
	if c == nil {
		return enc.WriteToken(jsontext.Null)
	}
	return json.MarshalEncode(enc, map[string]any(c))
}

func (p *Plugin) addEndpoints() {
	p.API.KeySet = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getJwks", Methods: []string{http.MethodGet}, Path: p.config.Keys.Path,
		Doc: betterauth.Doc{OperationID: "getJSONWebKeySet", Description: "Get the JSON Web Key Set"},
	}, p.getJWKS)
	p.API.Token = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getToken", Methods: []string{http.MethodGet}, Path: "/token",
		NeedsHeader: true, Use: []betterauth.Middleware{betterauth.NeedSession},
		Doc: betterauth.Doc{OperationID: "getJSONWebToken", Description: "Get a JWT token"},
	}, p.getToken)
	p.API.Sign = betterauth.NewEndpoint(betterauth.Spec{
		Name: "signJWT", Methods: []string{http.MethodPost},
	}, p.signJWT)
	p.API.Verify = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyJWT", Methods: []string{http.MethodPost},
	}, p.verifyJWT)
}

func (p *Plugin) getJWKS(ctx context.Context, _ *betterauth.Request, _ *betterauth.None) (jose.KeySet, error) {
	if p.remote != nil {
		return jose.KeySet{}, betterauth.StatusError(http.StatusNotFound, "")
	}
	set, err := p.keys.keySet(ctx)
	if err != nil {
		return jose.KeySet{}, err
	}
	return *set, nil
}

func (p *Plugin) getToken(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (TokenResult, error) {
	token, err := p.SessionToken(ctx, r.Session())
	if err != nil {
		return TokenResult{}, err
	}
	return TokenResult{Token: token}, nil
}

func (p *Plugin) addSessionHeader(ctx context.Context, r *betterauth.Request) error {
	s := r.Session()
	if started := r.NewSession(); s == nil && started != nil {
		s = &started.SessionUser
	}
	if s == nil {
		return nil
	}
	token, err := p.SessionToken(ctx, s)
	if err != nil {
		return err
	}
	r.ResponseHeader().Set(sessionHeader, token)
	r.ExposeHeaders(sessionHeader)
	return nil
}

func (p *Plugin) signJWT(ctx context.Context, _ *betterauth.Request, in *SignInput) (TokenResult, error) {
	claims, err := claimSet(in.Payload)
	if err != nil {
		return TokenResult{}, err
	}
	if in.Override != nil && in.Override.JWT != nil {
		o := in.Override.JWT
		if claims["iss"] == nil && o.Issuer != "" {
			claims["iss"] = o.Issuer
		}
		if claims["aud"] == nil && len(o.Audience) > 0 {
			claims["aud"] = jose.Audience(o.Audience)
		}
		if claims["exp"] == nil && o.ExpiresAt != 0 {
			claims["exp"] = o.ExpiresAt
		}
	}
	token, err := p.Sign(ctx, claims, SignOptions{})
	if err != nil {
		return TokenResult{}, err
	}
	return TokenResult{Token: token}, nil
}

func (p *Plugin) verifyJWT(ctx context.Context, r *betterauth.Request, in *VerifyInput) (VerifyResult, error) {
	var want jose.Expect
	if in.Issuer != nil && *in.Issuer != "" {
		want.Issuers = []string{*in.Issuer}
	}
	t, err := p.Verify[map[string]any](ctx, in.Token, want)
	if err != nil {
		r.Auth().Logger().DebugContext(ctx, "a JWT was refused", "error", err)
		return VerifyResult{}, nil
	}
	if !present(t.Claims["sub"]) || !present(t.Claims["aud"]) {
		return VerifyResult{}, nil
	}
	return VerifyResult{Payload: t.Claims}, nil
}

func present(claim any) bool { return claim != nil && claim != "" }
