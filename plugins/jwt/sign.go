package jwt

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

// Signer creates tokens outside of the plugin. It chooses alg and kid itself.
type Signer func(ctx context.Context, t SignRequest) (string, error)

// SignRequest is a token to be signed by a [Signer].
type SignRequest struct {
	// Claims are complete.
	Claims map[string]any
	// Type and ContentType are header parameters the token needs, if not empty.
	Type, ContentType string
	// KeySelector names the key the caller asked for, if any.
	KeySelector
}

// SignOptions choose the key and the header of a token.
type SignOptions struct {
	KeySelector
	// Key is the result of [Plugin.SigningKey], for callers that need the
	// algorithm before they can complete the claims. It overrides KeySelector.
	Key *jose.Key
	// Type and ContentType are the typ and cty header parameters.
	Type, ContentType string
}

// SigningKey returns the key that [Plugin.Sign] uses, and creates it if there is
// none yet. It returns nil if a [Signer] is configured, whose algorithm is that
// of the configuration.
func (p *Plugin) SigningKey(ctx context.Context, sel KeySelector) (*jose.Key, error) {
	if p.config.Signer != nil {
		return nil, nil
	}
	return p.keys.signing(ctx, sel)
}

// Sign creates a token. claims is a struct, usually with embedded jose.Claims,
// or a map. Missing iss, aud and exp are filled in from the configuration; iat
// and sub are not.
func (p *Plugin) Sign(ctx context.Context, claims any, o SignOptions) (string, error) {
	c, err := claimSet(claims)
	if err != nil {
		return "", err
	}
	return p.sign(ctx, c, o)
}

// sign completes c, which is the result of claimSet, and signs it.
func (p *Plugin) sign(ctx context.Context, c map[string]any, o SignOptions) (string, error) {
	if c["iss"] == nil {
		c["iss"] = p.Issuer(ctx)
	}
	if c["aud"] == nil {
		switch audience := p.audience(ctx); len(audience) {
		case 0:
			c["aud"] = ""
		case 1:
			c["aud"] = audience[0]
		default:
			c["aud"] = audience
		}
	}
	if c["iss"] == "" || c["aud"] == "" {
		p.Auth().Logger().WarnContext(ctx, "signed a JWT without an issuer or audience, since no base URL is known for this call; set BaseURL, or Issuer and Audience of the jwt plugin")
	}
	if c["exp"] == nil {
		issued, ok := c["iat"].(float64)
		if !ok {
			issued = float64(time.Now().Unix())
		}
		c["exp"] = issued + p.config.ExpiresIn.Truncate(time.Second).Seconds()
	}
	maps.DeleteFunc(c, func(name string, v any) bool { return v == nil && registered[name] })
	for _, name := range []string{"iat", "exp", "nbf"} {
		if v, ok := c[name]; ok {
			if _, ok := v.(float64); !ok {
				return "", fmt.Errorf("jwt: the claim %s must be a number of seconds since 1970", name)
			}
		}
	}

	if p.config.Signer != nil {
		return p.config.Signer(ctx, SignRequest{Claims: c, Type: o.Type, ContentType: o.ContentType, KeySelector: o.KeySelector})
	}
	var err error
	key := o.Key
	if key == nil {
		if key, err = p.keys.signing(ctx, o.KeySelector); err != nil {
			return "", err
		}
	}
	payload, err := jsonx.Marshal(c)
	if err != nil {
		return "", err
	}
	return jose.Sign(key, jose.Header{Type: o.Type, ContentType: o.ContentType}, jsontext.Value(payload))
}

var registered = map[string]bool{"iss": true, "sub": true, "aud": true, "exp": true, "nbf": true, "iat": true, "jti": true}

// claimSet returns a copy of claims as the values of its JSON.
func claimSet(claims any) (map[string]any, error) {
	raw, err := jsonx.Marshal(claims)
	if err != nil {
		return nil, err
	}
	var c map[string]any
	if err := jsonx.Unmarshal(raw, &c); err != nil {
		return nil, errors.New("jwt: claims must be a struct or a map")
	}
	if c == nil {
		c = map[string]any{}
	}
	return c, nil
}

// SessionToken returns the token of a session, as GET /token does.
func (p *Plugin) SessionToken(ctx context.Context, s *betterauth.SessionUser) (string, error) {
	var source any
	if p.config.Claims != nil {
		own, err := p.config.Claims(ctx, s)
		if err != nil {
			return "", err
		}
		source = own
	} else {
		source = p.Auth().PublicUser(&s.User)
	}
	claims, err := claimSet(source)
	if err != nil {
		return "", err
	}
	if _, ok := claims["iat"]; !ok {
		claims["iat"] = float64(time.Now().Unix())
	}
	claims["sub"] = s.User.ID
	if p.config.Subject != nil {
		subject, err := p.config.Subject(ctx, s)
		if err != nil {
			return "", err
		}
		claims["sub"] = subject
	}
	return p.sign(ctx, claims, SignOptions{})
}
