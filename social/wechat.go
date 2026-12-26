package social

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// WeChatConfig configures [WeChat]. The client id is the AppID, the client
// secret the AppSecret of a website application.
type WeChatConfig struct {
	Config
	// Language of the sign-in page: "cn", the default, or "en".
	Language string
	// RefreshURL replaces the URL of refresh requests, which is not TokenURL.
	RefreshURL string
}

// WeChat returns the WeChat provider for website applications. WeChat does not
// reveal email addresses, so users get a placeholder unless MapProfile sets one.
func WeChat(c WeChatConfig) oauth.Provider {
	return build(c.Config, spec{
		id:   "wechat",
		name: "WeChat",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://open.weixin.qq.com/connect/qrconnect",
			TokenURL:         "https://api.weixin.qq.com/sns/oauth2/access_token",
			UserInfoURL:      "https://api.weixin.qq.com/sns/userinfo",
		},
		scopes: []string{"snsapi_login"},
		buildURL: func(p *provider, req oauth.AuthorizationRequest, _ *oauth.AuthorizationOptions) (*url.URL, error) {
			u, err := p.manualURL(req, netx.Params(
				"scope", strings.Join(req.Scopes, ","),
				"response_type", "code",
				"appid", p.cfg.ClientID,
				"redirect_uri", cmp.Or(p.cfg.RedirectURI, req.RedirectURI),
				"state", req.State,
				"lang", cmp.Or(c.Language, "cn"),
			), "appid")
			if err == nil {
				u.Fragment = "wechat_redirect"
			}
			return u, err
		},
		exchange: func(ctx context.Context, p *provider, req oauth.CodeExchange) (*oauth.Tokens, error) {
			return wechatToken(ctx, p, p.endpoints.TokenURL, netx.Params("appid", p.cfg.ClientID,
				"secret", p.cfg.ClientSecret, "code", req.Code, "grant_type", oauth.GrantAuthorizationCode))
		},
		refresh: func(ctx context.Context, p *provider, refreshToken string) (*oauth.Tokens, error) {
			return wechatToken(ctx, p, cmp.Or(c.RefreshURL, "https://api.weixin.qq.com/sns/oauth2/refresh_token"),
				netx.Params("appid", p.cfg.ClientID, "grant_type", oauth.GrantRefreshToken, "refresh_token", refreshToken))
		},
		subject: anyID("unionid", "openid"),
		profile: wechatProfile,
	})
}

// wechatToken sends a token request. WeChat takes the parameters, including the
// secret, in the query of a GET request and reports failures with status 200.
func wechatToken(ctx context.Context, p *provider, endpoint string, query netx.Query) (*oauth.Tokens, error) {
	req, err := wechatRequest(ctx, endpoint, query)
	if err != nil {
		return nil, err
	}
	var raw claims
	if err := (oauth.Fetcher{Client: p.cfg.HTTPClient}).JSON(req, &raw); err != nil {
		return nil, err
	}
	if err := wechatError(raw); err != nil {
		return nil, err
	}
	tokens := oauth.ParseTokens(raw)
	tokens.TokenType, tokens.IDToken = "Bearer", "" // WeChat has no ID tokens
	tokens.Scopes = strings.Split(raw.str("scope"), ",")
	return tokens, nil
}

func wechatRequest(ctx context.Context, endpoint string, query netx.Query) (*http.Request, error) {
	u, err := oauth.EndpointURL(endpoint, query)
	if err != nil {
		return nil, err
	}
	return http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
}

func wechatError(raw claims) error {
	if code, _ := raw["errcode"].(float64); code != 0 {
		return fmt.Errorf("social: WeChat error %v: %s", code, cmp.Or(raw.str("errmsg"), "unknown error"))
	}
	return nil
}

func wechatProfile(ctx context.Context, p *provider, t *oauth.Tokens, _ oauth.ProfileHint) (*oauth.Profile, error) {
	// The openid comes with the access token and is needed to use it.
	openID := claims(t.Raw).str("openid")
	if openID == "" {
		return nil, noProfile(errors.New("the token response has no openid"))
	}
	query := netx.Params("access_token", t.AccessToken, "openid", openID, "lang", "zh_CN")
	req, err := wechatRequest(ctx, p.endpoints.UserInfoURL, query)
	if err != nil {
		return nil, err
	}
	profile, err := p.mapResponse(req, func(raw claims) *oauth.Profile {
		return &oauth.Profile{
			Name:  raw.str("nickname"),
			Email: placeholderEmail(raw.str("email"), raw.first("unionid", "openid"), "wechat"),
			Image: raw.str("headimgurl"),
		}
	})
	if err != nil {
		return nil, err
	}
	if err := wechatError(profile.Raw); err != nil {
		return nil, noProfile(err)
	}
	return profile, nil
}
