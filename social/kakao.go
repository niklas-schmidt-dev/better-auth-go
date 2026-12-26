package social

import (
	"strconv"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Kakao returns the Kakao provider. The client id is the REST API key. To
// accept ID tokens from the Kakao SDKs, add the native app key to
// AdditionalClientIDs.
func Kakao(c Config) oauth.Provider {
	return build(c, spec{
		id:   "kakao",
		name: "Kakao",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://kauth.kakao.com/oauth/authorize",
			TokenURL:         "https://kauth.kakao.com/oauth/token",
			UserInfoURL:      "https://kapi.kakao.com/v2/user/me",
			KeysURL:          "https://kauth.kakao.com/.well-known/jwks.json",
		},
		scopes:    []string{"account_email", "profile_image", "profile_nickname"},
		authorize: oauth.AuthorizationOptions{ScopeSeparator: ","},
		features:  pkce | loginHint,
		subject:   id("id"),
		profile:   fromUserInfo(nil, kakaoProfile),
		idToken: &oauth.IDTokenRules{
			Issuers:    []string{"https://kauth.kakao.com"},
			Algorithms: []jose.Algorithm{jose.RS256},
		},
		// The claims are brought into the shape of the user API, so that both
		// ways lead to the same account and the same Raw profile.
		idTokenToProfile: func(raw claims) *oauth.Profile {
			details := map[string]any{}
			copyClaim(details, "nickname", raw, "nickname")
			copyClaim(details, "thumbnail_image_url", raw, "picture")
			account := map[string]any{"profile": details}
			copyClaim(account, "email", raw, "email")
			user := claims{"kakao_account": account}
			if subject, err := strconv.ParseFloat(raw.str("sub"), 64); err == nil {
				user["id"] = subject
			}
			profile := kakaoProfile(user)
			profile.Raw = user
			return profile
		},
	})
}

func copyClaim(to map[string]any, name string, from claims, claim string) {
	if v, ok := from[claim]; ok {
		to[name] = v
	}
}

func kakaoProfile(raw claims) *oauth.Profile {
	account := raw.object("kakao_account")
	details := account.object("profile")
	name := details.str("nickname")
	if name == "" {
		name = account.str("name")
	}
	return &oauth.Profile{
		Name:          name,
		Email:         account.str("email"),
		EmailVerified: account.flag("is_email_valid") && account.flag("is_email_verified"),
		Image:         details.first("profile_image_url", "thumbnail_image_url"),
	}
}
