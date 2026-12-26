package main

import (
	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

// The configurations of ../reference/configs/social.ts and those of core.ts
// that are about social sign-in.
func init() {
	register("social", with(func(env *Environment, c *betterauth.Config) {
		discord := credentials(env, "discord")
		discord.UpdateUserInfo = true
		c.Social = []oauth.Provider{provider("google", credentials(env, "google")), provider("github", credentials(env, "github")), provider("discord", discord)}
		c.Account.Linking.TrustedProviders = []string{"google"}
		c.User.DeleteUser.Enabled = true
	}))
	register("social-linking", with(func(env *Environment, c *betterauth.Config) {
		c.Social = []oauth.Provider{provider("google", credentials(env, "google")), provider("github", credentials(env, "github"))}
		c.Account.EncryptTokens = true
		c.Account.DisableUpdateOnSignIn = true
		c.Account.Linking = betterauth.AccountLinkingConfig{
			TrustedProviders: []string{"github"}, AllowDifferentEmails: true, AllowUnlinkingAll: true, UpdateUserInfo: true,
		}
	}))
	register("social-cookie-state", with(func(env *Environment, c *betterauth.Config) {
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
		c.Account.StoreStateInCookie, c.Account.StoreInCookie = true, true
	}))
	register("social-providers", with(func(env *Environment, c *betterauth.Config) {
		for _, id := range social.IDs() {
			c.Social = append(c.Social, provider(id, credentials(env, id)))
		}
	}))
	register("social-nonce", with(func(env *Environment, c *betterauth.Config) {
		for _, id := range []string{"google", "apple", "facebook"} {
			config := credentials(env, id)
			config.RequireIssuedNonce = id != "facebook"
			c.Social = append(c.Social, provider(id, config))
		}
	}))
}

// credentials returns the client "<id>-id" with the secret "<id>-secret".
func credentials(env *Environment, id string) social.Config {
	return social.Config{ClientID: id + "-id", ClientSecret: id + "-secret", HTTPClient: env.HTTPClient}
}

// provider builds a built-in provider by its id, with the settings that
// social.ts gives some of them.
func provider(id string, c social.Config) oauth.Provider {
	plain := map[string]func(social.Config) oauth.Provider{
		"atlassian": social.Atlassian, "figma": social.Figma, "github": social.GitHub, "huggingface": social.HuggingFace,
		"kakao": social.Kakao, "kick": social.Kick, "linear": social.Linear, "line": social.LINE, "linkedin": social.LinkedIn,
		"naver": social.Naver, "notion": social.Notion, "polar": social.Polar, "railway": social.Railway, "roblox": social.Roblox,
		"slack": social.Slack, "spotify": social.Spotify, "twitter": social.Twitter, "vk": social.VK,
	}
	if build, ok := plain[id]; ok {
		return build(c)
	}
	switch id {
	case "apple":
		return social.Apple(social.AppleConfig{Config: c})
	case "cloudflare":
		return social.Cloudflare(social.CloudflareConfig{Config: c})
	case "cognito":
		return social.Cognito(social.CognitoConfig{Config: c, Domain: "tenant.auth.us-east-1.amazoncognito.com", Region: "us-east-1", UserPoolID: "us-east-1_pool"})
	case "discord":
		return social.Discord(social.DiscordConfig{Config: c})
	case "dropbox":
		return social.Dropbox(social.DropboxConfig{Config: c})
	case "facebook":
		return social.Facebook(social.FacebookConfig{Config: c})
	case "gitlab":
		return social.GitLab(social.GitLabConfig{Config: c})
	case "google":
		return social.Google(social.GoogleConfig{Config: c})
	case "microsoft":
		return social.Microsoft(social.MicrosoftConfig{Config: c, TenantID: "common"})
	case "paybin":
		return social.Paybin(social.PaybinConfig{Config: c})
	case "paypal":
		return social.PayPal(social.PayPalConfig{Config: c, Live: true})
	case "reddit":
		return social.Reddit(social.RedditConfig{Config: c})
	case "salesforce":
		return social.Salesforce(social.SalesforceConfig{Config: c})
	case "tiktok":
		c.ClientID = ""
		return social.TikTok(social.TikTokConfig{Config: c, ClientKey: "tiktok-id"})
	case "twitch":
		return social.Twitch(social.TwitchConfig{Config: c})
	case "vercel":
		return social.Vercel(social.VercelConfig{Config: c})
	case "wechat":
		return social.WeChat(social.WeChatConfig{Config: c})
	case "zoom":
		return social.Zoom(social.ZoomConfig{Config: c})
	}
	panic("no built-in provider " + id)
}
