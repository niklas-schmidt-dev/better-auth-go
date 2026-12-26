package social

import (
	"slices"
	"strconv"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// DiscordConfig configures [Discord].
type DiscordConfig struct {
	Config
	// Permissions is the decimal permission bit set of the bot that is added
	// together with the sign-in. It is sent with the scope "bot" only.
	Permissions string
}

// Discord returns the Discord provider.
func Discord(c DiscordConfig) oauth.Provider {
	return build(c.Config, spec{
		id:   "discord",
		name: "Discord",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://discord.com/api/oauth2/authorize",
			TokenURL:         "https://discord.com/api/oauth2/token",
			UserInfoURL:      "https://discord.com/api/users/@me",
		},
		scopes:    []string{"identify", "email"},
		features:  prompt | requestScopesFirst,
		authorize: oauth.AuthorizationOptions{Prompt: "none"},
		prepare: func(req *oauth.AuthorizationRequest, opts *oauth.AuthorizationOptions) {
			if c.Permissions != "" && slices.Contains(req.Scopes, "bot") {
				opts.Defaults = netx.Params("permissions", c.Permissions)
			}
		},
		subject: id("id"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			raw["image_url"] = discordAvatar(raw)
			return &oauth.Profile{
				Name:          raw.first("global_name", "username"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("verified"),
				Image:         raw.str("image_url"),
			}
		}),
	})
}

func discordAvatar(raw claims) string {
	const cdn = "https://cdn.discordapp.com/"
	if hash := raw.str("avatar"); hash != "" {
		format := ".png"
		if strings.HasPrefix(hash, "a_") {
			format = ".gif"
		}
		return cdn + "avatars/" + raw.str("id") + "/" + hash + format
	}
	// Accounts without a discriminator get one of six default avatars, older
	// ones one of five.
	var index uint64
	if raw.str("discriminator") == "0" {
		snowflake, _ := strconv.ParseUint(raw.str("id"), 10, 64)
		index = snowflake >> 22 % 6
	} else {
		discriminator, _ := strconv.ParseUint(raw.str("discriminator"), 10, 64)
		index = discriminator % 5
	}
	return cdn + "embed/avatars/" + strconv.FormatUint(index, 10) + ".png"
}
