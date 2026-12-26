import type { Handler, World, WorldResponse } from "./index.ts";
import { keySet } from "./keys.ts";

type Claims = Record<string, any>;
type Network = {
	/** iss of its ID tokens. */
	issuer?: string;
	/** host/path of the token endpoint. */
	token: string;
	jwks?: string;
	/** host/path of each endpoint that describes the user, and its answer. */
	profile?: Record<string, (claims: Claims) => unknown>;
	/** Claims its ID tokens have on top of the usual ones. */
	idToken?: Record<string, unknown>;
	/** Members its token response has on top of the usual ones. */
	tokenExtra?: (claims: Claims) => Record<string, unknown>;
};

const standard = (c: Claims) => ({ sub: c.sub, name: c.name, given_name: c.given_name, family_name: c.family_name, preferred_username: c.preferred_username, picture: c.picture, email: c.email, email_verified: c.email_verified });
const number = 583_231;

/** The built-in providers, each with the profile format of the real service. */
export const networks: Record<string, Network> = {
	apple: { issuer: "https://appleid.apple.com", token: "appleid.apple.com/auth/token", jwks: "appleid.apple.com/auth/keys" },
	atlassian: { token: "auth.atlassian.com/oauth/token", profile: { "api.atlassian.com/me": (c) => ({ account_type: "atlassian", account_id: c.sub, email: c.email, name: c.name, picture: c.picture, nickname: c.preferred_username, account_status: "active", locale: "en-US" }) } },
	cloudflare: {
		token: "dash.cloudflare.com/oauth2/token",
		profile: { "api.cloudflare.com/client/v4/user": (c) => ({ success: true, errors: [], messages: [], result: { id: c.sub, email: c.email, first_name: c.given_name, last_name: c.family_name, username: c.preferred_username, telephone: null, two_factor_authentication_enabled: true, suspended: false } }) },
	},
	cognito: {
		issuer: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_pool",
		token: "tenant.auth.us-east-1.amazoncognito.com/oauth2/token",
		jwks: "cognito-idp.us-east-1.amazonaws.com/us-east-1_pool/.well-known/jwks.json",
		profile: { "tenant.auth.us-east-1.amazoncognito.com/oauth2/userinfo": (c) => ({ ...standard(c), email_verified: String(c.email_verified), username: c.preferred_username }) },
	},
	discord: { token: "discord.com/api/oauth2/token", profile: { "discord.com/api/users/@me": (c) => ({ id: "80351110224678912", username: c.preferred_username, discriminator: "0", global_name: c.name, avatar: c.picture ? "8342729096ea3675442027381ff50dfe" : null, verified: c.email_verified, email: c.email, flags: 64, premium_type: 1, public_flags: 64, locale: "en-US", mfa_enabled: true }) } },
	dropbox: {
		token: "api.dropboxapi.com/oauth2/token",
		profile: { "api.dropboxapi.com/2/users/get_current_account": (c) => ({ account_id: "dbid:AAH4f99T0taONIb-OurWxbNQ6ywGRopQngc", name: { given_name: c.given_name, surname: c.family_name, familiar_name: c.given_name, display_name: c.name, abbreviated_name: "IU" }, email: c.email, email_verified: c.email_verified, profile_photo_url: c.picture }) },
	},
	facebook: {
		issuer: "https://www.facebook.com",
		token: "graph.facebook.com/v24.0/oauth/access_token",
		jwks: "limited.facebook.com/.well-known/oauth/openid/jwks/",
		profile: {
			"graph.facebook.com/me": (c) => ({ id: "10158000000000000", name: c.name, email: c.email, picture: { data: { height: 50, is_silhouette: false, url: c.picture, width: 50 } } }),
			"graph.facebook.com/debug_token": () => ({ data: { app_id: "facebook-id", type: "USER", is_valid: true, user_id: "10158000000000000" } }),
		},
	},
	figma: { token: "api.figma.com/v1/oauth/token", profile: { "api.figma.com/v1/me": (c) => ({ id: "1000000000000000001", email: c.email, handle: c.name, img_url: c.picture }) } },
	github: {
		token: "github.com/login/oauth/access_token",
		profile: {
			"api.github.com/user": (c) => ({ login: c.preferred_username, id: number, node_id: "MDQ6VXNlcjE=", avatar_url: c.picture, type: "User", name: c.name, company: null, email: c.public_email ?? null, two_factor_authentication: true }),
			"api.github.com/user/emails": (c) => c.emails ?? [{ email: "secondary@example.com", verified: true, primary: false, visibility: null }, { email: c.email, verified: c.email_verified, primary: true, visibility: "private" }],
		},
	},
	gitlab: { token: "gitlab.com/oauth/token", profile: { "gitlab.com/api/v4/user": (c) => ({ id: number, username: c.preferred_username, name: c.name, state: "active", locked: false, avatar_url: c.picture, web_url: "https://gitlab.com/idpuser", email: c.email, email_verified: c.email_verified, two_factor_enabled: true, external: false }) } },
	google: { issuer: "https://accounts.google.com", token: "oauth2.googleapis.com/token", jwks: "www.googleapis.com/oauth2/v3/certs" },
	huggingface: { token: "huggingface.co/oauth/token", profile: { "huggingface.co/oauth/userinfo": (c) => ({ ...standard(c), profile: "https://huggingface.co/idpuser", isPro: false, orgs: [] }) } },
	kakao: {
		issuer: "https://kauth.kakao.com",
		token: "kauth.kakao.com/oauth/token",
		jwks: "kauth.kakao.com/.well-known/jwks.json",
		profile: {
			"kapi.kakao.com/v2/user/me": (c) => ({
				id: number,
				connected_at: "2024-01-01T00:00:00Z",
				kakao_account: { profile: { nickname: c.preferred_username, thumbnail_image_url: c.picture, profile_image_url: c.picture, is_default_image: false }, name: c.name, email: c.email, is_email_valid: true, is_email_verified: c.email_verified },
			}),
		},
	},
	kick: { token: "id.kick.com/oauth/token", profile: { "api.kick.com/public/v1/users": (c) => ({ data: [{ email: c.email, name: c.name, profile_picture: c.picture, user_id: number }], message: "OK" }) } },
	line: {
		issuer: "https://access.line.me",
		token: "api.line.me/oauth2/v2.1/token",
		profile: { "api.line.me/oauth2/v2.1/userinfo": (c) => ({ sub: c.sub, name: c.name, picture: c.picture }), "api.line.me/oauth2/v2.1/verify": (c) => ({ iss: "https://access.line.me", aud: "line-id", ...standard(c) }) },
	},
	linear: { token: "api.linear.app/oauth/token", profile: { "api.linear.app/graphql": (c) => ({ data: { viewer: { id: c.sub, name: c.name, email: c.email, avatarUrl: c.picture, active: true, createdAt: "2024-01-01T00:00:00.000Z", updatedAt: "2024-01-01T00:00:00.000Z" } } }) } },
	linkedin: { issuer: "https://www.linkedin.com/oauth", token: "www.linkedin.com/oauth/v2/accessToken", profile: { "api.linkedin.com/v2/userinfo": (c) => ({ ...standard(c), locale: { country: "US", language: "en" } }) } },
	microsoft: { idToken: { oid: "00000000-0000-0000-66f3-3332eca7ea81", tid: "9188040d-6c67-4c5b-b112-36a304b66dad", ver: "2.0" }, issuer: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0", token: "login.microsoftonline.com/common/oauth2/v2.0/token", jwks: "login.microsoftonline.com/common/discovery/v2.0/keys", profile: { "graph.microsoft.com/v1.0/me/photos/48x48/$value": () => "JPEG" } },
	naver: { token: "nid.naver.com/oauth2.0/token", profile: { "openapi.naver.com/v1/nid/me": (c) => ({ resultcode: "00", message: "success", response: { id: c.sub, nickname: c.preferred_username, name: c.name, email: c.email, gender: "U", age: "30-39", birthday: "01-01", birthyear: "1990", profile_image: c.picture, mobile: "010-0000-0000" } }) } },
	notion: { token: "api.notion.com/v1/oauth/token", profile: { "api.notion.com/v1/users/me": (c) => ({ object: "user", id: "bot", type: "bot", bot: { owner: { type: "user", user: { object: "user", id: c.sub, type: "person", name: c.name, avatar_url: c.picture, person: { email: c.email } } } } }) } },
	paybin: { issuer: "https://idp.paybin.io", token: "idp.paybin.io/oauth/token", profile: { "idp.paybin.io/oauth/userinfo": standard } },
	paypal: {
		issuer: "https://www.paypal.com",
		token: "api-m.paypal.com/v1/oauth2/token",
		profile: { "api-m.paypal.com/v1/identity/oauth2/userinfo": (c) => ({ ...standard(c), user_id: c.sub, payer_id: "PAYER", verified_account: true }) },
	},
	polar: { token: "api.polar.sh/v1/oauth2/token", profile: { "api.polar.sh/v1/oauth2/userinfo": (c) => ({ id: c.sub, sub: c.sub, email: c.email, username: c.preferred_username, public_name: c.name, avatar_url: c.picture, email_verified: c.email_verified, profiles: [] }) } },
	railway: { token: "backboard.railway.com/oauth/token", profile: { "backboard.railway.com/oauth/me": standard } },
	reddit: { token: "www.reddit.com/api/v1/access_token", profile: { "oauth.reddit.com/api/v1/me": (c) => ({ id: "t2abc", name: c.preferred_username, icon_img: `${c.picture}?width=256`, has_verified_email: c.email_verified, oauth_client_id: "reddit-id", verified: true }) } },
	roblox: { token: "apis.roblox.com/oauth/v1/token", profile: { "apis.roblox.com/oauth/v1/userinfo": (c) => ({ sub: c.sub, name: c.name, nickname: c.name, preferred_username: c.preferred_username, created_at: 1_600_000_000, profile: "https://www.roblox.com/users/1/profile", picture: c.picture }) } },
	salesforce: {
		token: "login.salesforce.com/services/oauth2/token",
		profile: { "login.salesforce.com/services/oauth2/userinfo": (c) => ({ ...standard(c), user_id: "005000000000001", organization_id: "00D000000000001", preferred_username: c.email, photos: { picture: c.picture, thumbnail: c.picture }, active: true }) },
	},
	slack: {
		token: "slack.com/api/openid.connect.token",
		profile: { "slack.com/api/openid.connect.userInfo": (c) => ({ ok: true, ...standard(c), date_email_verified: 1_600_000_000, "https://slack.com/user_id": "U0R7JM", "https://slack.com/team_id": "T0R7GR", "https://slack.com/user_image_512": c.picture }) },
	},
	spotify: { token: "accounts.spotify.com/api/token", profile: { "api.spotify.com/v1/me": (c) => ({ id: c.preferred_username, display_name: c.name, email: c.email, images: [{ url: c.picture, height: 64, width: 64 }] }) } },
	tiktok: { token: "open.tiktokapis.com/v2/oauth/token/", profile: { "open.tiktokapis.com/v2/user/info/": (c) => ({ data: { user: { open_id: "723f24d7-e717-40f8-a2b6-cb8464cd23b4", union_id: "c9c60f44-a68e-4f5d-84dd-ce22faeb0ba1", avatar_large_url: c.picture, avatar_url: c.picture, display_name: c.name, username: c.preferred_username } }, error: { code: "ok", message: "", log_id: "1" } }) } },
	twitch: {
		issuer: "https://id.twitch.tv/oauth2",
		token: "id.twitch.tv/oauth2/token",
		profile: { "api.twitch.tv/helix/users": (c) => ({ data: [{ id: c.sub, login: c.preferred_username, display_name: c.name, type: "", broadcaster_type: "", description: "", profile_image_url: c.picture, offline_image_url: "", email: c.email, created_at: "2016-12-14T20:32:28Z" }] }) },
	},
	twitter: { token: "api.x.com/2/oauth2/token", profile: { "api.x.com/2/users/me": (c) => ({ data: { id: "2244994945", name: c.name, username: c.preferred_username, profile_image_url: c.picture, confirmed_email: c.email_verified ? c.email : undefined } }) } },
	vercel: { issuer: "https://vercel.com", token: "api.vercel.com/login/oauth/token", profile: { "api.vercel.com/login/oauth/userinfo": standard } },
	vk: { token: "id.vk.com/oauth2/auth", profile: { "id.vk.com/oauth2/user_info": (c) => ({ user: { user_id: "1234567890", first_name: c.given_name, last_name: c.family_name, avatar: c.picture, email: c.email, sex: 2, verified: false, birthday: "01.01.2000" } }) } },
	wechat: {
		token: "api.weixin.qq.com/sns/oauth2/access_token",
		tokenExtra: () => ({ openid: "OPENID", unionid: "UNIONID", scope: "snsapi_login" }),
		profile: { "api.weixin.qq.com/sns/userinfo": (c) => ({ openid: "OPENID", nickname: c.name, sex: 1, province: "", city: "", country: "", headimgurl: c.picture, privilege: [], unionid: "UNIONID" }) },
	},
	zoom: { token: "zoom.us/oauth/token", profile: { "api.zoom.us/v2/users/me": (c) => ({ id: "zoom-user", first_name: c.given_name, last_name: c.family_name, display_name: c.name, email: c.email, type: 1, verified: c.email_verified ? 1 : 0, pic_url: c.picture, status: "active" }) } },
};

export function socialNetworks(world: World): [string, Handler][] {
	const routes = new Map<string, Handler>();
	for (const network of Object.values(networks)) {
		routes.set(network.token, async ({ url, body }): Promise<WorldResponse> => {
			const reply = await world.idp.exchange({ ...Object.fromEntries(url.searchParams), ...body }, network.issuer, network.idToken);
			if (reply && network.tokenExtra && !reply.status) reply.json = { ...(reply.json as object), ...network.tokenExtra(world.idp.claims) };
			return reply;
		});
		if (network.jwks) routes.set(network.jwks, async () => ({ cacheable: true, json: await keySet() }));
		for (const [endpoint, answer] of Object.entries(network.profile ?? {})) {
			routes.set(endpoint, ({ url, headers, body }) => {
				const failure = world.idp.fail.get("userinfo");
				if (failure) return { status: failure.status, json: failure.body };
				const bearer = headers.authorization ?? `Bearer ${body?.access_token ?? url.searchParams.get("access_token") ?? ""}`;
				const claims = world.idp.identify(bearer) ?? (body?.id_token || url.searchParams.has("input_token") ? world.idp.claims : undefined);
				if (!claims) return { status: 401, json: { error: "invalid_token" } };
				const value = answer(claims);
				return typeof value === "string" ? { text: value, headers: { "content-type": "image/jpeg" } } : { json: value };
			});
		}
	}
	const hosts = new Set([...routes.keys()].map((route) => route.split("/")[0]!));
	return [...hosts].map((host) => [host, (request) => routes.get(`${host}${decodeURIComponent(request.url.pathname)}`)?.(request)]);
}
