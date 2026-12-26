// Records what every built-in provider of the published npm package sends and
// how it maps profiles, for TestUpstream.
//
//	node social/testdata/upstream.mjs [node_modules] > social/testdata/upstream.json
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { mock } from "node:test";
import { pathToFileURL } from "node:url";

const modules = process.argv[2] ?? join(homedir(), ".cache/better-auth-go/npm/node_modules");
const load = (path) => import(pathToFileURL(join(modules, path)).href);
const { socialProviders } = await load("@better-auth/core/dist/social-providers/index.mjs");
const version = JSON.parse(readFileSync(join(modules, "@better-auth/core/package.json"), "utf8")).version;

// The clock of testing/synctest starts here too.
const now = Date.UTC(2000, 0, 1);
mock.timers.enable({ apis: ["Date"], now });
console.error = console.warn = console.log = () => {};

const segment = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const jwt = (claims) => `${segment({ alg: "none" })}.${segment(claims)}.`;

let requests = [];
let responses = [];
globalThis.fetch = async (url, init) => {
	const request = {
		method: init.method,
		url: String(url),
		headers: Object.fromEntries(new Headers(init.headers)),
	};
	if (init.body) request.body = String(init.body);
	if (init.redirect === "manual") request.refusesRedirects = true;
	requests.push(request);
	// betterFetch escapes more of the path than necessary, such as "@", and gives
	// every parameter a value.
	const spellings = [request.url, decodeURIComponent(request.url), request.url.replaceAll("=&", "&")];
	const response = responses.find((r) => spellings.some((url) => url.startsWith(r.url)));
	if (!response) return new Response("{}", { status: 500 });
	const body = response.base64 ? Buffer.from(response.base64, "base64") : JSON.stringify(response.body);
	return new Response(body, {
		status: response.status ?? 200,
		headers: { "content-type": response.base64 ? "image/jpeg" : "application/json" },
	});
};

async function record(answers, call) {
	requests = [];
	responses = answers;
	const result = {};
	try {
		result.value = await call();
	} catch (error) {
		result.error = String(error?.message ?? error);
	}
	return { ...result, requests };
}

const callback = "https://app.example/api/auth/callback/provider";
const verifier = "v".repeat(64);
const inputs = {
	basic: { state: "state-1", codeVerifier: verifier, redirectURI: callback },
	full: {
		state: "state-2",
		codeVerifier: verifier,
		redirectURI: callback,
		scopes: ["extra.one", "https://scopes.example/two"],
		loginHint: "user+tag@example.com",
		display: "popup",
		additionalParams: {
			access_type: "caller",
			appid: "caller",
			client_key: "caller",
			custom: "a b~*'é",
			identity_provider: "caller",
			state: "attacker",
		},
	},
	noVerifier: { state: "state-3", codeVerifier: "", redirectURI: callback },
};
const code = { code: "code+1/2", codeVerifier: verifier, redirectURI: callback, deviceId: "device-1" };
const tokenBody = {
	access_token: "access-1",
	refresh_token: "refresh-1",
	id_token: "header.payload.signature",
	token_type: "bearer",
	expires_in: 3600,
	refresh_token_expires_in: "86400",
	scope: "one  two",
	extra: { nested: true },
};
const wechatBody = {
	access_token: "access-1",
	refresh_token: "refresh-1",
	expires_in: 7200,
	openid: "open-1",
	unionid: "union-1",
	scope: "snsapi_login,snsapi_base",
};

const credentials = { clientId: "client id/1", clientSecret: "s3cret &+" };
const variants = {
	base: credentials,
	configured: {
		...credentials,
		scope: ["configured.scope"],
		redirectURI: "https://proxy.example/callback",
		prompt: "consent",
	},
	bare: { ...credentials, disableDefaultScope: true },
	endpoint: {
		...credentials,
		authorizationEndpoint: "https://Proxy.example:443/authorize?tenant=a%20b&&prompt=login&state=old",
		tokenEndpoint: "https://proxy.example/token?tenant=a%20b",
		userInfoEndpoint: "https://proxy.example/api/user?tenant=a%20b&flag",
		jwksEndpoint: "https://proxy.example/keys?tenant=a%20b",
		refreshTokenEndpoint: "https://proxy.example/refresh?tenant=a%20b",
	},
};
const cognito = {
	domain: "https://pool.auth.us-east-1.amazoncognito.com",
	region: "us-east-1",
	userPoolId: "us-east-1_pool",
};
const assertion = async ({ clientId, tokenEndpoint, grantType }) => `${clientId}|${tokenEndpoint}|${grantType}`;

// Options that only one provider has. They are added to the common variants.
const special = {
	apple: {
		bundle: { ...credentials, appBundleIdentifier: "com.example.app" },
		audience: { ...credentials, appBundleIdentifier: "com.example.app", audience: ["one", "two"] },
	},
	cloudflare: {
		public: { clientId: "public" },
		post: { ...credentials, tokenEndpointAuth: { method: "client_secret_post" } },
	},
	cognito: {
		idp: { ...credentials, ...cognito, identityProvider: "Google" },
		secret: { clientId: "public", ...cognito, requireClientSecret: true },
		public: { clientId: "public", ...cognito },
		incomplete: { ...credentials, domain: "pool.example" },
	},
	discord: { bot: { ...credentials, permissions: 8, scope: ["bot"] }, noBot: { ...credentials, permissions: 8 } },
	dropbox: { offline: { ...credentials, accessType: "offline" } },
	facebook: {
		business: { ...credentials, configId: "config-1", fields: ["birthday", "gender"] },
		slash: { ...credentials, userInfoEndpoint: "https://proxy.example/v24.0/me/" },
	},
	gitlab: {
		selfManaged: { ...credentials, issuer: "https://git.example.com//base/" },
		replaced: { ...credentials, issuer: "https://git.example.com", authorizationEndpoint: "https://proxy.example/authorize", tokenEndpoint: "https://proxy.example/token", userInfoEndpoint: "https://proxy.example/me" },
	},
	google: {
		workspace: { ...credentials, hd: "example.com", accessType: "offline", display: "touch" },
		separate: { ...credentials, includeGrantedScopes: false },
		clients: { clientId: ["web", "ios"], clientSecret: "secret" },
	},
	microsoft: {
		tenant: { ...credentials, tenantId: "tenant-1", authority: "https://login.example.com//", scope: ["Mail.Read"] },
		organizations: { clientId: "public", tenantId: "organizations" },
		assertion: { clientId: "client", clientAssertion: assertion },
		assertionEndpoint: { clientId: "client", clientAssertion: assertion, tokenEndpoint: "https://proxy.example/token" },
		conflict: { ...credentials, clientAssertion: assertion },
		noPhoto: { ...credentials, disableProfilePhoto: true },
		largePhoto: { ...credentials, profilePhotoSize: 648 },
	},
	paybin: {
		issuer: { ...credentials, issuer: "https://idp.example.com" },
		slash: { ...credentials, issuer: "https://idp.example.com/" },
		path: { ...credentials, issuer: "https://idp.example.com/tenant" },
		pathSlash: { ...credentials, issuer: "https://idp.example.com/tenant/" },
	},
	paypal: { live: { ...credentials, environment: "live" } },
	reddit: { permanent: { ...credentials, duration: "permanent" } },
	salesforce: {
		sandbox: { ...credentials, environment: "sandbox" },
		domain: { ...credentials, environment: "sandbox", loginUrl: "acme.my.salesforce.com" },
	},
	twitch: { claims: { ...credentials, claims: ["email", "updated_at"] } },
	vercel: {
		public: { clientId: "public" },
		assertion: {
			clientId: "client",
			tokenEndpointAuth: { method: "private_key_jwt", getClientAssertion: assertion },
		},
		basic: { ...credentials, tokenEndpointAuth: { method: "client_secret_basic" } },
		conflict: { ...credentials, tokenEndpointAuth: { method: "none" } },
		noSecret: { clientId: "client", tokenEndpointAuth: { method: "client_secret_post" } },
	},
	wechat: { english: { ...credentials, lang: "en" } },
	zoom: { noPKCE: { ...credentials, pkce: false } },
	kakao: { clients: { clientId: ["rest", "native"], clientSecret: "secret" } },
	github: {
		public: { clientId: "public" },
		slash: { ...credentials, userInfoEndpoint: "https://proxy.example/api/v3/user/" },
		other: { ...credentials, userInfoEndpoint: "https://proxy.example/me" },
	},
	figma: { public: { clientId: "public" } },
};

const idTokenClaims = {
	iss: "https://issuer.example",
	sub: "subject-1",
	email: "user@example.com",
	email_verified: true,
	name: "Full Name",
	given_name: "Given",
	family_name: "Family",
	picture: "https://img.example/1.png",
	preferred_username: "preferred",
};
const without = (object, ...names) => Object.fromEntries(Object.entries(object).filter(([name]) => !names.includes(name)));
const access = { accessToken: "access-1" };
const withIDToken = (claims) => ({ accessToken: "access-1", idToken: jwt(claims) });
const me = (url, body, status) => [{ url, body, status }];

const discord = {
	id: "80351110224678912",
	username: "nelly",
	discriminator: "1337",
	global_name: "Nelly",
	avatar: "8342729096ea3675442027381ff50dfe",
	verified: true,
	email: "nelly@example.com",
};
const discordMe = "https://discord.com/api/users/@me";
const facebookTokenInfo = (data) => ({ url: "https://graph.facebook.com/debug_token", body: { data } });
const facebookMe = {
	id: "fb-1",
	name: "Face Book",
	email: "fb@example.com",
	picture: { data: { url: "https://img.example/fb.png", width: 50, height: 50, is_silhouette: false } },
};
const facebookValid = facebookTokenInfo({ is_valid: true, app_id: credentials.clientId, user_id: "fb-1" });
const graph = "https://graph.facebook.com/me";
const githubUser = { id: 583231, login: "octocat", name: null, email: null, avatar_url: "https://img.example/o.png" };
const githubMails = [
	{ email: "other@example.com", primary: false, verified: true },
	{ email: "octocat@example.com", primary: true, verified: true },
];
const github = (user, emails, status) => [
	{ url: "https://api.github.com/user/emails", body: emails, status },
	{ url: "https://api.github.com/user", body: user },
];
const gitlabUser = {
	id: 42,
	username: "tanuki",
	name: "Tanuki",
	email: "tanuki@example.com",
	state: "active",
	avatar_url: "https://img.example/t.png",
};
const gitlabMe = "https://gitlab.com/api/v4/user";
const kakaoUser = {
	id: 1234567890,
	kakao_account: {
		email: "k@example.com",
		is_email_valid: true,
		is_email_verified: true,
		name: "Account Name",
		profile: { nickname: "Nick", thumbnail_image_url: "https://img.example/s.png", profile_image_url: "https://img.example/l.png" },
	},
};
const kakaoMe = "https://kapi.kakao.com/v2/user/me";
const entra = { ...idTokenClaims, oid: "oid-1", tid: "tid-1" };
const photo = (size) => ({
	url: `https://graph.microsoft.com/v1.0/me/photos/${size}x${size}/`,
	base64: Buffer.from("not really a jpeg").toString("base64"),
});
const naver = { resultcode: "00", message: "success", response: { id: "naver-1", nickname: "nick", name: "Name", email: "n@example.com", profile_image: "https://img.example/n.png" } };
const naverMe = "https://openapi.naver.com/v1/nid/me";
const notion = (user) => ({ object: "user", type: "bot", bot: { owner: { type: "user", user } } });
const notionMe = "https://api.notion.com/v1/users/me";
const paypal = { user_id: "https://www.paypal.com/webapps/auth/identity/user/abc", name: "Pay Pal", email: "p@example.com", email_verified: true, picture: "https://img.example/p.png" };
const paypalMe = "https://api-m.sandbox.paypal.com/v1/identity/oauth2/userinfo";
const reddit = { id: "t2_1", name: "spez", icon_img: "https://img.example/r.png?width=256&s=1", has_verified_email: true, verified: true };
const redditMe = "https://oauth.reddit.com/api/v1/me";
const roblox = { sub: "123", preferred_username: "builder", nickname: "Builderman", name: "Builderman", picture: "https://img.example/b.png" };
const robloxMe = "https://apis.roblox.com/oauth/v1/userinfo";
const salesforce = { sub: "https://login.salesforce.com/id/1/2", user_id: "005", organization_id: "00D", name: "Sales Force", email: "s@example.com", email_verified: true, photos: { picture: "https://img.example/sf.png", thumbnail: "https://img.example/sft.png" } };
const salesforceMe = "https://login.salesforce.com/services/oauth2/userinfo";
const slack = { ok: true, sub: "U1", "https://slack.com/user_id": "U1", "https://slack.com/user_image_512": "https://img.example/512.png", email: "sl@example.com", email_verified: true, name: "Slacker", picture: "https://img.example/sl.png" };
const slackMe = "https://slack.com/api/openid.connect.userInfo";
const tiktok = { data: { user: { open_id: "open-1", avatar_large_url: "https://img.example/tt.png", display_name: "Tik Tok", username: "tiktok" } } };
const tiktokMe = "https://open.tiktokapis.com/v2/user/info/";
const twitter = { data: { id: "2244994945", name: "X Dev", username: "xdev", profile_image_url: "https://img.example/x.png" } };
const twitterMe = (field) => `https://api.x.com/2/users/me?user.fields=${field}`;
const vk = { user: { user_id: "vk-1", first_name: "Ivan", last_name: "Ivanov", email: "vk@example.com", avatar: "https://img.example/vk.png", sex: 2, birthday: "01.01.2000" } };
const vkMe = "https://id.vk.com/oauth2/user_info";
const wechat = { openid: "open-1", unionid: "union-1", nickname: "WeChat User", headimgurl: "https://img.example/w.png", privilege: [] };
const wechatMe = "https://api.weixin.qq.com/sns/userinfo";
const zoom = { id: "zoom-1", display_name: "Zoom User", email: "z@example.com", verified: 1, pic_url: "https://img.example/z.png" };
const zoomMe = "https://api.zoom.us/v2/users/me";
const huggingface = { sub: "hf-1", name: "", preferred_username: "hugger", email: "h@example.com", email_verified: true, picture: "https://img.example/h.png", isPro: false };
const huggingfaceMe = "https://huggingface.co/oauth/userinfo";
const polar = { sub: "polar-1", name: "Bear", email: "b@example.com", email_verified: true };
const polarMe = "https://api.polar.sh/v1/oauth2/userinfo";
const vercel = { sub: "vercel-1", name: "Ver Cel", preferred_username: "vercel", email: "v@example.com", email_verified: true, picture: "https://img.example/v.png" };
const vercelMe = "https://api.vercel.com/login/oauth/userinfo";
const cloudflare = { id: "cf-1", email: "cf@example.com", first_name: "Cloud", last_name: "Flare" };
const cloudflareMe = "https://api.cloudflare.com/client/v4/user";
const cognitoMe = "https://pool.auth.us-east-1.amazoncognito.com/oauth2/userinfo";
const lineMe = "https://api.line.me/oauth2/v2.1/userinfo";
const linearMe = "https://api.linear.app/graphql";
const twitchMe = "https://api.twitch.tv/helix/users";
const twitch = { data: [{ id: "tw-1", login: "twitcher", display_name: "Twitcher", email: "tw@example.com", profile_image_url: "https://img.example/tw.png" }] };
const paybinMe = "https://idp.paybin.io/oauth/userinfo";
const linear = { id: "lin-1", name: "Lin Ear", email: "l@example.com", avatarUrl: "https://img.example/l.png", active: true };

// Profile cases: the variant to use, the tokens, the answers of the provider.
const profiles = {
	apple: {
		"id token": { tokens: withIDToken(idTokenClaims) },
		"string claim and form name": {
			tokens: { ...withIDToken(without({ ...idTokenClaims, email_verified: "true" }, "name")), user: { name: { firstName: "Tim", lastName: "Apple" } } },
		},
		"no name": { tokens: withIDToken(without({ ...idTokenClaims, email_verified: "false" }, "name")) },
		"only a subject": { tokens: withIDToken({ sub: "subject-1", email_verified: "true" }) },
		"no id token": { tokens: access },
	},
	atlassian: {
		user: { tokens: access, responses: me("https://api.atlassian.com/me", { account_id: "at-1", name: "At", email: "a@example.com", picture: "https://img.example/a.png" }) },
		failure: { tokens: access, responses: me("https://api.atlassian.com/me", {}, 401) },
	},
	cloudflare: {
		user: { tokens: access, responses: me(cloudflareMe, { success: true, errors: [], result: cloudflare }) },
		"no names": { tokens: access, responses: me(cloudflareMe, { success: true, errors: [], result: { ...cloudflare, first_name: null, last_name: null } }) },
		"one name": { tokens: access, responses: me(cloudflareMe, { success: true, errors: [], result: { ...cloudflare, first_name: null } }) },
		failure: { tokens: access, responses: me(cloudflareMe, { success: false, errors: [{ code: 1 }], result: null }) },
		"no result": { tokens: access, responses: me(cloudflareMe, { success: true, errors: [], result: null }) },
	},
	cognito: {
		"id token": { tokens: withIDToken(idTokenClaims) },
		"given name": { tokens: withIDToken(without(idTokenClaims, "name")) },
		"username of the pool": { tokens: withIDToken({ ...without(idTokenClaims, "name", "given_name"), "cognito:username": "pool-user" }) },
		"no name": { tokens: withIDToken({ ...without(idTokenClaims, "name", "given_name"), email_verified: "true" }) },
		"user info": { tokens: access, responses: me(cognitoMe, { sub: "co-1", username: "cog", email: "c@example.com", email_verified: "true" }) },
		...Object.fromEntries([true, "false", "TRUE", ["true"]].map((claim) => [
			`email_verified ${JSON.stringify(claim)}`,
			{ tokens: access, responses: me(cognitoMe, { sub: "co-1", name: "Cog", email: "c@example.com", email_verified: claim }) },
		])),
		...Object.fromEntries([false, "true", "false", undefined].map((claim) => [
			`id token with email_verified ${JSON.stringify(claim)}`,
			{ tokens: withIDToken({ sub: "co-1", email: "c@example.com", email_verified: claim }) },
		])),
		"only a subject": { tokens: access, responses: me(cognitoMe, { sub: "co-1", "custom:department": "engineering" }) },
		"broken id token": { tokens: { ...access, idToken: "x.y" }, responses: me(cognitoMe, { sub: "co-1", name: "Cog", email: "c@example.com" }) },
	},
	discord: {
		user: { tokens: access, responses: me(discordMe, discord) },
		"animated avatar": { tokens: access, responses: me(discordMe, { ...discord, avatar: "a_1234", global_name: null }) },
		"default avatar": { tokens: access, responses: me(discordMe, { ...discord, avatar: null, discriminator: "0" }) },
		"identity only": { tokens: access, responses: me(discordMe, without(discord, "email", "verified")) },
		"old default avatar": { tokens: access, responses: me(discordMe, { ...discord, avatar: null }) },
		failure: { tokens: access, responses: me(discordMe, { message: "401" }, 401) },
	},
	dropbox: {
		user: { tokens: access, responses: me("https://api.dropboxapi.com/2/users/get_current_account", { account_id: "dbid:1", name: { display_name: "Drop Box" }, email: "d@example.com", email_verified: true, profile_photo_url: "https://img.example/d.png" }) },
		"no photo and no team": { tokens: access, responses: me("https://api.dropboxapi.com/2/users/get_current_account", { account_id: "dbid:1", name: { display_name: "Drop Box" }, email: "d@example.com", email_verified: true, team: null, root_info: { ".tag": "user" } }) },
	},
	facebook: {
		user: { tokens: access, responses: [facebookValid, { url: graph, body: facebookMe }] },
		fields: { variant: "business", tokens: access, responses: [facebookValid, { url: graph, body: { ...facebookMe, gender: "x", email_verified: true } }] },
		"limited login": { tokens: withIDToken(idTokenClaims) },
		"other app": { tokens: access, responses: [facebookTokenInfo({ is_valid: true, app_id: "other", user_id: "fb-1" }), { url: graph, body: facebookMe }] },
		"other user": { tokens: access, responses: [facebookTokenInfo({ is_valid: true, app_id: credentials.clientId, user_id: "fb-2" }), { url: graph, body: facebookMe }] },
		"minimal limited login": { tokens: withIDToken({ sub: "fb-1" }) },
		"endpoint with a slash": { variant: "slash", tokens: access, responses: [{ url: "https://proxy.example/v24.0/debug_token", body: facebookValid.body }, { url: "https://proxy.example/v24.0/me/?fields=", body: facebookMe }] },
		"invalid token": { tokens: access, responses: [facebookTokenInfo({ is_valid: false, app_id: credentials.clientId, user_id: "fb-1" })] },
		"no access token": { tokens: { idToken: "opaque" } },
		"no tokens": { tokens: {} },
	},
	figma: {
		user: { tokens: access, responses: me("https://api.figma.com/v1/me", { id: "fig-1", handle: "Fig Ma", email: "f@example.com", img_url: "https://img.example/f.png" }) },
	},
	github: {
		"private email": { tokens: access, responses: github(githubUser, githubMails) },
		"public email": { tokens: access, responses: github({ ...githubUser, name: "Octo Cat", email: "other@example.com" }, githubMails) },
		"unverified email": { tokens: access, responses: github({ ...githubUser, email: "third@example.com" }, githubMails) },
		"no primary email": { tokens: access, responses: github(githubUser, githubMails.slice(0, 1)) },
		"endpoint with a slash": { variant: "slash", tokens: access, responses: [{ url: "https://proxy.example/api/v3/user/emails", body: githubMails }, { url: "https://proxy.example/api/v3/user", body: githubUser }] },
		"endpoint of another kind": { variant: "other", tokens: access, responses: me("https://proxy.example/me", githubUser) },
		"no email scope": { tokens: access, responses: github({ ...githubUser, email: "other@example.com" }, { message: "Not Found" }, 404) },
		failure: { tokens: access, responses: me("https://api.github.com/user", { message: "Bad credentials" }, 401) },
	},
	gitlab: {
		user: { tokens: access, responses: me(gitlabMe, gitlabUser) },
		"empty name": { tokens: access, responses: me(gitlabMe, { ...gitlabUser, name: "", email_verified: true }) },
		"no name": { tokens: access, responses: me(gitlabMe, { ...gitlabUser, name: null }) },
		"replaced endpoint": { variant: "replaced", tokens: access, responses: me("https://proxy.example/me", gitlabUser) },
		"no avatar": { tokens: access, responses: me(gitlabMe, { ...gitlabUser, avatar_url: null }) },
		blocked: { tokens: access, responses: me(gitlabMe, { ...gitlabUser, state: "blocked" }) },
		locked: { tokens: access, responses: me(gitlabMe, { ...gitlabUser, locked: true }) },
	},
	google: {
		user: { tokens: withIDToken(idTokenClaims) },
		workspace: { variant: "workspace", tokens: withIDToken({ ...idTokenClaims, hd: "example.com" }) },
		"other domain": { variant: "workspace", tokens: withIDToken({ ...idTokenClaims, hd: "other.example" }) },
		"no domain": { variant: "workspace", tokens: withIDToken(idTokenClaims) },
		"only a subject": { tokens: withIDToken({ sub: "subject-1", email: "user@example.com" }) },
		"unverified": { tokens: withIDToken({ ...without(idTokenClaims, "name", "picture"), email_verified: false }) },
		"no id token": { tokens: access },
	},
	huggingface: {
		user: { tokens: access, responses: me(huggingfaceMe, huggingface) },
		organizations: { tokens: access, responses: me(huggingfaceMe, { ...huggingface, orgs: [{ sub: "hf-org", name: "Organization" }] }) },
	},
	kakao: {
		user: { tokens: access, responses: me(kakaoMe, kakaoUser) },
		"other fields": { tokens: access, responses: me(kakaoMe, { id: 1, kakao_account: { name: "Only Name", email: "k@example.com", is_email_valid: true, is_email_verified: false, profile: { thumbnail_image_url: "https://img.example/s.png" } } }) },
		"no account": { tokens: access, responses: me(kakaoMe, { id: 1 }) },
		"posted id token": { fromIDToken: true, tokens: { idToken: jwt({ sub: "1234567890", nickname: "Nick", picture: "https://img.example/s.png", email: "k@example.com" }) } },
	},
	kick: {
		user: { tokens: access, responses: me("https://api.kick.com/public/v1/users", { data: [{ user_id: 77, name: "Kicker", email: "ki@example.com", profile_picture: "https://img.example/k.png" }], message: "OK" }) },
	},
	line: {
		"id token": { tokens: withIDToken(idTokenClaims) },
		"user info": { tokens: access, responses: me(lineMe, { sub: "line-1", name: "Li Ne", picture: "https://img.example/li.png" }) },
	},
	linear: {
		user: { tokens: access, responses: me(linearMe, { data: { viewer: linear } }) },
		"no avatar": { tokens: access, responses: me(linearMe, { data: { viewer: { ...linear, avatarUrl: null } } }) },
		"no viewer": { tokens: access, responses: me(linearMe, { errors: [{ message: "x" }] }) },
	},
	linkedin: {
		user: { tokens: access, responses: me("https://api.linkedin.com/v2/userinfo", idTokenClaims) },
		"locale as a tag": { tokens: access, responses: me("https://api.linkedin.com/v2/userinfo", { ...idTokenClaims, locale: "en-US" }) },
	},
	microsoft: {
		photo: { tokens: withIDToken(entra), responses: [photo(48)] },
		"large photo": { variant: "largePhoto", tokens: withIDToken(entra), responses: [photo(648)] },
		"photo disabled": { variant: "noPhoto", tokens: withIDToken(entra) },
		"photo missing": { tokens: withIDToken(without(entra, "picture")), responses: me("https://graph.microsoft.com/", {}, 404) },
		"verified primary email": { variant: "noPhoto", tokens: withIDToken({ ...without(entra, "email_verified"), verified_primary_email: ["user@example.com"] }) },
		"verified secondary email": { variant: "noPhoto", tokens: withIDToken({ ...without(entra, "email_verified"), verified_secondary_email: ["user@example.com"] }) },
		"unknown verification": { variant: "noPhoto", tokens: withIDToken(without(entra, "email_verified")) },
		...Object.fromEntries([false, "true", "TRUE", ["true"]].map((claim) => [
			`email_verified ${JSON.stringify(claim)}`,
			{ variant: "noPhoto", tokens: withIDToken({ ...entra, email_verified: claim }) },
		])),
		"no access token": { tokens: { idToken: jwt(entra) } },
		"numeric oid": { tokens: withIDToken({ ...entra, oid: 123 }) },
		"no oid": { variant: "noPhoto", tokens: withIDToken(without(entra, "oid")) },
	},
	naver: {
		user: { tokens: access, responses: me(naverMe, naver) },
		nickname: { tokens: access, responses: me(naverMe, { ...naver, response: without(naver.response, "name") }) },
		failure: { tokens: access, responses: me(naverMe, { resultcode: "024", message: "Authentication failed" }) },
	},
	notion: {
		user: { tokens: access, responses: me(notionMe, notion({ object: "user", id: "no-1", type: "person", name: "No Tion", avatar_url: "https://img.example/no.png", person: { email: "no@example.com" } })) },
		"no email": { tokens: access, responses: me(notionMe, notion({ object: "user", id: "no-1", type: "person" })) },
		"nothing but an id": { tokens: access, responses: me(notionMe, notion({ object: "user", id: "no-1", name: null, avatar_url: null })) },
		"workspace bot": { tokens: access, responses: me(notionMe, { object: "user", type: "bot", bot: { owner: { type: "workspace" } } }) },
	},
	paybin: {
		user: { tokens: access, responses: me(paybinMe, idTokenClaims) },
		username: { tokens: access, responses: me(paybinMe, without(idTokenClaims, "name", "email_verified")) },
		"no email scope": { tokens: access, responses: me(paybinMe, { sub: "subject-1" }) },
		"matching id token": { tokens: withIDToken({ sub: "subject-1", exp: 1 }), responses: me(paybinMe, idTokenClaims) },
		"other subject": { tokens: withIDToken({ sub: "subject-2" }), responses: me(paybinMe, idTokenClaims) },
		"broken id token": { tokens: { ...access, idToken: "opaque" }, responses: me(paybinMe, idTokenClaims) },
		"only an id token": { tokens: { idToken: jwt(idTokenClaims) }, responses: me(paybinMe, idTokenClaims) },
		"no subject": { tokens: access, responses: me(paybinMe, without(idTokenClaims, "sub")) },
		failure: { tokens: access, responses: me(paybinMe, {}, 401) },
	},
	paypal: {
		user: { tokens: access, responses: me(paypalMe, paypal) },
		"no permissions": { tokens: access, responses: me(paypalMe, { user_id: paypal.user_id, sub: "sub-1" }) },
		"matching id token": { tokens: withIDToken({ sub: paypal.user_id }), responses: me(paypalMe, paypal) },
		"matching sub": { tokens: withIDToken({ sub: "sub-1" }), responses: me(paypalMe, { ...paypal, sub: "sub-1" }) },
		"other subject": { tokens: withIDToken({ sub: paypal.user_id }), responses: me(paypalMe, { ...paypal, sub: "sub-1" }) },
		"no subject": { tokens: withIDToken({}), responses: me(paypalMe, paypal) },
		"broken id token": { tokens: { ...access, idToken: "opaque" }, responses: me(paypalMe, paypal) },
	},
	polar: {
		user: { tokens: access, responses: me(polarMe, polar) },
		"empty name": { tokens: access, responses: me(polarMe, { ...without(polar, "email_verified"), name: "" }) },
		organization: { tokens: access, responses: me(polarMe, { sub: "polar-2", name: "Bears" }) },
		"null claims": { tokens: access, responses: me(polarMe, { sub: "polar-1", name: null, email: null, email_verified: null }) },
	},
	railway: { user: { tokens: access, responses: me("https://backboard.railway.com/oauth/me", { sub: "user_1", name: "Rail Way", email: "r@example.com", picture: "https://img.example/ra.png" }) } },
	reddit: {
		user: { tokens: access, responses: me(redditMe, reddit) },
		"no icon": { tokens: access, responses: me(redditMe, { ...reddit, icon_img: null }) },
	},
	roblox: {
		user: { tokens: access, responses: me(robloxMe, roblox) },
		username: { tokens: access, responses: me(robloxMe, without(roblox, "nickname")) },
		"only a subject": { tokens: access, responses: me(robloxMe, { sub: "123" }) },
		"no picture": { tokens: access, responses: me(robloxMe, { ...roblox, picture: null }) },
	},
	salesforce: {
		user: { tokens: access, responses: me(salesforceMe, salesforce) },
		thumbnail: { tokens: access, responses: me(salesforceMe, { ...without(salesforce, "email_verified"), photos: { thumbnail: "https://img.example/sft.png" } }) },
	},
	slack: {
		user: { tokens: access, responses: me(slackMe, slack) },
		"identity only": { tokens: access, responses: me(slackMe, { ok: true, sub: "U1", "https://slack.com/user_id": "U1", "https://slack.com/team_id": "T1" }) },
		unverified: { tokens: access, responses: me(slackMe, { ...slack, email_verified: false }) },
		failure: { tokens: access, responses: me(slackMe, { ok: false, error: "invalid_auth" }) },
		"fallback image": { tokens: access, responses: me(slackMe, without(slack, "picture", "name")) },
	},
	spotify: {
		user: { tokens: access, responses: me("https://api.spotify.com/v1/me", { id: "sp-1", display_name: "Spot", email: "s@example.com", images: [{ url: "https://img.example/sp.png" }, { url: "x" }] }) },
		"no name": { tokens: access, responses: me("https://api.spotify.com/v1/me", { id: "sp-1", display_name: null, images: [] }) },
		"no image": { tokens: access, responses: me("https://api.spotify.com/v1/me", { id: "sp-1", display_name: "Spot", email: "s@example.com", images: [] }) },
	},
	tiktok: {
		user: { tokens: access, responses: me(tiktokMe, tiktok) },
		email: { tokens: access, responses: me(tiktokMe, { data: { user: { ...without(tiktok.data.user, "display_name"), email: "t@example.com" } } }) },
	},
	twitch: {
		user: { tokens: access, responses: me(twitchMe, twitch) },
		"no email scope": { tokens: access, responses: me(twitchMe, { data: [without(twitch.data[0], "email")] }) },
		"matching id token": { tokens: withIDToken({ sub: "tw-1", exp: 1 }), responses: me(twitchMe, twitch) },
		"other subject": { tokens: withIDToken({ sub: "tw-2" }), responses: me(twitchMe, twitch) },
		"broken id token": { tokens: { ...access, idToken: "opaque" }, responses: me(twitchMe, twitch) },
		"only an id token": { tokens: { idToken: jwt({ sub: "tw-1" }) }, responses: me(twitchMe, twitch) },
		"no user": { tokens: access, responses: me(twitchMe, { data: [] }) },
		failure: { tokens: access, responses: me(twitchMe, {}, 401) },
	},
	twitter: {
		"confirmed email": { tokens: access, responses: [{ url: twitterMe("profile_image_url"), body: twitter }, { url: twitterMe("confirmed_email"), body: { data: { id: "2244994945", confirmed_email: "x@example.com" } } }] },
		"no email": { tokens: access, responses: [{ url: twitterMe("profile_image_url"), body: twitter }, { url: twitterMe("confirmed_email"), body: { title: "Forbidden" }, status: 403 }] },
		failure: { tokens: access, responses: me("https://api.x.com/", {}, 429) },
	},
	vercel: {
		user: { tokens: access, responses: me(vercelMe, vercel) },
		username: { tokens: access, responses: me(vercelMe, without(vercel, "name", "email_verified")) },
		"empty name": { tokens: access, responses: me(vercelMe, { ...vercel, name: "" }) },
	},
	vk: {
		user: { tokens: access, responses: me(vkMe, vk) },
		"no email": { tokens: access, responses: me(vkMe, { user: without(vk.user, "email") }) },
		"no access token": { tokens: {} },
	},
	wechat: {
		user: { tokens: { ...access, openid: "open-1" }, responses: me(wechatMe, wechat) },
		"no unionid": { tokens: { ...access, openid: "open-1" }, responses: me(wechatMe, without(wechat, "unionid")) },
		failure: { tokens: { ...access, openid: "open-1" }, responses: me(wechatMe, { errcode: 40003, errmsg: "invalid openid" }) },
		"no openid": { tokens: access },
	},
	zoom: {
		user: { tokens: access, responses: me(zoomMe, zoom) },
		unverified: { tokens: access, responses: me(zoomMe, { ...zoom, verified: 0 }) },
	},
};

// Every provider that asks for the profile also gets a case in which it asks an
// endpoint of the user.
const moved = (url) => {
	if (url === "https://api.github.com/user/emails") return "https://proxy.example/api/user/emails";
	if (url === "https://graph.facebook.com/debug_token") return "https://proxy.example/api/debug_token";
	const [, query] = url.split("?");
	return `https://proxy.example/api/user?tenant=a%20b&flag${query ? `&${query}` : ""}`;
};
for (const cases of Object.values(profiles)) {
	const user = Object.values(cases).find((c) => c.variant === undefined && c.responses?.length && !c.responses[0].status && !c.responses[0].base64);
	if (!user) continue;
	cases["endpoint of the user"] = { ...user, variant: "endpoint", responses: user.responses.map((r) => ({ ...r, url: moved(r.url) })) };
}

const output = { version, providers: {} };
for (const [id, create] of Object.entries(socialProviders)) {
	const entry = { variants: {}, profiles: {} };
	output.providers[id] = entry;
	const options = {};
	for (const [name, value] of Object.entries({ ...variants, ...special[id] })) {
		options[name] = id === "cognito" && name in variants ? { ...value, ...cognito } : { ...value };
		if (id === "tiktok") options[name].clientKey = value.clientId;
		const variant = {};
		entry.variants[name] = variant;
		let provider;
		try {
			provider = create(options[name]);
		} catch (error) {
			variant.error = error.message;
			continue;
		}
		entry.id = provider.id;
		entry.name = provider.name;
		entry.refreshes = Boolean(provider.refreshAccessToken);
		variant.authorization = {};
		for (const [input, data] of Object.entries(inputs)) {
			const { value, error } = await record([], () => provider.createAuthorizationURL(data));
			variant.authorization[input] = error ? { error } : { url: value.href };
		}
		const answer = [{ url: "", body: id === "wechat" ? wechatBody : tokenBody }];
		variant.exchange = await record(answer, () => provider.validateAuthorizationCode(code));
		if (provider.refreshAccessToken) {
			variant.refresh = await record(answer, () => provider.refreshAccessToken("refresh+0"));
		}
		if (name !== "base") {
			// The response is the same for every variant.
			delete variant.exchange.value;
			delete variant.refresh?.value;
		}
		if (provider.idToken) {
			const rules = {};
			for (const name of ["issuer", "audience", "algorithms", "maxTokenAge", "nonceComparison", "allowOpaqueToken"]) {
				if (provider.idToken[name] !== undefined) rules[name] = provider.idToken[name];
			}
			const keys = await record([], () => (provider.idToken.jwks
				? provider.idToken.jwks({ alg: "RS256", kid: "key-1" }, { protected: segment({}), payload: segment({}), signature: "" })
				: provider.idToken.verify("the.id.token", "nonce-1")));
			variant.idToken = { rules, request: keys.requests[0] };
		}
	}
	for (const [name, { variant = "base", fromIDToken, tokens, responses = [] }] of Object.entries(profiles[id] ?? {})) {
		const provider = create(options[variant]);
		const result = await record(responses, () => (fromIDToken
			? provider.getUserInfoFromIdToken(tokens.idToken)
			: provider.getUserInfo({ ...tokens })));
		const profile = { variant, fromIDToken, tokens, responses, requests: result.requests, error: result.error };
		if (result.value) {
			profile.user = result.value.user;
			profile.raw = result.value.data;
			profile.subject = String(provider.accountSubject({ tokens, profile: result.value.data }));
		}
		entry.profiles[name] = profile;
	}
}
// One line per variant and profile keeps the file small and its diffs readable.
const lines = (object, depth) => `{\n${Object.entries(object).map(([name, value]) =>
	`${"\t".repeat(depth)}${JSON.stringify(name)}: ${JSON.stringify(value)}`).join(",\n")}\n${"\t".repeat(depth - 1)}}`;
const providers = Object.entries(output.providers).map(([id, { variants, profiles, ...info }]) =>
	`\t\t${JSON.stringify(id)}: {\n\t\t\t"info": ${JSON.stringify(info)},\n\t\t\t"variants": ${lines(variants, 4)},\n\t\t\t"profiles": ${lines(profiles, 4)}\n\t\t}`);
process.stdout.write(`{\n\t"version": "${version}",\n\t"providers": {\n${providers.join(",\n")}\n\t}\n}\n`);
