import { apiKeyClient } from "@better-auth/api-key/client";
import { oauthProviderClient } from "@better-auth/oauth-provider/client";
import { ssoClient } from "@better-auth/sso/client";
import { stripeClient } from "@better-auth/stripe/client";
import { createAuthClient } from "better-auth/client";
import * as plugins from "better-auth/client/plugins";
import { isRandom } from "./compare.ts";
import { decodeBody, type Exchange, parseSetCookie } from "./trace.ts";
import { send } from "./transport.ts";

export type RequestInitLike = {
	method?: string;
	/** Headers; null removes a default one. */
	headers?: Record<string, string | null>;
	json?: unknown;
	form?: Record<string, string>;
	body?: string;
	query?: Record<string, string>;
	label?: string;
};

export type Reply = {
	status: number;
	headers: Headers;
	/** Parsed JSON, or the text. */
	body: any;
	text: string;
	location: string | null;
	cookies: ReturnType<typeof parseSetCookie>[];
};

export type BrowserOptions = {
	port: number;
	baseURL: string;
	basePath: string;
	ip: string;
	now: () => number;
	record: (exchange: Exchange) => void;
};

type JarEntry = { value: string; path: string; secure: boolean };

/** One user agent: a cookie jar, the official client on top of it, and raw
 * requests for what the client does not do. Every exchange is recorded. */
export class Browser {
	readonly jar = new Map<string, JarEntry>();
	/** The official client with every client plugin. Untyped on purpose:
	 * scenarios run against configurations chosen at runtime. */
	readonly client: any;
	/** Sent with every request; null removes a default header. */
	headers: Record<string, string | null> = {};
	private readonly options: BrowserOptions;

	constructor(options: BrowserOptions) {
		this.options = options;
		this.client = createAuthClient({
			baseURL: options.baseURL + options.basePath,
			plugins: clientPlugins() as any,
			fetchOptions: { customFetchImpl: this.fetchImpl, retry: 0 } as any,
		});
	}

	get origin() {
		return new URL(this.options.baseURL).origin;
	}

	cookie(name: string): string | undefined {
		return this.jar.get(name)?.value;
	}

	setCookie(name: string, value: string | undefined) {
		if (value === undefined) this.jar.delete(name);
		else this.jar.set(name, { value, path: "/", secure: false });
	}

	/** Headers that let Context.call act for the user of this browser. */
	get session(): Record<string, string> {
		return { cookie: this.cookieHeader("/", true) ?? "" };
	}

	/** A browser with a copy of this one's cookies. */
	clone(options: Partial<BrowserOptions> = {}): Browser {
		const other = new Browser({ ...this.options, ...options });
		for (const [name, entry] of this.jar) other.jar.set(name, { ...entry });
		other.headers = { ...this.headers };
		return other;
	}

	/** Requests an auth endpoint, a path below the origin, or a full URL. */
	async request(target: string, init: RequestInitLike = {}): Promise<Reply> {
		const headers: Record<string, string | null> = { ...init.headers };
		let body = init.body;
		if (init.json !== undefined) {
			body = JSON.stringify(init.json);
			headers["content-type"] ??= "application/json";
		} else if (init.form) {
			body = new URLSearchParams(init.form).toString();
			headers["content-type"] ??= "application/x-www-form-urlencoded";
		}
		const method = init.method ?? (body === undefined ? "GET" : "POST");
		let path = target.startsWith("/") ? this.options.basePath + target : target;
		if (/^https?:/.test(path)) {
			if (!path.startsWith(this.origin)) throw new Error(`${path} is not on the server under test`);
			path = path.slice(this.origin.length) || "/";
		} else if (target.startsWith("//root")) path = target.slice("//root".length);
		if (init.query) path += `${path.includes("?") ? "&" : "?"}${new URLSearchParams(init.query)}`;
		return this.exchange(method, path, headers, body, init.label);
	}

	/** Requests a path that is not below the auth base path. */
	root(path: string, init: RequestInitLike = {}): Promise<Reply> {
		return this.request(this.origin + path, init);
	}

	/** Navigates like a click on a link: GET with document fetch metadata. */
	open(url: string, init: RequestInitLike = {}): Promise<Reply> {
		return this.request(url, { ...init, headers: { "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none", accept: "text/html", origin: null, ...init.headers } });
	}

	private async exchange(method: string, path: string, headers: Record<string, string | null>, body: string | undefined, label?: string): Promise<Reply> {
		const { options } = this;
		const url = new URL(options.baseURL);
		const defaults: Record<string, string | null> = {
			host: url.host,
			"user-agent": "conformance",
			"x-forwarded-for": options.ip,
			"x-forwarded-proto": url.protocol.slice(0, -1),
			"sec-fetch-site": "same-origin",
			"sec-fetch-mode": "cors",
			"sec-fetch-dest": "empty",
			origin: method === "GET" || method === "HEAD" ? null : url.origin,
			// Browsers treat localhost like a secure origin.
			cookie: this.cookieHeader(path, url.protocol === "https:" || url.hostname === "localhost"),
		};
		const merged: Record<string, string> = {};
		for (const [name, value] of Object.entries({ ...defaults, ...this.headers, ...headers })) if (value !== null && value !== undefined) merged[name.toLowerCase()] = value;

		const startedAt = options.now();
		const raw = await send(options.port, method, path, merged, body);
		const responseHeaders = new Headers();
		const cookies = [];
		for (const [name, value] of raw.headers) {
			responseHeaders.append(name, value);
			if (name === "set-cookie") {
				const cookie = parseSetCookie(value);
				cookies.push(cookie);
				this.store(cookie);
			}
		}
		const text = raw.body.toString("utf8");
		const contentType = responseHeaders.get("content-type") ?? "";
		const { cookie: _, host: __, "user-agent": ___, "x-forwarded-for": ____, "x-forwarded-proto": _____, ...interesting } = merged;
		options.record({
			kind: "http",
			// Labels have to be the same in both runs.
			label: label ?? `${method} ${path.split("?")[0]!.split("/").map((part) => (part.length >= 10 && isRandom(part) ? "*" : part)).join("/")}`,
			startedAt,
			request: { method, url: path, headers: interesting, body: body === undefined ? undefined : decodeBody(merged["content-type"] ?? "", body) },
			response: {
				status: raw.status,
				headers: Object.fromEntries([...responseHeaders].filter(([name]) => name !== "set-cookie")),
				cookies,
				body: decodeBody(contentType, text),
			},
		});
		let parsed: any = text;
		if (/\bjson\b/.test(contentType)) {
			try {
				parsed = JSON.parse(text);
			} catch {}
		}
		return { status: raw.status, headers: responseHeaders, body: parsed, text, location: responseHeaders.get("location"), cookies };
	}

	private readonly fetchImpl = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
		const request = new Request(input as any, init);
		const url = new URL(request.url);
		const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.text();
		const headers = Object.fromEntries(request.headers);
		const reply = await this.exchange(request.method, url.pathname + url.search, headers, body);
		const empty = [101, 204, 205, 304].includes(reply.status);
		return new Response(empty ? null : reply.text, { status: reply.status, headers: reply.headers });
	};

	private cookieHeader(path: string, secure: boolean): string | null {
		const pairs = [...this.jar].filter(([, entry]) => (secure || !entry.secure) && path.startsWith(entry.path)).map(([name, entry]) => `${name}=${entry.value}`);
		return pairs.length ? pairs.join("; ") : null;
	}

	private store({ name, value, attributes }: ReturnType<typeof parseSetCookie>) {
		const expired = attributes["max-age"] === "0" || (typeof attributes.expires === "string" && Date.parse(attributes.expires) <= this.options.now());
		if (expired) this.jar.delete(name);
		else this.jar.set(name, { value, path: typeof attributes.path === "string" ? attributes.path : "/", secure: attributes.secure === true });
	}
}

const orgOptions = { teams: { enabled: true }, dynamicAccessControl: { enabled: true } } as any;

function clientPlugins() {
	return [
		plugins.adminClient(),
		plugins.anonymousClient(),
		plugins.deviceAuthorizationClient(),
		plugins.emailOTPClient(),
		plugins.jwtClient(),
		plugins.magicLinkClient(),
		plugins.multiSessionClient(),
		plugins.oneTimeTokenClient(),
		plugins.organizationClient(orgOptions),
		plugins.phoneNumberClient(),
		plugins.siweClient(),
		plugins.twoFactorClient(),
		plugins.usernameClient(),
		apiKeyClient(),
		ssoClient({ domainVerification: { enabled: true } }),
		oauthProviderClient(),
		stripeClient({ subscription: true }),
	];
}
