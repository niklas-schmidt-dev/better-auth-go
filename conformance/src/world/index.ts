import { createServer, type Server as HTTPServer } from "node:http";
import { decodeBody, type Exchange } from "../trace.ts";
import { send } from "../transport.ts";
import { captcha, pwnedPasswords } from "./services.ts";
import { IdentityProvider } from "./oidc.ts";
import { socialNetworks } from "./social.ts";
import { SAMLIdentityProvider } from "./saml.ts";
import { Stripe } from "./stripe.ts";

export type WorldRequest = { method: string; url: URL; headers: Record<string, string>; text: string; body: any; now: number };
export type WorldResponse = { status?: number; headers?: Record<string, string>; json?: unknown; text?: string; /** Not part of the trace: servers may cache it. */ cacheable?: boolean } | undefined;
export type Handler = (request: WorldRequest) => WorldResponse | Promise<WorldResponse>;

const uninteresting = new Set(["host", "connection", "accept-encoding", "accept-language", "content-length", "transfer-encoding", "sec-fetch-mode", "keep-alive", "traceparent"]);

const publicAddress = "93.184.215.14";
/** A name with a private address, which no server may send requests to. */
export const internalHost = "internal.example.com";

/** The internet as a group of servers sees it. Every request they send ends
 * here as /<scheme>/<host>/<path> and is recorded. Unknown hosts answer 404. */
export class World {
	port = 0;
	requests: Exchange[] = [];
	idp!: IdentityProvider;
	/** A second, unrelated OpenID provider. */
	otherIdp!: IdentityProvider;
	/** One that takes only pushed authorization requests. */
	pushIdp!: IdentityProvider;
	/** One that binds tokens to DPoP keys and also takes pushed requests. */
	boundIdp!: IdentityProvider;
	stripe!: Stripe;
	saml!: SAMLIdentityProvider;
	/** TXT records by name. */
	dns = new Map<string, string[]>();
	/** Addresses of host names. Without an entry, a host that answers requests
	 * has a public address and every other name does not exist. */
	addresses = new Map<string, string[]>();
	private handlers = new Map<string, Handler>();
	private readonly server: HTTPServer;
	now: () => number = Date.now;
	/** The server under test, which a few flows call through its own URL. */
	self: { host: string; port: number } | undefined;

	constructor() {
		this.server = createServer(async (request, response) => {
			const chunks: Buffer[] = [];
			for await (const chunk of request) chunks.push(chunk as Buffer);
			const text = Buffer.concat(chunks).toString();
			const [, scheme, host, ...rest] = request.url!.split("/");
			if (scheme === "dns") {
				const [type, name] = [host, rest.join("/")];
				const records = type === "ip" ? (this.addresses.get(name) ?? (this.handlers.has(name) ? [publicAddress] : undefined)) : this.dns.get(name);
				response.writeHead(records ? 200 : 404, { "content-type": "application/json" });
				return response.end(JSON.stringify(records ?? []));
			}
			if (this.self?.host === host) {
				const raw = await send(this.self!.port, request.method!, `/${rest.join("/")}`, { ...(request.headers as Record<string, string>), host: host! }, text || undefined);
				response.statusCode = raw.status;
				for (const [name, value] of raw.headers) if (!["transfer-encoding", "content-length", "connection"].includes(name)) response.appendHeader(name, value);
				return response.end(raw.body);
			}
			const url = new URL(`${scheme}://${host}/${rest.join("/")}`);
			const headers = Object.fromEntries(Object.entries(request.headers).map(([k, v]) => [k, String(v)]));
			const body = decodeBody(headers["content-type"] ?? "", text);
			const startedAt = this.now();
			let reply: WorldResponse;
			try {
				reply = await this.handlers.get(url.host)?.({ method: request.method!, url, headers, text, body, now: startedAt });
			} catch (error) {
				reply = { status: 500, text: `world: ${(error as Error).stack}` };
			}
			reply ??= { status: 404, json: { error: "not_found", host: url.host } };
			const sent = reply.json !== undefined ? JSON.stringify(reply.json) : (reply.text ?? "");
			const replyHeaders = { "content-type": reply.json !== undefined ? "application/json" : "text/plain", ...reply.headers };
			const path = decodeURIComponent(url.pathname);
			if (!reply.cacheable) {
				this.requests.push({
					kind: "outgoing",
					label: `${request.method} ${url.host}${path}`,
					startedAt,
					// Clients escape different characters in paths.
					request: { method: request.method!, url: `${url.origin}${path}${url.search}`, headers: interesting(headers), body },
					response: { status: reply.status ?? 200, headers: replyHeaders, cookies: [], body: decodeBody(replyHeaders["content-type"], sent) },
				});
			}
			response.writeHead(reply.status ?? 200, replyHeaders);
			response.end(sent);
		});
		this.server.keepAliveTimeout = 120_000;
	}

	get url() {
		return `http://127.0.0.1:${this.port}`;
	}

	async start() {
		await new Promise<void>((done) => this.server.listen(0, "127.0.0.1", done));
		this.port = (this.server.address() as { port: number }).port;
		this.reset(Date.now);
	}

	stop() {
		this.server.close();
		this.server.closeAllConnections();
	}

	on(host: string, handler: Handler) {
		this.handlers.set(host, handler);
	}

	/** Back to the initial state, for the next scenario. */
	reset(now: () => number) {
		this.now = now;
		this.requests = [];
		this.dns.clear();
		this.addresses = new Map([[internalHost, ["10.0.0.7"]]]);
		this.handlers.clear();
		this.idp = new IdentityProvider("idp.example.com", now);
		this.otherIdp = new IdentityProvider("other-idp.example.com", now);
		this.pushIdp = new IdentityProvider("push-idp.example.com", now, { push: "required" });
		this.boundIdp = new IdentityProvider("bound-idp.example.com", now, { push: "offered", bound: true });
		this.stripe = new Stripe(now);
		this.saml = new SAMLIdentityProvider(now);
		for (const idp of [this.idp, this.otherIdp, this.pushIdp, this.boundIdp]) this.on(idp.host, idp.handle);
		this.on("api.stripe.com", this.stripe.handle);
		this.on("api.pwnedpasswords.com", pwnedPasswords);
		for (const [host, handler] of captcha) this.on(host, handler);
		for (const [host, handler] of socialNetworks(this)) this.on(host, handler);
	}
}

function interesting(headers: Record<string, string>) {
	return Object.fromEntries(
		Object.entries(headers).filter(([name, value]) => {
			if (uninteresting.has(name)) return false;
			if (name === "accept") return value !== "*/*";
			// The defaults of the HTTP clients.
			if (name === "user-agent") return !/^(node|undici|Go-http-client|Stripe\/|better-auth-go$)/.test(value);
			// The random key both clients of Stripe send, unlike one from the configuration.
			if (name === "idempotency-key") return !/^(stripe-node-retry|better-auth-go)-/.test(value);
			return !name.startsWith("x-stripe-client");
		}),
	);
}
