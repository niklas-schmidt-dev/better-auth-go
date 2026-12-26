// Replaces the process's view of time and of the network. Must be imported
// before anything else.
import dns from "node:dns/promises";
import { syncBuiltinESMExports } from "node:module";
import { isIP } from "node:net";

const RealDate = Date;
let offset = 0;

/** Moves the clock to now + ms. */
export function setClock(ms: number) {
	offset = ms;
}

globalThis.Date = new Proxy(RealDate, {
	construct: (target, args, newTarget) => Reflect.construct(target, args.length ? args : [RealDate.now() + offset], newTarget),
	apply: () => new RealDate(RealDate.now() + offset).toString(),
	get: (target, property) => (property === "now" ? () => RealDate.now() + offset : Reflect.get(target, property)),
});
RealDate.prototype.constructor = globalThis.Date;

let egress = "";
const realFetch = globalThis.fetch;

/** Sends every outgoing request to base + /<scheme>/<host>/<path>. */
export function setEgress(base: string) {
	egress = base;
}

export const egressFetch: typeof fetch = async (input, init) => {
	const request = new Request(input as any, init);
	const url = new URL(request.url);
	if (!egress) throw new TypeError(`fetch failed: no egress for ${url}`);
	const target = `${egress}/${url.protocol.slice(0, -1)}/${url.host}${url.pathname}${url.search}`;
	const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.arrayBuffer();
	const response = await realFetch(target, { method: request.method, headers: request.headers, body, redirect: request.redirect, signal: request.signal });
	// Callers compare response.url with the URL they asked for.
	Object.defineProperty(response, "url", { value: request.url });
	return response;
};
globalThis.fetch = egressFetch;

dns.resolveTxt = async (name: string) => {
	const response = await realFetch(`${egress}/dns/txt/${name}`);
	if (response.status === 404) throw Object.assign(new Error(`queryTxt ENOTFOUND ${name}`), { code: "ENOTFOUND", hostname: name });
	return ((await response.json()) as string[]).map((record) => [record]);
};
// Only what upstream calls: { all: true }.
dns.lookup = (async (name: string) => {
	const response = await realFetch(`${egress}/dns/ip/${name}`);
	if (response.status === 404) throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${name}`), { code: "ENOTFOUND", hostname: name });
	return ((await response.json()) as string[]).map((address) => ({ address, family: isIP(address) }));
}) as any;
syncBuiltinESMExports();
