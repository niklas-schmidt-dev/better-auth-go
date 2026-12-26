import { openSAML } from "./xml.ts";
import type { Exchange, SetCookie, Trace } from "./trace.ts";

// Two servers never return the same ids, tokens, signatures or times, so
// traces are compared by structure:
//
//   - A random value matches a random value of the same length and alphabet,
//     and from then on the two stand for each other. If one trace repeats a
//     value where the other has a new one, that is a difference. A value does
//     not show its whole alphabet, a device code may consist of digits only, so
//     all values with one name and length are judged together, by how likely
//     they are.
//   - A time matches a time at the same distance from the start of its run.
//   - Containers of such values (URLs, JWTs, signed cookies, base64url JSON,
//     JSON columns) are opened and compared by content.
//
// Everything else has to be equal.

export type Difference = {
	/** The step or table, then the member. */
	where: string;
	reference: unknown;
	candidate: unknown;
	note?: string;
	/** Differences that no client can rely on, such as unspecified row order. */
	soft?: boolean;
};

const ignoredHeaders = new Set(["date", "connection", "keep-alive", "content-length", "transfer-encoding"]);
const durationKey = /^(max-?age|expires_?in|(x-)?retry-?after|try_?again_?in)$/i;
const codeKey = /^(otp|code|user_?code|backup_?codes?|start|totp|pin|nonce|verification_uri_complete)$/i;
const isoDate = /^\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d(:?\d\d)?)?$/;
const httpDate = /^[A-Z][a-z]{2}, \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT$/;
const token = /(?<code>(?<=[?&]user_code=)[A-Z0-9-]+)|(?<date>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))|(?<jwt>eyJ[\w-]+(?:\.[\w-]*){2,4})|(?<base64>[A-Za-z0-9+/]{20,}={1,2})|(?<run>[A-Za-z0-9_-]{8,})|(?<digits>\d{4,})/g;

type Side = { startedAt: number };

/** The Go server notes in the state of a flow which provider it is for, and only
 * accepts it at the callback of that one. The TypeScript server keeps the member. */
function withoutProvider(state: Record<string, unknown>): Record<string, unknown> {
	if (typeof state.callbackURL !== "string" || !isObject(state.serverContext)) return state;
	const { oauthProvider: _, ...rest } = state.serverContext;
	return { ...state, serverContext: Object.keys(rest).length > 0 ? rest : undefined };
}

export function compareTraces(reference: Trace, candidate: Trace): Difference[] {
	return new Comparer(reference, candidate).run();
}

export class Comparer {
	private differences: Difference[] = [];
	/** Random value of one trace to its counterpart, and where it appeared. */
	private forward = new Map<string, { value: string; where: string }>();
	private backward = new Map<string, { value: string; where: string }>();
	/** The random values seen on both sides, by their name and length. */
	private samples = new Map<string, [Sample, Sample]>();
	private readonly a: Trace;
	private readonly b: Trace;
	private readonly tolerance: number;

	constructor(a: Trace, b: Trace) {
		this.a = a;
		this.b = b;
		this.tolerance = 2_500 + Math.max(a.finishedAt - a.startedAt, b.finishedAt - b.startedAt);
	}

	run(): Difference[] {
		const { a, b } = this;
		for (let i = 0; i < Math.max(a.steps.length, b.steps.length); i++) {
			const x = a.steps[i];
			const y = b.steps[i];
			const where = `step ${i + 1} ${(x ?? y)!.label}`;
			if (!x || !y || x.kind !== y.kind || x.label !== y.label) {
				this.add(where, x?.label, y?.label, "the runs diverge here");
				break;
			}
			if (x.kind === "observation" || y.kind === "observation") this.value(where, (x as any).value, (y as any).value);
			else this.exchange(where, x, y);
		}
		if (a.failure !== b.failure) this.add("scenario", a.failure ?? "completed", b.failure ?? "completed", "expectation in the scenario");

		// Requests a server makes may overlap, so their order is not compared.
		const key = (e: Exchange) => `${e.request.method} ${e.request.url.split("?")[0]}`;
		const sorted = (list: Exchange[]) => list.toSorted((x, y) => (key(x) < key(y) ? -1 : key(x) > key(y) ? 1 : 0));
		this.sequence("outgoing", sorted(a.outgoing), sorted(b.outgoing), (where, x, y) => {
			this.value(`${where} ${key(x)}`, key(x), key(y));
			this.string(`${where}.url`, x.request.url, y.request.url, "url");
			this.value(`${where}.headers`, x.request.headers, y.request.headers);
			this.value(`${where}.body`, x.request.body, y.request.body);
		}, key);

		this.list("outbox", a.outbox, b.outbox);
		for (const table of new Set([...Object.keys(a.database), ...Object.keys(b.database)])) {
			const x = a.database[table];
			const y = b.database[table];
			if (!x || !y) this.add(`table ${table}`, x ? "exists" : undefined, y ? "exists" : undefined);
			else this.rows(`table ${table}`, x, y);
		}
		return this.differences;
	}

	private add(where: string, reference: unknown, candidate: unknown, note?: string, soft?: boolean) {
		this.differences.push({ where, reference, candidate, note, soft });
	}

	private exchange(where: string, x: Exchange, y: Exchange) {
		this.value(`${where} request.body`, x.request.body, y.request.body);
		if (x.response.status !== y.response.status) this.add(`${where} status`, x.response.status, y.response.status);
		const headers = (e: Exchange) => Object.fromEntries(Object.entries(e.response.headers).filter(([name]) => !ignoredHeaders.has(name)));
		this.value(`${where} header`, headers(x), headers(y));
		this.cookies(where, x.response.cookies, y.response.cookies);
		this.value(`${where} body`, x.response.body, y.response.body);
	}

	private cookies(where: string, chunkedX: SetCookie[], chunkedY: SetCookie[]) {
		const x = joinChunks(chunkedX);
		const y = joinChunks(chunkedY);
		const names = (list: SetCookie[]) => Map.groupBy(list, (c) => c.name);
		const left = names(x);
		const right = names(y);
		for (const name of new Set([...left.keys(), ...right.keys()])) {
			const p = left.get(name) ?? [];
			const q = right.get(name) ?? [];
			// Multi-session cookies carry a token in their name.
			if (!p.length || !q.length) {
				const twin = p.length ? [...right.keys()].find((n) => !left.has(n) && this.attempt(() => this.string("", name, n, "name"))) : undefined;
				if (twin) {
					this.string(`${where} set-cookie`, name, twin, "name");
					this.cookieList(`${where} set-cookie ${name}`, p, right.get(twin)!);
					right.delete(twin);
					continue;
				}
				if (!p.length && !right.has(name)) continue;
			}
			this.cookieList(`${where} set-cookie ${name}`, p, q);
		}
	}

	private cookieList(where: string, p: SetCookie[], q: SetCookie[]) {
		if (p.length !== q.length) {
			this.add(where, p.length ? p.map(show) : undefined, q.length ? q.map(show) : undefined, "number of Set-Cookie headers");
			return;
		}
		p.forEach((cookie, i) => {
			this.value(`${where} value`, cookie.value, q[i]!.value);
			this.value(`${where} attribute`, cookie.attributes, q[i]!.attributes);
		});
	}

	/** Runs a comparison and keeps its results only if it found nothing. */
	private attempt(compare: () => void): boolean {
		return this.cost(compare, true) === 0;
	}

	/** Returns the state and goes on with a copy of it. */
	private fork() {
		const saved = { differences: this.differences, forward: this.forward, backward: this.backward, samples: this.samples };
		this.forward = new Map(this.forward);
		this.backward = new Map(this.backward);
		this.samples = new Map(this.samples);
		return saved;
	}

	private cost(compare: () => void, keep = false): number {
		const saved = this.fork();
		this.differences = [];
		compare();
		const cost = this.differences.filter((d) => !d.soft).length;
		if (!keep || cost > 0) Object.assign(this, saved);
		else this.differences = [...saved.differences, ...this.differences];
		return cost;
	}

	/** Rows have no order. Each one is paired with the most similar one. */
	private rows(where: string, x: Record<string, unknown>[], y: Record<string, unknown>[]) {
		const rest = [...y];
		const unmatched: Record<string, unknown>[] = [];
		for (const row of x) {
			const exact = rest.findIndex((other) => this.attempt(() => this.value(where, row, other)));
			if (exact >= 0) rest.splice(exact, 1);
			else unmatched.push(row);
		}
		for (const row of unmatched) {
			if (!rest.length) {
				this.add(where, row, undefined, "row is missing");
				continue;
			}
			const costs = rest.map((other) => this.cost(() => this.value(where, row, other)));
			const best = costs.indexOf(Math.min(...costs));
			this.value(where, row, rest.splice(best, 1)[0]);
		}
		for (const row of rest) this.add(where, undefined, row, "extra row");
	}

	private list(where: string, x: unknown[], y: unknown[], key = "") {
		this.sequence(where, x, y, (at, p, q) => this.value(at, p, q, key));
	}

	private sequence<T>(where: string, x: T[], y: T[], compare: (where: string, x: T, y: T) => void, label: (item: T) => unknown = (item) => item) {
		if (x.length !== y.length) {
			this.add(where, x.map(label), y.map(label), `${x.length} and ${y.length} items`);
			return;
		}
		const inOrder = () => x.forEach((item, i) => compare(`${where}[${i}]`, item, y[i]!));
		if (this.attempt(inOrder)) return;
		// The same items in another order are worth a remark only.
		const permutation = this.permute(x, y, compare);
		if (permutation) {
			for (const [i, j] of permutation.entries()) compare(`${where}[${i}]`, x[i]!, y[j]!);
			this.add(where, "order", permutation.join(","), "same items in another order", true);
			return;
		}
		inOrder();
	}

	private permute<T>(x: T[], y: T[], compare: (where: string, x: T, y: T) => void): number[] | undefined {
		if (x.length < 2 || x.length > 50 || typeof x[0] !== "object") return undefined;
		const saved = this.fork();
		const free = new Set(y.keys());
		const result: number[] = [];
		for (const item of x) {
			const match = [...free].find((j) => this.attempt(() => compare("", item, y[j]!)));
			if (match === undefined) break;
			free.delete(match);
			result.push(match);
		}
		Object.assign(this, saved);
		return result.length === x.length ? result : undefined;
	}

	value(where: string, x: unknown, y: unknown, key = ""): void {
		if (x === y) return;
		if (typeof x === "string" && typeof y === "string") return this.string(where, x, y, key);
		if (typeof x === "number" && typeof y === "number") {
			if (this.sameInstant(x, y) || (durationKey.test(key) && this.sameDuration(x, y))) return;
			return this.add(where, x, y);
		}
		if (Array.isArray(x) && Array.isArray(y)) return this.list(where, x, y, key);
		if (isObject(x) && isObject(y)) {
			const [p, q] = [withoutProvider(x), withoutProvider(y)];
			for (const name of new Set([...Object.keys(p), ...Object.keys(q)])) {
				if (p[name] === undefined && q[name] === undefined) continue;
				this.value(`${where}.${name}`, p[name], q[name], name);
			}
			return;
		}
		this.add(where, x, y);
	}

	private string(where: string, x: string, y: string, key: string): void {
		if (x === y) {
			const known = this.forward.get(x);
			if (known && known.value !== y) this.add(where, x, y, `the candidate returned another value at ${known.where}`);
			return;
		}
		if (this.sameDate(x, y)) return;
		if (durationKey.test(key) && /^\d+$/.test(x) && /^\d+$/.test(y) && this.sameDuration(Number(x), Number(y))) return;

		const open = opened(x, key);
		const other = opened(y, key);
		if (open && other && open.kind === other.kind) {
			if (open.path !== undefined) this.text(where, open.path, other.path!, "path", x, y);
			if (open.form !== other.form) this.add(where, x, y, "encoding");
			return this.value(`${where}<${open.kind}>`, open.value, other.value, key);
		}
		this.text(where, x, y, key, x, y);
	}

	/** Compares texts that embed random values. */
	private text(where: string, x: string, y: string, key: string, wholeX: string, wholeY: string) {
		if (x === y) return;
		if (codeKey.test(key) && x.length === y.length) return this.bind(where, x, y, key);
		const p = split(x);
		const q = split(y);
		const literal = (parts: Part[]) => parts.map((part) => (part.kind === "literal" ? part.text : `\0${part.kind}`)).join("");
		if (literal(p) !== literal(q)) return this.add(where, wholeX, wholeY);
		for (const [i, part] of p.entries()) {
			const twin = q[i]!;
			if (part.kind === "literal" || part.text === twin.text) continue;
			if (/^\d+$/.test(part.text) && /^\d+$/.test(twin.text) && this.sameInstant(Number(part.text), Number(twin.text))) continue;
			if (part.kind === "date") {
				if (!this.sameDate(part.text, twin.text)) this.add(where, wholeX, wholeY, "different time");
			} else if (part.kind === "jwt") {
				const [t, u] = [openJWT(part.text), openJWT(twin.text)];
				if (t && u) this.value(`${where}<jwt>`, t, u);
				else this.add(where, wholeX, wholeY);
			} else if (part.kind === "code" && part.text.length === twin.text.length) {
				this.bind(where, part.text, twin.text, "user_code");
			} else if (part.text.length === twin.text.length && (isRandom(part.text) || isRandom(twin.text))) {
				// One of the two is enough: a random string may look like a word.
				this.bind(where, part.text, twin.text, key);
			} else {
				return this.add(where, wholeX, wholeY);
			}
		}
	}

	private bind(where: string, x: string, y: string, key: string) {
		const forward = this.forward.get(x);
		const backward = this.backward.get(y);
		if (!forward && !backward) {
			// Ids of different tables may have different sources.
			if (!this.inAnotherCase(x, y) && !this.sameAlphabet(where.startsWith("table ") ? where : key || where, x, y)) return this.add(where, x, y, "another alphabet");
			this.forward.set(x, { value: y, where });
			this.backward.set(y, { value: x, where });
		} else if (forward?.value !== y && !this.withoutCase(x, y)) {
			this.add(where, x, y, forward ? `the reference repeats the value from ${forward.where}, the candidate does not` : `the candidate repeats the value from ${backward!.where}, the reference does not`);
		}
	}

	/** Whether these are two values that already stand for each other, both in upper
	 * or both in lower case. That says nothing more about their alphabet. */
	private inAnotherCase(x: string, y: string): boolean {
		if (/[a-z]/.test(x) !== /[a-z]/.test(y) && /[A-Z]/.test(x) !== /[A-Z]/.test(y)) return false;
		return this.forward.get(x.toUpperCase())?.value === y.toUpperCase() || this.forward.get(x.toLowerCase())?.value === y.toLowerCase();
	}

	/** Whether one of them has no letters, so that it stays the same where the other
	 * one appears in another case. */
	private withoutCase(x: string, y: string): boolean {
		const same = (a: string | undefined, b: string) => a?.toLowerCase() === b.toLowerCase();
		return (!/[a-z]/i.test(x) && same(this.forward.get(x)?.value, y)) || (!/[a-z]/i.test(y) && same(this.backward.get(y)?.value, x));
	}

	private sameAlphabet(name: string, x: string, y: string): boolean {
		// Nothing generates codes shorter than 8 characters that mix digits and
		// letters, so that one of them is enough.
		if (x.length < 8 && /^\d+$/.test(x) !== /^\d+$/.test(y)) return false;
		// Of another length they come from another source, such as a state that is
		// either an id or encrypted.
		const source = `${x.length} ${name}`;
		const [p, q] = this.samples.get(source) ?? [noSample, noSample];
		const both: [Sample, Sample] = [extend(p, x), extend(q, y)];
		this.samples.set(source, both);
		// A long value counts alone, short ones together with the others.
		return Math.min(likelihood(extend(noSample, x), extend(noSample, y)), likelihood(...both)) > 1e-7;
	}

	private sameDate(x: string, y: string): boolean {
		if (!((isoDate.test(x) && isoDate.test(y)) || (httpDate.test(x) && httpDate.test(y)))) return false;
		return /Z$/.test(x) === /Z$/.test(y) && this.near(Date.parse(x), Date.parse(y));
	}

	/** Remaining times in seconds, or in milliseconds where they are large. One
	 * that has counted down depends on how long the run took, like a time. Two
	 * round numbers are configured lifetimes and have to agree. */
	private sameDuration(x: number, y: number): boolean {
		if (x > 30_000 && x < 3_600_000 && x % 1000 !== 0) return Math.abs(x - y) <= this.tolerance;
		return Math.abs(x - y) <= (x % 10 === 0 && y % 10 === 0 ? 2 : Math.ceil(this.tolerance / 1000));
	}

	private sameInstant(x: number, y: number): boolean {
		const unit = [1, 1000].find((u) => isRecent(x * u, this.a) && isRecent(y * u, this.b));
		return unit !== undefined && this.near(x * unit, y * unit);
	}

	private near(x: number, y: number): boolean {
		return Math.abs(x - this.a.startedAt - (y - this.b.startedAt)) <= this.tolerance;
	}
}

/** Large cookies are cut into name.0, name.1 and so on. Only the joined value
 * can be opened. */
function joinChunks(cookies: SetCookie[]): SetCookie[] {
	const chunk = /^(.+)\.(\d+)$/;
	const out: SetCookie[] = [];
	for (const cookie of cookies) {
		const [, base, index] = cookie.value ? (cookie.name.match(chunk) ?? []) : [];
		const previous = out.at(-1);
		if (base && Number(index) > 0 && previous?.name === `${base} (chunks)`) {
			previous.value += cookie.value;
			previous.attributes[`chunk ${index}`] = `${cookie.value.length} characters${Object.entries(cookie.attributes).filter(([key, value]) => previous.attributes[key] !== value).map(([key, value]) => ` ${key}=${value}`)}`;
		} else if (base && index === "0") out.push({ name: `${base} (chunks)`, value: cookie.value, attributes: { ...cookie.attributes } });
		else out.push(cookie);
	}
	return out;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isRecent = (ms: number, side: Side) => Math.abs(ms - side.startedAt) < 20 * 365 * 86_400_000;
const show = (cookie: SetCookie) => `${cookie.name}=${cookie.value}${Object.entries(cookie.attributes).map(([k, v]) => `; ${k}${v === true ? "" : `=${v}`}`).join("")}`;

type Part = { kind: "literal" | "code" | "date" | "jwt" | "base64" | "run" | "digits"; text: string };

function split(text: string): Part[] {
	if (isCiphertext(text)) return [{ kind: "base64", text }];
	const parts: Part[] = [];
	let at = 0;
	for (const match of text.matchAll(token)) {
		const kind = Object.entries(match.groups!).find(([, value]) => value !== undefined)![0] as Part["kind"];
		if (match.index > at) parts.push({ kind: "literal", text: text.slice(at, match.index) });
		parts.push({ kind, text: match[0] });
		at = match.index + match[0].length;
	}
	if (at < text.length) parts.push({ kind: "literal", text: text.slice(at) });
	return parts;
}

/** Whether all of text is long random base64. Without padding, which a third of
 * all lengths do not need, only the statistics tell it from a path. */
function isCiphertext(text: string): boolean {
	return text.length >= 200 && text.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(text) && caseChanges(text) >= text.length * 0.35;
}

function caseChanges(text: string): number {
	let changes = 0;
	for (let i = 1; i < text.length; i++) if (/[A-Z]/.test(text[i]!) !== /[A-Z]/.test(text[i - 1]!)) changes++;
	return changes;
}

/** Whether text looks generated rather than written. */
export function isRandom(text: string): boolean {
	if (/^\d+$/.test(text)) return true;
	const digits = /\d/.test(text);
	const upper = /[A-Z]/.test(text);
	const lower = /[a-z]/.test(text);
	if (text.length >= 16 && digits && (upper || lower)) return true;
	if (text.length < 16) return digits && upper && lower;
	// Words in camelCase change case about twice per word.
	return upper && lower && caseChanges(text) >= text.length * (text.length < 24 ? 0.35 : 0.25);
}

/** Parts of the usual alphabets, with their size. Hexadecimal is a part of its
 * own, so that it differs from an alphabet with all letters. */
const ranges: [RegExp, number][] = [[/[0-9]/, 10], [/[a-f]/, 6], [/[g-z]/, 20], [/[A-F]/, 6], [/[G-Z]/, 20], [/[^0-9a-zA-Z]/, 2]];

/** How many characters were seen, and from which ranges, as bits. */
type Sample = { length: number; ranges: number };

const noSample: Sample = { length: 0, ranges: 0 };
const extend = (s: Sample, text: string): Sample => ({ length: s.length + text.length, ranges: ranges.reduce((bits, [range], i) => (range.test(text) ? bits | (1 << i) : bits), s.ranges) });
const size = (bits: number) => ranges.reduce((sum, [, count], i) => (bits & (1 << i) ? sum + count : sum), 0);

/** The probability that random text of these lengths leaves out the ranges that
 * only the other side has, if both use one alphabet. */
export function likelihood(x: Sample, y: Sample): number {
	const all = size(x.ranges | y.ranges);
	return (size(x.ranges) / all) ** x.length * (size(y.ranges) / all) ** y.length;
}

type Opened = { kind: string; value: unknown; path?: string; form?: string };

/** Opens a string that contains structure. */
function opened(text: string, key: string): Opened | undefined {
	if (/^SAML(Request|Response)$/.test(key)) {
		const message = openSAML(text);
		if (message) return { kind: "saml", value: message };
	}
	// The time with a signature, which repeats within the same second.
	const nonce = key === "dpop-nonce" && text.match(/^([\w-]{11})\.[\w-]{43}$/);
	if (nonce) return { kind: "nonce", value: Number(Buffer.from(nonce[1]!, "base64url").readBigUInt64BE()) };
	if (key === "oauth_query" && text.includes("=")) return { kind: "query", value: parameters(text) };
	if (/^[[{]/.test(text)) {
		try {
			return { kind: "json", value: JSON.parse(text) };
		} catch {}
	}
	const url = text.match(/^((?:[a-z][a-z0-9+.-]*:\/\/|\/)[^?#\s]*)(?:\?([^#\s]*))?(?:#(\S*))?$/i);
	if (url && (url[2] || url[3])) {
		return { kind: "url", path: url[1]!, value: { ...parameters(url[2]), ...parameters(url[3], "#") } };
	}
	const jwt = /^eyJ[\w-]+(\.[\w-]*){2,4}$/.test(text) && openJWT(text);
	if (jwt) return { kind: "jwt", value: jwt };
	if (/%[0-9A-Fa-f]{2}/.test(text)) {
		try {
			const decoded = decodeURIComponent(text);
			if (decoded !== text) return { kind: "decoded", value: decoded, form: encodeURIComponent(decoded) === text ? "component" : "other" };
		} catch {}
	}
	if (/^(eyJ|W3)[\w-]+$/.test(text)) {
		try {
			const value = JSON.parse(Buffer.from(text, "base64url").toString());
			// The signature follows from the content. It repeats if the content does,
			// for example when a fast server renews a cached session twice within a
			// millisecond.
			if (isObject(value) && typeof value.signature === "string") value.signature = `${value.signature.length} characters`;
			return { kind: "base64url", value };
		} catch {}
	}
	return undefined;
}

function parameters(query = "", prefix = ""): Record<string, unknown> {
	const params: Record<string, unknown> = {};
	for (const [key, value] of new URLSearchParams(query)) params[prefix + key] = prefix + key in params ? [params[prefix + key], value].flat() : value;
	return params;
}

function openJWT(text: string) {
	const parts = text.split(".");
	try {
		const header = JSON.parse(Buffer.from(parts[0]!, "base64url").toString());
		// The payload of an encrypted token is opaque; only its size class shows.
		if (parts.length === 5) return { header, encryptedKeyLength: parts[1]!.length, ivLength: parts[2]!.length, tagLength: parts[4]!.length, size: Math.round(parts[3]!.length / 64) };
		return { header, payload: JSON.parse(Buffer.from(parts[1]!, "base64url").toString()), signatureLength: parts[2]!.length };
	} catch {
		return undefined;
	}
}
