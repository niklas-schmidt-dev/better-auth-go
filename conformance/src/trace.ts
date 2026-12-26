import { parseXML } from "./xml.ts";

// What one run of a scenario leaves behind. Everything in it is compared.

export type SetCookie = { name: string; value: string; attributes: Record<string, string | true> };

export type Exchange = {
	/** Where the request was sent: the server under test, or its fake internet. */
	kind: "http" | "outgoing";
	label: string;
	startedAt: number;
	request: { method: string; url: string; headers: Record<string, string>; body?: unknown };
	response: { status: number; headers: Record<string, string>; cookies: SetCookie[]; body?: unknown };
};

export type Observation = { kind: "observation"; label: string; startedAt: number; value: unknown };

export type Trace = {
	/** The server clock when the scenario began, in ms. */
	startedAt: number;
	finishedAt: number;
	steps: (Exchange | Observation)[];
	/** Requests the server made, in order. */
	outgoing: Exchange[];
	outbox: unknown[];
	/** Table name to rows. */
	database: Record<string, Record<string, unknown>[]>;
	failure?: string;
};

export function parseSetCookie(header: string): SetCookie {
	const [pair = "", ...rest] = header.split(";");
	const at = pair.indexOf("=");
	const attributes: Record<string, string | true> = {};
	for (const part of rest) {
		const [key = "", ...value] = part.split("=");
		attributes[key.trim().toLowerCase()] = value.length ? value.join("=").trim() : true;
	}
	return { name: pair.slice(0, at).trim(), value: pair.slice(at + 1).trim(), attributes };
}

/** Decodes a body for comparison: JSON as a value, forms as an object, HTML as
 * its visible text and links, everything else as text. */
export function decodeBody(contentType: string, text: string): unknown {
	if (text === "") return undefined;
	const type = contentType.split(";")[0]!.trim().toLowerCase();
	if (type === "application/json" || type.endsWith("+json")) {
		try {
			return JSON.parse(text);
		} catch {
			return text;
		}
	}
	if (type === "application/x-www-form-urlencoded") {
		const form: Record<string, unknown> = {};
		for (const [key, value] of new URLSearchParams(text)) form[key] = key in form ? [form[key], value].flat() : value;
		return form;
	}
	if (type === "text/html") return visibleHTML(text);
	if (/[/+]xml$/.test(type)) return parseXML(text) ?? text;
	return text;
}

function visibleHTML(html: string) {
	const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]!.replace(/\s+/g, " ").trim()).filter(Boolean);
	const attribute = (tag: string, name: string) => tag.match(new RegExp(`\\b${name}=["']?([^"'\\s>]*)`, "i"))?.[1];
	const tags = (name: string) => [...html.matchAll(new RegExp(`<${name}\\b[^>]*>`, "gi"))].map((m) => m[0]);
	const forms = tags("form").map((tag) => ({ action: attribute(tag, "action"), method: attribute(tag, "method")?.toLowerCase() }));
	const fields = Object.fromEntries(tags("input").map((tag) => [attribute(tag, "name") ?? attribute(tag, "type") ?? "input", attribute(tag, "value") ?? null]));
	const links = tags("a").map((tag) => attribute(tag, "href"));
	const text = html
		.replace(/<(script|style|svg)[\s\S]*?<\/\1>/gi, " ")
		.replace(/<!--[\s\S]*?-->/g, " ")
		.replace(/<[^>]+>/g, " ")
		.replace(/\s+/g, " ")
		.trim();
	return { html: { text, forms, fields, links, scripts } };
}
