import { inflateRawSync } from "node:zlib";

export type Element = { element: string; attributes?: Record<string, string>; content?: (Element | string)[] };

/** Parses XML into local names, attributes and text, so that prefixes,
 * attribute order and white space do not count as differences. Returns
 * undefined for anything it does not understand. */
export function parseXML(text: string): Element | undefined {
	const root: Element = { element: "", content: [] };
	const stack = [root];
	const unescape = (s: string) => s.replace(/&(lt|gt|amp|quot|apos|#\d+|#x[0-9a-f]+);/gi, (_, e: string) => ({ lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" })[e] ?? String.fromCodePoint(/^#x/i.test(e) ? Number.parseInt(e.slice(2), 16) : Number(e.slice(1))));
	const local = (name: string) => name.split(":").at(-1)!;
	for (const [, tag, chars] of text.replace(/<\?[\s\S]*?\?>|<!--[\s\S]*?-->/g, "").matchAll(/<([^>]+)>|([^<]+)/g)) {
		const top = stack.at(-1)!;
		if (chars !== undefined) {
			if (chars.trim()) (top.content ??= []).push(unescape(chars.trim()));
			continue;
		}
		if (tag!.startsWith("/")) {
			if (stack.length < 2 || local(tag!.slice(1).trim()) !== top.element) return undefined;
			stack.pop();
			continue;
		}
		const attributes: Record<string, string> = {};
		for (const [, name, a, b] of tag!.matchAll(/([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) if (!/^xmlns(:|$)/.test(name!)) attributes[local(name!)] = unescape(a ?? b ?? "");
		const element: Element = { element: local(tag!.match(/^[\w:.-]+/)?.[0] ?? "") };
		if (Object.keys(attributes).length) element.attributes = attributes;
		(top.content ??= []).push(element);
		if (!tag!.endsWith("/")) stack.push(element);
	}
	const top = root.content![0];
	return stack.length === 1 && root.content!.length === 1 && typeof top === "object" ? top : undefined;
}

/** Opens a SAML message from a form or query parameter. */
export function openSAML(value: string): Element | undefined {
	const bytes = Buffer.from(value, "base64");
	const plain = parseXML(bytes.toString());
	if (plain) return plain;
	try {
		return parseXML(inflateRawSync(bytes).toString());
	} catch {
		return undefined;
	}
}
