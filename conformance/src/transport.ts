import { Agent, request as httpRequest } from "node:http";

const agent = new Agent({ keepAlive: true, maxSockets: 64 });

export type RawResponse = { status: number; headers: [string, string][]; body: Buffer };

/** Sends exactly the given request. Unlike fetch it adds no headers, follows no
 * redirects, and does not touch the path. */
export function send(port: number, method: string, path: string, headers: Record<string, string>, body?: Uint8Array | string): Promise<RawResponse> {
	return new Promise((resolve, reject) => {
		const outgoing = httpRequest({ host: "127.0.0.1", port, method, path, headers, agent, setHost: false }, (incoming) => {
			const chunks: Buffer[] = [];
			incoming.on("data", (chunk: Buffer) => chunks.push(chunk));
			incoming.on("error", reject);
			incoming.on("end", () => {
				const list: [string, string][] = [];
				for (let i = 0; i < incoming.rawHeaders.length; i += 2) list.push([incoming.rawHeaders[i]!.toLowerCase(), incoming.rawHeaders[i + 1]!]);
				resolve({ status: incoming.statusCode!, headers: list, body: Buffer.concat(chunks) });
			});
		});
		outgoing.setTimeout(30_000, () => outgoing.destroy(new Error(`${method} ${path}: no response within 30 s`)));
		outgoing.on("error", reject);
		if (body !== undefined && body.length) outgoing.setHeader("content-length", Buffer.byteLength(body));
		outgoing.end(body);
	});
}
