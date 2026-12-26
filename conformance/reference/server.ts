// The TypeScript server behind the test contract described in README.md.
import { setClock, setEgress } from "./environment.ts";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { parseArgs } from "node:util";
import { toNodeHandler } from "better-auth/node";
import { configs, type Environment } from "./configs.ts";
import { openDatabase } from "./database.ts";

const { values: flags } = parseArgs({
	options: {
		list: { type: "boolean" },
		config: { type: "string" },
		port: { type: "string", default: "0" },
		database: { type: "string", default: "" },
		redis: { type: "string", default: "" },
		"base-url": { type: "string", default: "http://localhost:3000" },
		secret: { type: "string", default: "" },
		egress: { type: "string", default: "" },
	},
});

if (flags.list) {
	console.log(JSON.stringify(Object.keys(configs)));
	process.exit(0);
}

const configure = configs[flags.config ?? ""];
if (!configure) {
	console.error(`unknown configuration ${flags.config}`);
	process.exit(2);
}
setEgress(flags.egress!);

let outbox: Record<string, unknown>[] = [];
const env: Environment = {
	baseURL: flags["base-url"]!,
	secret: flags.secret!,
	database: flags.database ? await openDatabase(flags.database) : undefined,
	redis: flags.redis!,
	send: (type, message) => void outbox.push({ ...message, type }),
};

async function build(first: boolean) {
	const auth: any = await configure!(env);
	const context = await auth.$context;
	if (first && env.database) await context.runMigrations();
	return { auth, handle: toNodeHandler(auth) };
}
let app = await build(true);

const readBody = async (request: IncomingMessage) => {
	const chunks: Buffer[] = [];
	for await (const chunk of request) chunks.push(chunk as Buffer);
	return Buffer.concat(chunks).toString();
};
const json = (response: ServerResponse, status: number, value: unknown) => {
	response.writeHead(status, { "content-type": "application/json" });
	response.end(JSON.stringify(value));
};

async function control(path: string, request: IncomingMessage, response: ServerResponse) {
	const body = await readBody(request);
	// Operations that only the server can call take Date objects.
	const input = body ? JSON.parse(body, (key, value) => (key === "expiresAt" && typeof value === "string" ? new Date(value) : value)) : {};
	switch (path) {
		case "/__test/health":
			return json(response, 200, { ok: true });
		case "/__test/outbox":
			return json(response, 200, outbox);
		case "/__test/reset":
			outbox = [];
			setClock(0);
			app = await build(false);
			return json(response, 200, {});
		case "/__test/clock":
			setClock(input.offset);
			return json(response, 200, {});
		case "/__test/call": {
			const endpoint = app.auth.api[input.name];
			if (!endpoint) return json(response, 404, { testError: `no operation ${input.name}` });
			let result: Response;
			try {
				result = await endpoint({ body: input.body, query: input.query, params: input.params, headers: input.headers && new Headers(input.headers), asResponse: true });
			} catch (error) {
				const e = error as { statusCode?: number; body?: unknown; message: string };
				if (!e.statusCode) return json(response, 500, { testError: e.message });
				return json(response, e.statusCode, e.body);
			}
			response.statusCode = result.status;
			for (const [name, value] of result.headers) response.appendHeader(name, value);
			return response.end(await result.text());
		}
	}
	return json(response, 404, { testError: "unknown control path" });
}

const server = createServer((request, response) => {
	const path = request.url!.split("?")[0]!;
	const work = path.startsWith("/__test/") ? control(path, request, response) : app.handle(request, response);
	Promise.resolve(work).catch((error) => {
		console.error(error);
		if (!response.headersSent) response.writeHead(500);
		response.end();
	});
});
server.keepAliveTimeout = 120_000;
server.listen(Number(flags.port), "127.0.0.1", () => {
	console.log(JSON.stringify({ ready: true, port: (server.address() as { port: number }).port }));
});

// The parent holds stdin open: its end means nobody is left to stop us.
process.stdin.on("end", () => process.exit(0)).resume();
process.on("SIGTERM", () => process.exit(0));
