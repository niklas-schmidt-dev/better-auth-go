// The TypeScript side of the benchmark: Better Auth as its documentation sets it
// up, in node:http or Bun.serve. WORKERS starts that many processes with
// node:cluster.
import cluster from "node:cluster";
import { createServer } from "node:http";
import { betterAuth } from "better-auth";
import { fromNodeHeaders, toNodeHandler } from "better-auth/node";
import { organization } from "better-auth/plugins";
import pg from "pg";

const { DATABASE_URL, PORT, POOL, SECRET, WORKERS = "1" } = process.env;

if (cluster.isPrimary && WORKERS !== "1") {
	for (let i = 0; i < Number(WORKERS); i++) cluster.fork();
} else {
	const pool = new pg.Pool({ connectionString: DATABASE_URL, max: Number(POOL) });
	const options = (basePath, cookieCache) => ({
		baseURL: "http://localhost:3000",
		basePath,
		secret: SECRET,
		database: pool,
		emailAndPassword: { enabled: true },
		session: { cookieCache: { enabled: cookieCache, maxAge: 3600 } },
		rateLimit: { enabled: false }, // all requests come from one address
		telemetry: { enabled: false },
		plugins: [organization()],
		...(process.env.JOINS ? { experimental: { joins: true } } : {}),
	});
	const auth = betterAuth(options("/api/auth", false));
	const cached = betterAuth(options("/cached/auth", true));
	const hello = async (auth, headers) => {
		const session = await auth.api.getSession({ headers });
		return session ? [200, { hello: session.user.email }] : [401, { message: "Unauthorized" }];
	};

	if (process.versions.bun) {
		const respond = async (auth, request) => {
			const [status, body] = await hello(auth, request.headers);
			return Response.json(body, { status });
		};
		Bun.serve({
			port: Number(PORT),
			hostname: "127.0.0.1",
			fetch(request) {
				const { pathname } = new URL(request.url);
				if (pathname.startsWith("/api/auth/")) return auth.handler(request);
				if (pathname.startsWith("/cached/auth/")) return cached.handler(request);
				if (pathname === "/api/hello") return respond(auth, request);
				if (pathname === "/cached/hello") return respond(cached, request);
				return new Response(null, { status: 404 });
			},
		});
	} else {
		const [handle, handleCached] = [toNodeHandler(auth), toNodeHandler(cached)];
		const respond = async (auth, request, response) => {
			const [status, body] = await hello(auth, fromNodeHeaders(request.headers));
			response.writeHead(status, { "content-type": "application/json" });
			response.end(JSON.stringify(body));
		};
		createServer((request, response) => {
			if (request.url.startsWith("/api/auth/")) return handle(request, response);
			if (request.url.startsWith("/cached/auth/")) return handleCached(request, response);
			if (request.url === "/api/hello") return respond(auth, request, response);
			if (request.url === "/cached/hello") return respond(cached, request, response);
			response.writeHead(404).end();
		}).listen(Number(PORT), "127.0.0.1");
	}
}
