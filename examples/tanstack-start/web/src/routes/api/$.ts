import { createFileRoute } from "@tanstack/react-router";
import { backendURL, forwardedHeaders } from "../../lib/backend";

/**
 * Forwards /api to the Go server, so that the browser only knows one origin.
 * A reverse proxy in front of both servers can do the same.
 */
async function forward({ request }: { request: Request }) {
	const { pathname, search } = new URL(request.url);
	const response = await fetch(new URL(pathname + search, backendURL), {
		method: request.method,
		headers: forwardedHeaders(),
		body: request.method === "GET" || request.method === "HEAD" ? undefined : await request.arrayBuffer(),
		redirect: "manual", // the browser has to follow them
	});
	const headers = new Headers(response.headers);
	// fetch has decoded the body.
	headers.delete("content-encoding");
	headers.delete("content-length");
	return new Response(response.body, { status: response.status, headers });
}

export const Route = createFileRoute("/api/$")({
	server: { handlers: { ANY: forward } },
});
