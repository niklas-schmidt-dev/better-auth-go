import { getRequestHeaders, getRequestIP } from "@tanstack/react-start/server";

/** The Go server as this server reaches it, which may be a private address. */
export const backendURL = process.env.BACKEND_URL ?? "http://localhost:8080";

// These describe the connection of the browser and not the one to the backend.
const perConnection = ["host", "connection", "keep-alive", "transfer-encoding", "upgrade", "content-length", "expect"];

/**
 * The headers of the current request, for a request to the Go server on behalf
 * of the browser. The cookie carries the session, and the address of the browser
 * is what rate limits count.
 */
export function forwardedHeaders(): Headers {
	const headers = new Headers(getRequestHeaders() as HeadersInit);
	for (const name of perConnection) headers.delete(name);
	const ip = getRequestIP();
	if (ip) headers.append("x-forwarded-for", ip);
	return headers;
}
