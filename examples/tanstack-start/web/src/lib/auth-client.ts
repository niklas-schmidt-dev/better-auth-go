import { createAuthClient } from "better-auth/react";

/**
 * The client for the browser. Without VITE_AUTH_URL it calls this application,
 * which forwards /api to the Go server. With it, the browser calls the Go server
 * directly.
 */
export const authClient = createAuthClient({
	baseURL: import.meta.env.VITE_AUTH_URL,
});
