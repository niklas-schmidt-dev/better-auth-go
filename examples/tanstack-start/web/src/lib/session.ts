import { createServerFn } from "@tanstack/react-start";
import { setResponseHeader } from "@tanstack/react-start/server";
import { createAuthClient } from "better-auth/client";
import { backendURL, forwardedHeaders } from "./backend";

const auth = createAuthClient({ baseURL: backendURL });

/** The current session, or null. Runs on the server, also when the browser calls it. */
export const getSession = createServerFn({ method: "GET" }).handler(async () => {
	const { data, error } = await auth.getSession({
		fetchOptions: {
			headers: forwardedHeaders(),
			// The Go server extends a session that is in use. The browser has to
			// learn about the new cookie.
			onResponse({ response }) {
				const cookies = response.headers.getSetCookie();
				if (cookies.length > 0) setResponseHeader("set-cookie", cookies);
			},
		},
	});
	if (error) throw new Error(`could not read the session: ${error.status} ${error.message ?? ""}`);
	return data;
});

/** Calls an endpoint of the application that needs a session. */
export const getGreeting = createServerFn({ method: "GET" }).handler(async () => {
	const response = await fetch(new URL("/api/greeting", backendURL), { headers: forwardedHeaders() });
	if (!response.ok) throw new Error(`the backend answered ${response.status}`);
	const { message } = (await response.json()) as { message: string };
	return message;
});
