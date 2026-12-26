import { createFileRoute, redirect, useRouter } from "@tanstack/react-router";
import { authClient } from "../lib/auth-client";
import { getGreeting, getSession } from "../lib/session";

export const Route = createFileRoute("/account")({
	beforeLoad: async () => {
		const session = await getSession();
		if (!session) throw redirect({ to: "/" });
		return { session };
	},
	loader: () => getGreeting(),
	component: Account,
});

function Account() {
	const router = useRouter();
	const { session } = Route.useRouteContext();
	const greeting = Route.useLoaderData();

	async function signOut() {
		await authClient.signOut();
		await router.navigate({ to: "/" });
	}

	return (
		<main>
			<h1>{greeting}</h1>
			<p>
				Signed in as {session.user.email} until {session.session.expiresAt.toISOString().slice(0, 10)}
			</p>
			<button type="button" onClick={signOut}>
				Sign out
			</button>
		</main>
	);
}
