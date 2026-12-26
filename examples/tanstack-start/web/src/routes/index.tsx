import { createFileRoute, redirect, useRouter } from "@tanstack/react-router";
import { type FormEvent, useState } from "react";
import { authClient } from "../lib/auth-client";
import { getSession } from "../lib/session";

export const Route = createFileRoute("/")({
	beforeLoad: async () => {
		if (await getSession()) throw redirect({ to: "/account" });
	},
	component: SignIn,
});

function SignIn() {
	const router = useRouter();
	const [isNew, setIsNew] = useState(false);
	const [error, setError] = useState<string>();
	const [busy, setBusy] = useState(false);

	async function submit(event: FormEvent<HTMLFormElement>) {
		event.preventDefault();
		const form = new FormData(event.currentTarget);
		const email = String(form.get("email"));
		const password = String(form.get("password"));
		setBusy(true);
		const { error } = isNew
			? await authClient.signUp.email({ name: String(form.get("name")), email, password })
			: await authClient.signIn.email({ email, password });
		setBusy(false);
		if (error) return setError(error.message ?? "Something went wrong");
		await router.navigate({ to: "/account" });
	}

	async function signInWithGitHub() {
		const { error } = await authClient.signIn.social({
			provider: "github",
			// Absolute, since the auth server may have another origin.
			callbackURL: new URL("/account", window.location.origin).href,
		});
		if (error) setError(error.message ?? "Something went wrong");
	}

	return (
		<main>
			<h1>{isNew ? "Create an account" : "Sign in"}</h1>
			<form onSubmit={submit} style={{ display: "grid", gap: "0.75rem" }}>
				{isNew && (
					<label>
						Name <input name="name" autoComplete="name" required />
					</label>
				)}
				<label>
					Email <input name="email" type="email" autoComplete="email" required />
				</label>
				<label>
					Password{" "}
					<input
						name="password"
						type="password"
						autoComplete={isNew ? "new-password" : "current-password"}
						minLength={8}
						required
					/>
				</label>
				{error && <p role="alert">{error}</p>}
				<button type="submit" disabled={busy}>
					{isNew ? "Sign up" : "Sign in"}
				</button>
			</form>
			<p>
				<button type="button" onClick={signInWithGitHub}>
					Continue with GitHub
				</button>{" "}
				<button type="button" onClick={() => setIsNew(!isNew)}>
					{isNew ? "I have an account" : "I am new here"}
				</button>
			</p>
		</main>
	);
}
