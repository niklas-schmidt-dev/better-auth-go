// Packages from other repositories that are a part of the behavior.
const names = ["better-call", "@better-fetch/fetch", "@better-auth/utils"];

/** Returns the versions of these packages that a release of better-auth requires. */
export async function requiredCompanions(version) {
	const response = await fetch(`https://registry.npmjs.org/better-auth/${version}`, { signal: AbortSignal.timeout(30_000) });
	if (!response.ok) throw new Error(`better-auth ${version}: the registry answers ${response.status}`);
	const { dependencies } = await response.json();
	return Object.fromEntries(names.map((name) => {
		const required = dependencies[name];
		if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$/.test(required ?? "")) throw new Error(`better-auth ${version} requires ${name} ${required}, which is not one version`);
		return [name, required];
	}));
}
