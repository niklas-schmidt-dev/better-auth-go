import { type Context, password, scenario } from "../src/scenario.ts";

// Edge cases of the admin plugin beyond those in plugins-organization.ts.

async function administrator(t: Context) {
	const admin = t.browser();
	const { user } = await t.signUp(admin, "root@example.com", "Root");
	await t.db.update("user", { role: "admin" }, { id: user.id });
	return { admin, user, api: admin.client.admin };
}

scenario("admin", "data of created users", async (t) => {
	const { admin } = await administrator(t);
	const bodies: Record<string, unknown>[] = [
		{ role: [] },
		{ role: "" },
		{ role: ["admin", "user"], data: { role: "ignored" } },
		{ data: { role: "editor" } },
		{ data: { role: ["editor", "user"] } },
		{ data: { role: null } },
		{ data: { role: 5 } },
		{ data: { role: ["user", 5] } },
		{ data: { banned: true, banReason: "from the start", banExpires: "2030-01-02T03:04:05.000Z" } },
		{ data: { emailVerified: true, image: null, unknown: "dropped", email: "other@example.com", name: "Other" } },
		{ data: { createdAt: "2020-01-02T03:04:05.000Z" } },
		{ email: "not an address" },
		{ email: "CaseMatters@Example.com" },
		{ password: "x".repeat(129) },
		{ password: "" },
	];
	for (const [i, body] of bodies.entries()) await admin.request("/admin/create-user", { json: { email: `u${i}@example.com`, name: `U${i}`, password, ...body }, label: `create ${JSON.stringify(body).slice(0, 80)}` });
	t.status(await t.call("createUser", { body: { email: "server@example.com", name: "Server", role: ["admin"], data: { banned: true } } }), 200);
	t.status(await t.call("createUser", { body: { email: "server2@example.com", name: "Server" } }), 200);
	await t.call("createUser", { body: { email: "server3@example.com", name: "Server" }, headers: {} });
	await t.browser().client.signIn.email({ email: "u8@example.com", password });
});

scenario("admin", "data of updated users", async (t) => {
	const { admin, user: root } = await administrator(t);
	const bob = t.browser();
	const { user } = await t.signUp(bob, "bob@example.com", "Bob");
	const update = (data: unknown, userId = user.id, label = JSON.stringify(data)) => admin.request("/admin/update-user", { json: { userId, data }, label: `update ${label}` });
	for (const data of [{ password: "x" }, { password: null, name: "x" }, { id: "x" }, { unknown: 1 }, { role: ["editor", "user"] }, { role: null }, { role: [1] }, { email: "BOB2@Example.com" }, { email: "nope" }, { email: null }, { emailVerified: true }, { image: null, name: "Bobby" }, { phoneNumber: "+15550001" }, { createdAt: "2021-01-01T00:00:00.000Z" }]) await update(data);
	t.check(t.data(await bob.client.getSession()) !== null, "still signed in");
	await update({ banned: true, banReason: "x", banExpires: "2090-01-01T00:00:00.000Z" });
	t.check(t.data(await bob.client.getSession()) === null, "a ban ends sessions");
	await update({ banned: false, banExpires: null });
	await update({ banned: true }, root.id, "ban yourself");
	await update({ banned: false }, root.id, "unban yourself");
	await update({ name: "x" }, "unknown", "unknown user");
	await update({ email: "bob2@example.com" }, root.id, "taken address");
});

scenario("admin", "filters", async (t) => {
	const { admin, user: root } = await administrator(t);
	for (const name of ["Ada", "Bob", "Carol", "Dan"]) t.status(await admin.request("/admin/create-user", { json: { email: `${name.toLowerCase()}@example.com`, name, password, role: name === "Dan" ? "admin" : "user", data: { banned: name === "Bob", emailVerified: name === "Ada" } } }), 200);
	const queries: [string, string, string][] = [
		["id", "eq", root.id], ["id", "ne", root.id], ["_id", "ne", root.id], ["role", "eq", "admin"], ["role", "ne", "admin"], ["role", "contains", "dm"], ["banned", "eq", "true"], ["banned", "eq", "false"], ["banned", "eq", "x"], ["banned", "ne", "true"],
		["emailVerified", "eq", "true"], ["name", "starts_with", "C"], ["name", "ends_with", "n"], ["name", "gt", "Carol"], ["name", "lte", "Bob"], ["name", "in", "Bob"], ["name", "not_in", "Bob"], ["nope", "eq", "x"], ["createdAt", "gt", "2000-01-01T00:00:00.000Z"], ["createdAt", "lt", "2000-01-01T00:00:00.000Z"], ["banReason", "eq", ""],
	];
	for (const [filterField, filterOperator, filterValue] of queries) await admin.request("/admin/list-users", { query: { filterField, filterOperator, filterValue, sortBy: "name" }, label: `${filterField} ${filterOperator} ${filterValue === root.id ? "root" : filterValue}` });
	for (const operator of ["in", "not_in", "eq"]) await admin.request(`/admin/list-users?filterField=name&filterOperator=${operator}&filterValue=Bob&filterValue=Dan&sortBy=name`);
	for (const query of ["filterValue=ada%40example.com", "filterValue=", "searchValue=", "searchValue=a&searchField=name&filterField=role&filterValue=user&sortBy=name&sortDirection=desc", "limit=2&sortBy=name", "limit=2&offset=4&sortBy=name", "offset=1&sortBy=name", "limit=1&limit=2", "sortBy=_id&sortDirection=asc&limit=1&filterField=name&filterValue=Dan", "sortDirection=up", "searchOperator=eq", "searchValue=%25&searchField=name", "searchValue=_&searchField=name"]) await admin.request(`/admin/list-users?${query}`);
});

scenario("admin", "impersonation without being remembered", async (t) => {
	const { user } = await administrator(t);
	const { user: bob } = await t.signUp(t.browser(), "bob@example.com", "Bob");
	const admin = t.browser();
	t.data(await admin.client.signIn.email({ email: "root@example.com", password, rememberMe: false }));
	await admin.request("/admin/impersonate-user", { json: { userId: bob.id } });
	t.status(await admin.request("/admin/list-user-sessions", { json: { userId: user.id }, label: "as Bob" }), 403);
	await admin.request("/admin/impersonate-user", { json: { userId: user.id }, label: "impersonate while impersonating" });
	await admin.request("/admin/stop-impersonating", { method: "POST" });
	await admin.request("/get-session");
	await admin.request("/admin/impersonate-user", { json: { userId: user.id }, label: "impersonate yourself" });
	await t.browser().request("/admin/stop-impersonating", { method: "POST", label: "without a session" });
	await t.call("stopImpersonating");
});
