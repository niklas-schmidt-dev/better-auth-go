import type { Browser } from "../src/browser.ts";
import { type Context, interop, scenario } from "../src/scenario.ts";

// Edge cases of the organization plugin beyond those in plugins-organization.ts.

const org = (browser: Browser) => browser.client.organization;

async function owner(t: Context, extra: Record<string, unknown> = {}) {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	const organization = t.data(await org(browser).create({ name: "Acme", slug: "acme", ...extra } as any));
	return { browser, user, organization };
}

async function member(t: Context, organizationId: string, name: string, role: string | string[] = "member", extra: Record<string, unknown> = {}) {
	const browser = t.browser();
	const { user } = await t.signUp(browser, `${name}@example.com`, name);
	const { body: membership } = t.status(await t.call("addMember", { body: { userId: user.id, organizationId, role, ...extra } }), 200);
	await browser.request("/organization/set-active", { json: { organizationId }, label: `${name} starts working` });
	return { browser, user, membership };
}

scenario("organization-columns", "schema", async (t) => {
	t.observe("structure", await t.db.structure());
});

scenario("organization-columns", "additional columns", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	const create = (json: Record<string, unknown>) => browser.request("/organization/create", { json: { name: "Acme", slug: "acme", ...json }, label: `create ${JSON.stringify(json)}` });
	await create({});
	await create({ orgCode: 5, orgSeats: "many", slug: "" });
	await create({ orgCode: null, orgSeats: null });
	const acme = t.status(await create({ orgCode: "a1", orgSeats: 5, orgOrigin: "client", unknown: true }), 200).body;
	await browser.request("/organization/get-full-organization");
	await browser.request("/organization/list");
	for (const data of [{ orgSeats: null }, { orgCode: null }, { orgCode: "a2", orgOrigin: "client", unknown: 1 }, { metadata: {} }]) await browser.request("/organization/update", { json: { data }, label: `update ${JSON.stringify(data)}` });
	for (const extra of [{}, { memberCode: "m" }, { memberCode: "m", memberSeats: 2, memberOrigin: "client" }]) {
		const name = `user${Object.keys(extra).length}`;
		const other = await t.signUp(t.browser(), `${name}@example.com`, name);
		await t.call("addMember", { body: { userId: other.user.id, organizationId: acme.id, role: ["member", "admin"], ...extra } });
	}
	await browser.request("/organization/list-members", { query: { sortBy: "memberSeats", filterField: "memberCode", filterValue: "m" } });
	await browser.request("/organization/get-active-member");
	for (const extra of [{}, { inviteCode: "i", inviteSeats: 1, inviteOrigin: "client" }]) await browser.request("/organization/invite-member", { json: { email: "carol@example.com", role: "member", ...extra }, label: `invite ${JSON.stringify(extra)}` });
	const { id } = await t.mail("invitation");
	const carol = t.browser();
	await t.signUp(carol, "carol@example.com", "Carol");
	await carol.request("/organization/get-invitation", { query: { id } });
	for (const extra of [{}, { teamCode: "t", teamSeats: 3, teamOrigin: "client" }]) await browser.request("/organization/create-team", { json: { name: "Design", ...extra }, label: `create-team ${JSON.stringify(extra)}` });
	const [team] = t.data(await org(browser).listTeams());
	for (const data of [{}, { teamSeats: null }, { teamCode: "u", name: "Product" }, { name: "" }]) await browser.request("/organization/update-team", { json: { teamId: team.id, data }, label: `update-team ${JSON.stringify(data)}` });
	for (const [role, additionalFields] of [["one", undefined], ["two", {}], ["three", { roleCode: "r", roleSeats: 1, roleOrigin: "client", unknown: 1 }]] as const) await browser.request("/organization/create-role", { json: { role, permission: { project: ["create"] }, additionalFields }, label: `create-role ${role}` });
	for (const data of [{ roleSeats: 2 }, { roleCode: null }, { roleCode: 5 }, { roleOrigin: "client" }, {}]) await browser.request("/organization/update-role", { json: { roleName: "three", data }, label: `update-role ${JSON.stringify(data)}` });
	await browser.request("/organization/list-roles");
	t.check(user.id === acme.members[0].userId, "the creator is a member");
	await browser.request("/organization/delete", { json: { organizationId: acme.id } });
});

scenario("organization", "filters, order and pages of members", async (t) => {
	const { browser, organization } = await owner(t);
	for (const name of ["bob", "carol", "dave"]) await member(t, organization.id, name, name === "dave" ? ["admin", "member"] : "member");
	const queries: Record<string, string | string[]>[] = [
		{ filterField: "role", filterOperator: "in", filterValue: ["member", "owner"] },
		{ filterField: "role", filterOperator: "not_in", filterValue: ["member", "owner"] },
		{ filterField: "role", filterOperator: "contains", filterValue: "min" },
		{ filterField: "role", filterOperator: "starts_with", filterValue: "own" },
		{ filterField: "role", filterOperator: "ends_with", filterValue: "member" },
		{ filterField: "createdAt", filterOperator: "gt", filterValue: "2020-01-01T00:00:00.000Z" },
		{ filterField: "createdAt", filterOperator: "lt", filterValue: "2020-01-01T00:00:00.000Z" },
		{ filterField: "role", filterOperator: "like", filterValue: "x" },
		{ filterField: "", filterValue: "owner" },
		{ limit: "0" },
		{ limit: "x", offset: "x" },
		{ limit: "2", offset: "3", sortBy: "createdAt", sortDirection: "asc" },
		{ sortBy: "createdAt", sortDirection: "up" },
	];
	for (const query of queries) {
		const search = new URLSearchParams();
		for (const [name, value] of Object.entries(query)) for (const v of [value].flat()) search.append(name, v);
		await browser.request(`/organization/list-members?${search}`, { label: `list-members ${JSON.stringify(query)}` });
	}
	for (const query of [{ sortBy: "nope" } as Record<string, string>, { filterField: "nope", filterValue: "x" }, { filterField: "createdAt", filterValue: "x" }]) await browser.request("/organization/list-members", { query, label: `impossible ${JSON.stringify(query)}` });
	for (const membersLimit of ["2", "0", "x", "2x"]) await browser.request("/organization/get-full-organization", { query: { membersLimit } });
	await browser.request("/organization/get-active-member-role", { query: { userId: "unknown" } });
	await browser.request("/organization/get-active-member-role", { query: { organizationSlug: "unknown" } });
	await browser.request("/organization/get-active-member-role", { query: { organizationSlug: "acme" } });
});

scenario("organization", "outsiders and lost memberships", async (t) => {
	const { browser, organization } = await owner(t);
	const outsider = t.browser();
	await t.signUp(outsider, "mallory@example.com", "Mallory");
	t.data(await org(outsider).create({ name: "Mine", slug: "mine" }));
	const organizationId = organization.id;
	const requests: [string, string, any?][] = [
		["GET", `/organization/get-organization?organizationId=${organizationId}`], ["GET", "/organization/get-full-organization?organizationSlug=acme"], ["GET", `/organization/list-members?organizationId=${organizationId}`],
		["GET", `/organization/list-invitations?organizationId=${organizationId}`], ["GET", `/organization/get-active-member-role?organizationId=${organizationId}`],
		["POST", "/organization/update", { organizationId, data: { name: "Taken" } }], ["POST", "/organization/delete", { organizationId }], ["POST", "/organization/leave", { organizationId }],
		["POST", "/organization/invite-member", { organizationId, email: "x@example.com", role: "member" }], ["POST", "/organization/remove-member", { organizationId, memberIdOrEmail: "ada@example.com" }],
		["POST", "/organization/update-member-role", { organizationId, memberId: organization.members[0].id, role: "member" }], ["POST", "/organization/has-permission", { organizationId, permissions: { member: ["create"] } }],
	];
	for (const [method, path, json] of requests) {
		await outsider.request(path, { method, json, label: `outsider ${path.replace(/\?.*/, "")}` });
		await t.browser().request(path, { method, json, label: `nobody ${path.replace(/\?.*/, "")}` });
	}
	await outsider.request("/get-session", { label: "the active organization was reset" });
	const bob = await member(t, organizationId, "bob");
	t.data(await org(browser).removeMember({ memberIdOrEmail: "BOB@example.com" }));
	for (const path of ["get-active-member", "get-organization", "get-full-organization", "get-active-member", "list-invitations"]) await bob.browser.request(`/organization/${path}`, { label: `removed member ${path}` });
	const carol = await member(t, organizationId, "carol", "admin");
	t.data(await org(carol.browser).removeMember({ memberIdOrEmail: carol.membership.id }));
	await carol.browser.request("/get-session", { label: "after removing oneself" });
	const dave = await member(t, organizationId, "dave", "admin");
	t.data(await org(dave.browser).leave({ organizationId }));
	await dave.browser.request("/get-session", { label: "after leaving" });
	const foreign = t.data(await org(outsider).getFullOrganization({ query: { organizationSlug: "mine" } })).members[0];
	await browser.request("/organization/remove-member", { json: { memberIdOrEmail: foreign.id }, label: "remove a member of another organization" });
	await browser.request("/organization/update-member-role", { json: { memberId: foreign.id, role: "member" }, label: "update a member of another organization" });
});

scenario("organization", "adding members from the server", async (t) => {
	const { user, organization } = await owner(t);
	const { user: bob } = await t.signUp(t.browser(), "bob@example.com", "Bob");
	for (const body of [{}, { userId: bob.id }, { userId: bob.id, role: "member" }, { userId: 5, role: "member", organizationId: organization.id }, { userId: bob.id, role: "member", organizationId: "unknown" }, { userId: user.id, role: "member", organizationId: organization.id }, { userId: bob.id, role: "member", organizationId: organization.id, teamId: "x" }, { userId: bob.id, role: [], organizationId: organization.id }]) await t.call("addMember", { body });
	await t.call("createOrganization", { body: { name: "Server", slug: "server" } });
	await t.call("createOrganization", { body: { name: "Server", slug: "server", userId: "unknown" } });
	await t.call("createOrganization", { body: { name: "Server", slug: "server", userId: bob.id } });
	await t.call("checkOrganizationSlug", { body: { slug: "server" } });
	await t.call("checkOrganizationSlug", { body: { slug: "free" } });
	for (const name of ["updateOrganization", "getFullOrganization", "listMembers", "hasPermission"]) await t.call(name, { body: { data: {}, permissions: {} } });
	await t.call("listUserInvitations", {});
	const mallory = t.browser();
	await t.signUp(mallory, "mallory@example.com", "Mallory");
	await mallory.request("/organization/add-member", { json: { userId: bob.id, role: "owner", organizationId: organization.id } });
	await mallory.request("/organization/create", { json: { name: "For Bob", slug: "for-bob", userId: bob.id }, label: "create for somebody else" });
	await mallory.request("/update-session", { json: { activeOrganizationId: organization.id } });
	await mallory.request("/get-session");
});

scenario("organization", "roles in lists", async (t) => {
	const { browser, organization } = await owner(t);
	const admin = await member(t, organization.id, "bob", "admin");
	for (const role of ["member, admin", ["admin", " owner "], " , ", "admin,king", ["king", "queen"]]) {
		await admin.browser.request("/organization/invite-member", { json: { email: `${JSON.stringify(role).replace(/\W/g, "")}x@example.com`, role }, label: `invite as ${JSON.stringify(role)}` });
		await admin.browser.request("/organization/update-member-role", { json: { memberId: admin.membership.id, role }, label: `become ${JSON.stringify(role)}` });
	}
	await browser.request("/organization/update-member-role", { json: { memberId: organization.members[0].id, role: ["owner", "admin"] }, label: "owner takes a second role" });
	await browser.request("/organization/update-member-role", { json: { memberId: organization.members[0].id, role: "admin" }, label: "sole owner steps down" });
	await browser.request("/organization/remove-member", { json: { memberIdOrEmail: organization.members[0].id }, label: "sole owner removes itself" });
	t.data(await org(browser).updateMemberRole({ memberId: admin.membership.id, role: "owner" }));
	t.data(await org(browser).updateMemberRole({ memberId: organization.members[0].id, role: "member" }));
	await browser.request("/organization/invite-member", { json: { email: "x@example.com", role: "member" }, label: "as a member now" });
	t.data(await org(admin.browser).inviteMember({ email: "owner@example.com", role: ["admin", "owner"] }));
	const second = await member(t, organization.id, "carol", "admin");
	await second.browser.request("/organization/list-invitations", { label: "an admin does not see invitations for owners" });
	await second.browser.request("/organization/get-full-organization", { label: "nor in the full organization" });
	await second.browser.request("/organization/invite-member", { json: { email: "owner@example.com", role: "member", resend: true }, label: "nor resends them" });
	await browser.request("/organization/get-full-organization", { label: "a member sees no invitations" });
});

scenario("organization-full", "invitations for several teams", async (t) => {
	const { browser, organization } = await owner(t);
	const design = t.data(await org(browser).createTeam({ name: "Design" }));
	const sales = t.data(await org(browser).createTeam({ name: "Sales" }));
	const invite = (teamId: unknown, email = "bob@example.com") => browser.request("/organization/invite-member", { json: { email, role: "member", teamId }, label: `invite to ${Array.isArray(teamId) ? teamId.length : "one"}` });
	await invite([design.id, "unknown"]);
	await invite("a,b");
	await invite([]);
	t.data(await org(browser).cancelInvitation({ invitationId: (await t.mail("invitation")).id }));
	t.status(await invite([design.id, sales.id]), 200);
	t.status(await invite(design.id, "carol@example.com"), 200);
	const first = await t.mail("invitation", (m) => m.to === "bob@example.com");
	const second = await t.mail("invitation", (m) => m.to === "carol@example.com");
	t.data(await org(browser).removeTeam({ teamId: design.id }));
	await browser.request("/organization/list-invitations", { label: "without the removed team" });
	const bob = t.browser();
	await t.signUp(bob, "bob@example.com", "Bob");
	t.data(await org(bob).acceptInvitation({ invitationId: first.id }));
	await bob.request("/get-session");
	await bob.request("/organization/list-user-teams");
	const carol = t.browser();
	await t.signUp(carol, "carol@example.com", "Carol");
	t.data(await org(carol).acceptInvitation({ invitationId: second.id }));
	await carol.request("/get-session");
	await carol.request("/organization/list-user-teams");
	await browser.request("/organization/remove-team", { json: { teamId: sales.id } });
});

scenario("organization-full", "teams of a member", async (t) => {
	const { browser, user, organization } = await owner(t);
	const [general] = t.data(await org(browser).listTeams());
	const bob = await member(t, organization.id, "bob", "member", { teamId: general.id });
	const { user: carol } = await t.signUp(t.browser(), "carol@example.com", "Carol");
	await t.call("addMember", { body: { userId: carol.id, organizationId: organization.id, role: "member", teamId: general.id } });
	await t.call("addMember", { body: { userId: carol.id, organizationId: organization.id, role: "member", teamId: "unknown" } });
	await browser.request("/organization/list-members", { label: "carol did not join" });
	for (const query of [{}, { userId: bob.user.id }, { organizationId: organization.id }, { organizationId: "unknown" }, { userId: "unknown" }]) {
		await browser.request("/organization/list-user-teams", { query: query as any, label: `owner lists ${Object.keys(query)}` });
		await bob.browser.request("/organization/list-user-teams", { query: { ...query, ...("userId" in query && query.userId !== "unknown" ? { userId: user.id } : {}) } as any, label: `member lists ${Object.keys(query)}` });
	}
	await bob.browser.request("/organization/list-team-members", { label: "no active team" });
	await bob.browser.request("/organization/list-team-members", { query: { teamId: "unknown" } });
	await bob.browser.request("/organization/add-team-member", { json: { teamId: general.id, userId: carol.id }, label: "without permission" });
	await bob.browser.request("/organization/remove-team-member", { json: { teamId: general.id, userId: user.id }, label: "without permission" });
	await bob.browser.request("/organization/remove-team", { json: { teamId: general.id }, label: "without permission" });
	await bob.browser.request("/organization/update-team", { json: { teamId: general.id, data: { name: "x" } }, label: "without permission" });
	await browser.request("/organization/add-team-member", { json: { teamId: general.id, userId: carol.id }, label: "add somebody who is no member" });
	await browser.request("/organization/set-active-team", { json: {}, label: "confirm the active team" });
	await browser.request("/organization/remove-team", { json: { teamId: general.id }, label: "remove the active team" });
	await browser.request("/organization/remove-team", { json: { teamId: general.id, organizationId: "unknown" }, label: "team of an unknown organization" });
	for (const path of ["create-team", "remove-team"]) for (const json of [{ name: "x", teamId: "x" }, { name: "x", teamId: "x", organizationId: organization.id }]) await t.browser().request(`/organization/${path}`, { json, label: `nobody ${path} ${Object.keys(json).length}` });
	await t.call("createTeam", { body: { name: "Server", organizationId: organization.id } });
	await t.call("createTeam", { body: { name: "Server" } });
	await t.call("removeTeam", { body: { teamId: general.id, organizationId: organization.id } });
	t.data(await org(browser).removeMember({ memberIdOrEmail: "bob@example.com" }));
	await browser.request("/organization/list-team-members", { query: { teamId: general.id } });
	await browser.request("/organization/set-active", { json: { organizationId: null } });
	await browser.request("/organization/set-active-team", { json: { teamId: general.id }, label: "without an active organization" });
	await browser.request("/organization/list-teams", { label: "without an active organization" });
});

scenario("organization-full", "limits of dynamic roles", async (t) => {
	const { browser, organization } = await owner(t);
	const admin = await member(t, organization.id, "bob", "admin");
	const create = (who: Browser, role: string, permission: unknown) => who.request("/organization/create-role", { json: { role, permission }, label: `create ${role}` });
	await create(admin.browser, "deleter", { project: ["create", "delete", "share", "explode"] });
	for (const role of ["a,b", " ", ",", "", " Owner "]) await create(browser, role, { project: ["create"] });
	t.status(await create(browser, " Editor ", {}), 200);
	t.status(await create(admin.browser, "roles", { ac: ["read"], project: [] }), 200);
	const update = (json: Record<string, unknown>) => admin.browser.request("/organization/update-role", { json, label: `update ${JSON.stringify(json)}` });
	for (const json of [{ roleName: "editor", data: { roleName: "roles" } }, { roleName: "editor", data: { roleName: "x,y" } }, { roleName: "editor", data: { roleName: "Admin" } }, { roleName: "editor", data: { roleName: "" } }, { roleName: "editor", data: { permission: { organization: ["delete"] } } }, { roleName: "editor", data: { permission: { nothing: [] } } }, { roleName: "unknown", data: {} }, { data: {} }, { roleName: "", data: {} }, { roleName: "editor", roleId: "x", data: { permission: { member: ["update"] } } }]) await update(json);
	const carol = await member(t, organization.id, "carol", ["editor", "roles"]);
	for (const permissions of [{ member: ["update"] }, { ac: ["read"] }, { member: ["update"], ac: ["read"] }]) await carol.browser.request("/organization/has-permission", { json: { permissions }, label: `carol ${JSON.stringify(permissions)}` });
	await carol.browser.request("/organization/list-roles");
	await carol.browser.request("/organization/get-role", { query: { roleName: "editor" } });
	await carol.browser.request("/organization/get-role");
	await carol.browser.request("/organization/delete-role", { json: { roleName: "editor" } });
	for (const roleName of ["admin", "editor"]) await browser.request("/organization/delete-role", { json: { roleName }, label: `delete ${roleName}` });
	t.data(await org(browser).updateMemberRole({ memberId: carol.membership.id, role: "roles" }));
	await browser.request("/organization/delete-role", { json: { roleName: "editor" }, label: "delete the free role" });
	await t.call("createOrgRole", { body: { role: "x", permission: {} } });
	await admin.browser.request("/organization/create-role", { json: { role: "x", permission: { project: ["create"] }, organizationId: "unknown" } });
	await browser.request("/organization/invite-member", { json: { email: "dave@example.com", role: ["roles", "editor"] }, label: "invite with a deleted role" });
	await browser.request("/organization/invite-member", { json: { email: "dave@example.com", role: ["roles", "admin"] }, label: "invite with a dynamic role" });
});

interop("organization-full", "seats in teams", async (t) => {
	const a = t.first.browser();
	const { user: ada } = await t.signUp(a);
	const organization = t.data(await org(a).create({ name: "Acme", slug: "acme" }));
	const b = t.second.take(a);
	const people = [];
	for (const [i, name] of ["bob", "carol"].entries()) {
		const { user } = await t.signUp((i ? t.second : t.first).browser(), `${name}@example.com`, name);
		t.status(await (i ? t.second : t.first).call("addMember", { body: { userId: user.id, organizationId: organization.id, role: "member" } }), 200);
		people.push(user);
	}
	const [bob, carol] = people;
	const { id: teamId } = t.data(await org(b).createTeam({ name: "Design" }));
	const first = t.data(await org(a).addTeamMember({ teamId, userId: bob.id }));
	t.check(t.data(await org(b).addTeamMember({ teamId, userId: bob.id })).id === first.id, "both servers know the membership");
	t.data(await org(b).addTeamMember({ teamId, userId: ada.id }));
	t.error(await org(a).addTeamMember({ teamId, userId: carol.id }), "TEAM_MEMBER_LIMIT_REACHED");
	t.error(await org(b).addTeamMember({ teamId, userId: carol.id }), "TEAM_MEMBER_LIMIT_REACHED");
	t.data(await org(b).removeMember({ memberIdOrEmail: "bob@example.com" }));
	t.data(await org(a).addTeamMember({ teamId, userId: carol.id }));
	t.data(await org(b).updateRole({ roleId: t.data(await org(a).createRole({ role: "editor", permission: { project: ["share"], member: ["update"] } })).roleData.id, data: { permission: { project: ["create"] } } }));
	t.data(await org(a).getRole({ query: { roleName: "editor" } }));
	t.data(await org(a).update({ data: { metadata: { from: "first", list: [1, { a: "\u00e9" }] } } }));
	t.data(await org(b).getFullOrganization());
	t.data(await org(b).update({ data: { metadata: { from: "second", list: [1, { a: "\u00e9" }] } } }));
	t.data(await org(a).getFullOrganization());
	t.data(await org(a).removeTeam({ teamId }));
	t.data(await org(b).delete({ organizationId: organization.id }));
});
