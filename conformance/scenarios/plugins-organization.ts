import type { Browser } from "../src/browser.ts";
import { type Context, password, scenario } from "../src/scenario.ts";

for (const config of ["organization", "organization-full", "organization-limits"]) {
	scenario(config, "schema", async (t) => {
		t.observe("structure", await t.db.structure());
	});
}

const org = (browser: Browser) => browser.client.organization;

/** An owner with an organization, and a second user who is a member. */
async function team(t: Context, slug = "acme") {
	const owner = t.browser();
	await t.signUp(owner);
	const organization = t.data(await org(owner).create({ name: "Acme", slug, logo: "https://app.example.com/acme.png", metadata: { plan: "pro", nested: { a: [1] } } }));
	const member = t.browser();
	await t.signUp(member, "bob@example.com", "Bob");
	t.data(await org(owner).inviteMember({ email: "bob@example.com", role: "member", organizationId: organization.id }));
	const { id } = await t.mail("invitation");
	const accepted = t.data(await org(member).acceptInvitation({ invitationId: id }));
	return { owner, member, organization, membership: accepted.member };
}

scenario("organization", "create, read, update, delete", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await org(browser).checkSlug({ slug: "acme" }));
	const created = t.data(await org(browser).create({ name: "Acme", slug: "acme", metadata: { plan: "pro" } }));
	t.check(t.data(await browser.client.getSession()).session.activeOrganizationId === created.id, "active at once");
	t.error(await org(browser).checkSlug({ slug: "acme" }));
	t.error(await org(browser).create({ name: "Other", slug: "acme" }), "ORGANIZATION_ALREADY_EXISTS");
	const second = t.data(await org(browser).create({ name: "Second", slug: "second", keepCurrentActiveOrganization: true }));
	t.check(t.data(await browser.client.getSession()).session.activeOrganizationId === created.id, "the active one is kept");
	t.check(t.data(await org(browser).list()).length === 2, "two");
	t.data(await org(browser).getFullOrganization());
	t.data(await org(browser).getFullOrganization({ query: { organizationSlug: "second" } }));
	await browser.request("/organization/get-organization?organizationSlug=second");
	await browser.request("/organization/get-organization?organizationId=unknown");
	t.data(await org(browser).setActive({ organizationId: second.id }));
	t.data(await org(browser).setActive({ organizationSlug: "acme" }));
	t.data(await org(browser).setActive({ organizationId: null }));
	t.data(await browser.client.getSession());
	await browser.request("/organization/get-full-organization");
	await browser.request("/organization/set-active", { json: { organizationId: "unknown" } });
	await browser.request("/organization/set-active", { json: {} });
	t.data(await org(browser).update({ organizationId: created.id, data: { name: "Acme Inc", slug: "acme-inc", metadata: { plan: "free" }, logo: null } }));
	await browser.request("/organization/update", { json: { organizationId: created.id, data: { slug: "second" } } });
	await browser.request("/organization/update", { json: { organizationId: created.id, data: {} } });
	await browser.request("/organization/update", { json: { organizationId: "unknown", data: { name: "x" } } });
	for (const json of [{}, { name: "x" }, { name: "", slug: "x" }, { name: "x", slug: "" }, { name: "x", slug: "Has Space" }, { name: "x", slug: "y", metadata: "z" }, { name: 1, slug: 2 }]) await browser.request("/organization/create", { json, label: `create ${JSON.stringify(json)}` });
	t.data(await org(browser).delete({ organizationId: created.id }));
	await browser.request("/organization/delete", { json: { organizationId: created.id } });
	t.data(await org(browser).list());
	for (const path of ["/organization/list", "/organization/get-full-organization", "/organization/list-members"]) await t.browser().request(path);
	await t.browser().request("/organization/create", { json: { name: "x", slug: "y" } });
});

scenario("organization", "invitations", async (t) => {
	const { owner, member, organization } = await team(t);
	const guest = t.browser();
	await t.signUp(guest, "carol@example.com", "Carol");
	t.data(await org(owner).inviteMember({ email: "Carol@example.com", role: ["member", "admin"] }));
	const first = await t.mail("invitation");
	t.error(await org(owner).inviteMember({ email: "carol@example.com", role: "member" }), "USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION");
	t.data(await org(owner).inviteMember({ email: "carol@example.com", role: "member", resend: true }));
	t.error(await org(owner).inviteMember({ email: "bob@example.com", role: "member" }), "USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION");
	t.error(await org(member).inviteMember({ email: "dave@example.com", role: "member" }), "YOU_ARE_NOT_ALLOWED_TO_INVITE_USERS_TO_THIS_ORGANIZATION");
	t.data(await org(guest).getInvitation({ query: { id: first.id } }));
	t.error(await org(member).getInvitation({ query: { id: first.id } }));
	t.error(await org(guest).listUserInvitations(), "EMAIL_VERIFICATION_REQUIRED_FOR_INVITATION");
	await t.db.update("user", { emailVerified: true }, { email: "carol@example.com" });
	t.data(await org(guest).listUserInvitations());
	t.data(await org(owner).listInvitations());
	t.error(await org(member).acceptInvitation({ invitationId: first.id }), "YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION");
	t.data(await org(guest).rejectInvitation({ invitationId: first.id }));
	await guest.request("/organization/accept-invitation", { json: { invitationId: first.id }, label: "accept after reject" });
	t.data(await org(owner).inviteMember({ email: "carol@example.com", role: "admin" }));
	const second = await t.mail("invitation", (m) => m.id !== first.id);
	t.data(await org(owner).cancelInvitation({ invitationId: second.id }));
	await guest.request("/organization/accept-invitation", { json: { invitationId: second.id }, label: "accept after cancel" });
	t.data(await org(owner).inviteMember({ email: "carol@example.com", role: "admin" }));
	const third = await t.mail("invitation", (m) => m.id !== first.id);
	await t.advance("49h");
	await guest.request("/organization/accept-invitation", { json: { invitationId: third.id }, label: "accept after expiry" });
	for (const json of [{ email: "x@example.com", role: "king" }, { email: "bad", role: "member" }, { email: "x@example.com" }, { email: "x@example.com", role: "owner" }, { email: "x@example.com", role: "member", organizationId: "unknown" }, { email: "x@example.com", role: "" }, { email: "x@example.com", role: [] }]) {
		await owner.request("/organization/invite-member", { json, label: `invite ${JSON.stringify(json)}` });
	}
	for (const path of ["accept-invitation", "reject-invitation", "cancel-invitation"]) await owner.request(`/organization/${path}`, { json: { invitationId: "unknown" } });
	await owner.request("/organization/get-invitation?id=unknown");
	t.data(await org(owner).listInvitations({ query: { organizationId: organization.id } }));
	await t.browser().request("/organization/list-user-invitations?email=carol@example.com");
	await t.call("listUserInvitations", { query: { email: "carol@example.com" } });
});

scenario("organization", "members and roles", async (t) => {
	const { owner, member, organization, membership } = await team(t);
	const members = t.data(await org(owner).listMembers());
	t.check(members.total === 2, "two members");
	for (const query of [{ limit: 1 }, { limit: 1, offset: 1 }, { sortBy: "role", sortDirection: "desc" }, { filterField: "role", filterValue: "owner" }, { filterField: "role", filterOperator: "ne", filterValue: "owner" }, { organizationSlug: "acme" }, { organizationId: "unknown" }]) {
		await owner.request("/organization/list-members", { query: Object.fromEntries(Object.entries(query).map(([k, v]) => [k, String(v)])), label: `list-members ${JSON.stringify(query)}` });
	}
	t.data(await org(member).setActive({ organizationId: organization.id }));
	t.data(await org(member).getActiveMember());
	t.data(await org(member).getActiveMemberRole());
	await owner.request("/organization/get-active-member-role", { query: { userId: membership.userId } });
	t.error(await org(member).updateMemberRole({ memberId: membership.id, role: "owner" }));
	t.data(await org(owner).updateMemberRole({ memberId: membership.id, role: ["admin", "member"] }));
	t.data(await org(member).getActiveMemberRole());
	const mine = members.members.find((m: any) => m.role === "owner");
	await owner.request("/organization/update-member-role", { json: { memberId: mine.id, role: "member" }, label: "last owner demotes itself" });
	await member.request("/organization/update-member-role", { json: { memberId: mine.id, role: "member" }, label: "admin demotes the owner" });
	await member.request("/organization/update-member-role", { json: { memberId: membership.id, role: "owner" }, label: "admin promotes itself" });
	await member.request("/organization/remove-member", { json: { memberIdOrEmail: mine.id }, label: "admin removes the owner" });
	await owner.request("/organization/update-member-role", { json: { memberId: "unknown", role: "member" } });
	await owner.request("/organization/update-member-role", { json: { memberId: membership.id, role: "king" } });
	for (const permissions of [{ organization: ["delete"] }, { member: ["create"] }, { invitation: ["cancel"], member: ["update"] }, { unknown: ["x"] }, {}]) {
		await member.request("/organization/has-permission", { json: { permissions }, label: `has-permission ${JSON.stringify(permissions)}` });
	}
	await member.request("/organization/has-permission", { json: {} });
	t.data(await org(owner).updateMemberRole({ memberId: membership.id, role: "owner" }));
	t.data(await org(owner).leave({ organizationId: organization.id }));
	await member.request("/organization/leave", { json: { organizationId: organization.id }, label: "last owner leaves" });
	t.data(await org(member).getFullOrganization());
	const added = t.status(await t.call("addMember", { body: { userId: mine.userId, organizationId: organization.id, role: "member" } }), 200);
	t.data(await org(member).removeMember({ memberIdOrEmail: "ada@example.com" }));
	await member.request("/organization/remove-member", { json: { memberIdOrEmail: added.body.id } });
	await t.call("addMember", { body: { userId: "unknown", organizationId: organization.id, role: "member" } });
	t.data(await org(owner).list());
});

scenario("organization-full", "teams", async (t) => {
	const { owner, member, organization, membership } = await team(t);
	const teams = t.data(await org(owner).listTeams());
	t.check(teams.length === 1, "a default team");
	const design = t.data(await org(owner).createTeam({ name: "Design" }));
	t.data(await org(owner).createTeam({ name: "Sales" }));
	t.error(await org(owner).createTeam({ name: "One too many" }));
	t.error(await org(member).createTeam({ name: "Not allowed" }));
	t.data(await org(owner).updateTeam({ teamId: design.id, data: { name: "Product Design" } }));
	t.data(await org(owner).addTeamMember({ teamId: design.id, userId: membership.userId }));
	await owner.request("/organization/add-team-member", { json: { teamId: design.id, userId: membership.userId }, label: "add twice" });
	t.data(await org(member).setActive({ organizationId: organization.id }));
	t.data(await org(member).setActiveTeam({ teamId: design.id }));
	t.data(await member.client.getSession());
	t.data(await org(member).listTeamMembers());
	t.data(await org(member).listUserTeams());
	await member.request("/organization/list-team-members", { query: { teamId: teams[0].id }, label: "members of a foreign team" });
	await member.request("/organization/set-active-team", { json: { teamId: "unknown" } });
	t.data(await org(member).setActiveTeam({ teamId: null }));
	t.data(await org(owner).inviteMember({ email: "carol@example.com", role: "member", teamId: design.id }));
	const carol = t.browser();
	await t.signUp(carol, "carol@example.com", "Carol");
	const invitation = await t.mail("invitation", (m) => m.to === "carol@example.com");
	t.data(await org(carol).acceptInvitation({ invitationId: invitation.id }));
	t.data(await org(carol).listUserTeams());
	const dave = t.browser();
	await t.signUp(dave, "dave@example.com", "Dave");
	await owner.request("/organization/invite-member", { json: { email: "dave@example.com", role: "member", teamId: design.id }, label: "invite to a full team" });
	t.data(await org(owner).removeTeamMember({ teamId: design.id, userId: membership.userId }));
	await owner.request("/organization/remove-team-member", { json: { teamId: design.id, userId: membership.userId }, label: "remove twice" });
	t.data(await org(owner).getFullOrganization());
	t.data(await org(owner).removeTeam({ teamId: design.id }));
	await owner.request("/organization/remove-team", { json: { teamId: "unknown" } });
	for (const rest of t.data(await org(owner).listTeams())) await owner.request("/organization/remove-team", { json: { teamId: rest.id }, label: "remove the rest" });
	t.data(await org(owner).removeMember({ memberIdOrEmail: "carol@example.com" }));
	t.data(await org(owner).delete({ organizationId: organization.id }));
});

scenario("organization-full", "dynamic roles", async (t) => {
	const { owner, member, organization, membership } = await team(t);
	const role = t.data(await org(owner).createRole({ role: "Auditor", permission: { project: ["create"], member: ["create"] } }));
	t.data(await org(owner).listRoles());
	t.data(await org(owner).getRole({ query: { roleName: "auditor" } }));
	await owner.request("/organization/create-role", { json: { role: "auditor", permission: { project: ["create"] } }, label: "same name" });
	await owner.request("/organization/create-role", { json: { role: "admin", permission: { project: ["create"] } }, label: "built-in name" });
	await owner.request("/organization/create-role", { json: { role: "strange", permission: { unknown: ["create"] } }, label: "unknown resource" });
	await owner.request("/organization/create-role", { json: { role: "strange", permission: { project: ["explode"] } }, label: "unknown action" });
	await member.request("/organization/create-role", { json: { role: "mine", permission: { project: ["delete"] }, organizationId: organization.id }, label: "without permission" });
	t.data(await org(owner).updateMemberRole({ memberId: membership.id, role: "auditor" }));
	t.data(await org(member).setActive({ organizationId: organization.id }));
	for (const permissions of [{ project: ["create"] }, { project: ["delete"] }, { member: ["create"] }]) await member.request("/organization/has-permission", { json: { permissions }, label: `has ${JSON.stringify(permissions)}` });
	await owner.request("/organization/delete-role", { json: { roleName: "auditor" }, label: "delete an assigned role" });
	t.data(await org(owner).updateRole({ roleId: role.roleData?.id ?? role.id, data: { permission: { project: ["share"] }, roleName: "reviewer" } }));
	t.data(await org(owner).listRoles());
	await member.request("/organization/has-permission", { json: { permissions: { project: ["share"] } }, label: "after the rename" });
	await owner.request("/organization/create-role", { json: { role: "second", permission: { project: ["create"] } } });
	await owner.request("/organization/create-role", { json: { role: "third", permission: { project: ["create"] } }, label: "too many roles" });
	await owner.request("/organization/delete-role", { json: { roleName: "second" } });
	await owner.request("/organization/delete-role", { json: { roleName: "unknown" } });
	await owner.request("/organization/get-role", { query: { roleName: "unknown" } });
});

scenario("organization-full", "hooks", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.error(await org(browser).create({ name: "Forbidden", slug: "forbidden" }), "RESERVED");
	const created = t.data(await org(browser).create({ name: "Acme", slug: "acme" }));
	t.check(JSON.stringify(created.metadata).includes("hooked"), "the hook adds metadata");
	t.data(await org(browser).update({ data: { name: "Acme 2" } }));
	t.data(await org(browser).inviteMember({ email: "bob@example.com", role: "admin" }));
	const { id } = await t.mail("invitation");
	t.data(await org(browser).cancelInvitation({ invitationId: id }));
});

scenario("organization-limits", "limits and extra columns", async (t) => {
	const mallory = t.browser();
	await t.signUp(mallory, "mallory@example.com", "Mallory");
	t.error(await org(mallory).create({ name: "X", slug: "x", region: "eu" }), "YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_ORGANIZATION");
	const owner = t.browser();
	await t.signUp(owner);
	await owner.request("/organization/create", { json: { name: "Acme", slug: "acme" }, label: "without a required column" });
	const acme = t.data(await org(owner).create({ name: "Acme", slug: "acme", region: "eu" }));
	t.data(await org(owner).create({ name: "Second", slug: "second", region: "us" }));
	t.error(await org(owner).create({ name: "Third", slug: "third", region: "us" }), "YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_ORGANIZATIONS");
	t.data(await org(owner).setActive({ organizationId: acme.id }));
	for (const email of ["bob@example.com", "carol@example.com", "dave@example.com"]) await owner.request("/organization/invite-member", { json: { email, role: "member" }, label: `invite ${email}` });
	t.data(await org(owner).inviteMember({ email: "bob@example.com", role: "admin" }).then((r: any) => ({ data: r.data ?? r.error, error: null })));
	const invitations = (await t.outbox()).filter((m) => m.type === "invitation");
	const accept = async (email: string) => {
		const browser = t.browser();
		await t.signUp(browser, email);
		const { id } = invitations.findLast((m) => m.to === email)!;
		await browser.request("/organization/accept-invitation", { json: { invitationId: id }, label: `${email} accepts unverified` });
		await t.db.update("user", { emailVerified: true }, { email });
		await browser.request("/organization/accept-invitation", { json: { invitationId: id }, label: `${email} accepts` });
	};
	await accept("bob@example.com");
	await accept("carol@example.com");
	await owner.request("/organization/delete", { json: { organizationId: acme.id }, label: "deletion is off" });
	t.data(await org(owner).getFullOrganization());
});

scenario("admin", "schema", async (t) => {
	t.observe("structure", await t.db.structure());
});

async function administrator(t: Context) {
	const admin = t.browser();
	const { user } = await t.signUp(admin, "root@example.com", "Root");
	await t.db.update("user", { role: "admin" }, { id: user.id });
	return { admin, api: admin.client.admin };
}

scenario("admin", "manage users", async (t) => {
	const { admin, api } = await administrator(t);
	const created = t.data(await api.createUser({ email: "Bob@example.com", password, name: "Bob", role: "user", data: { image: "https://app.example.com/b.png" } }));
	t.data(await api.createUser({ email: "carol@example.com", name: "Carol", role: ["admin", "user"] }));
	t.error(await api.createUser({ email: "bob@example.com", password, name: "Bob" }));
	await admin.request("/admin/create-user", { json: { email: "x@example.com", password: "short", name: "X" } });
	await admin.request("/admin/create-user", { json: { email: "y@example.com", password, name: "Y", role: "king" } });
	const bob = t.browser();
	t.data(await bob.client.signIn.email({ email: "bob@example.com", password }));
	for (const query of [{}, { limit: 1, offset: 1, sortBy: "email", sortDirection: "asc" }, { searchValue: "carol", searchField: "name", searchOperator: "contains", sortBy: "name" }, { searchValue: "CAROL", searchField: "name" }, { searchValue: "bob@", searchField: "email", searchOperator: "starts_with" }, { searchValue: ".com", searchOperator: "ends_with", sortBy: "email", sortDirection: "desc" }, { filterField: "role", filterValue: "admin" }, { filterField: "banned", filterValue: "false", filterOperator: "eq", sortBy: "email" }, { limit: "x" }, { limit: 0 }, { sortBy: "nope" }]) {
		await admin.request("/admin/list-users", { query: Object.fromEntries(Object.entries(query).map(([k, v]) => [k, String(v)])), label: `list-users ${JSON.stringify(query)}` });
	}
	const id = created.user.id;
	await admin.request("/admin/get-user", { query: { id } });
	await admin.request("/admin/get-user", { query: { id: "unknown" } });
	t.data(await api.updateUser({ userId: id, data: { name: "Robert" } }));
	await admin.request("/admin/update-user", { json: { userId: id, data: {} } });
	await admin.request("/admin/update-user", { json: { userId: id, data: { role: "king" } } });
	await admin.request("/admin/update-user", { json: { userId: id, data: { email: "root@example.com" } } });
	t.data(await api.setRole({ userId: id, role: ["user", "admin"] }));
	t.data(await api.setRole({ userId: id, role: "user" }));
	await admin.request("/admin/set-role", { json: { userId: id, role: "king" } });
	await admin.request("/admin/set-role", { json: { userId: "unknown", role: "user" } });
	t.data(await api.setUserPassword({ userId: id, newPassword: "a new password" }));
	await admin.request("/admin/set-user-password", { json: { userId: id, newPassword: "short" } });
	await admin.request("/admin/set-user-password", { json: { userId: "", newPassword: "a new password" } });
	t.data(await t.browser().client.signIn.email({ email: "bob@example.com", password: "a new password" }));
	const { sessions } = t.data(await api.listUserSessions({ userId: id }));
	t.check(sessions.length >= 1, "sessions");
	t.data(await api.revokeUserSession({ sessionToken: sessions[0].token }));
	t.data(await api.revokeUserSessions({ userId: id }));
	t.check(t.data(await bob.client.getSession()) === null, "revoked");
	t.data(await api.removeUser({ userId: id }));
	await admin.request("/admin/remove-user", { json: { userId: id } });
	const root = await t.db.row("user", { email: "root@example.com" });
	await admin.request("/admin/remove-user", { json: { userId: root.id }, label: "remove yourself" });
});

scenario("admin", "bans", async (t) => {
	const { admin, api } = await administrator(t);
	const bob = t.browser();
	const { user } = await t.signUp(bob, "bob@example.com", "Bob");
	t.data(await api.banUser({ userId: user.id, banReason: "Rude", banExpiresIn: 3600 }));
	t.check(t.data(await bob.client.getSession()) === null, "sessions are revoked");
	t.error(await bob.client.signIn.email({ email: "bob@example.com", password }), "BANNED_USER", 403);
	await t.advance("61m");
	t.data(await bob.client.signIn.email({ email: "bob@example.com", password }));
	t.data(await api.banUser({ userId: user.id }));
	t.error(await bob.client.signIn.email({ email: "bob@example.com", password }), "BANNED_USER");
	t.world.idp.claims.email = "bob@example.com";
	const { url } = t.data(await bob.client.signIn.social({ provider: "google", callbackURL: "/x", errorCallbackURL: "/failed" }));
	await bob.open(t.world.idp.approve(url));
	t.data(await api.unbanUser({ userId: user.id }));
	t.data(await bob.client.signIn.email({ email: "bob@example.com", password }));
	const root = await t.db.row("user", { email: "root@example.com" });
	await admin.request("/admin/ban-user", { json: { userId: root.id }, label: "ban yourself" });
	await admin.request("/admin/ban-user", { json: { userId: "unknown" } });
	await admin.request("/admin/unban-user", { json: { userId: "unknown" } });
});

scenario("admin", "impersonation", async (t) => {
	const { admin, api } = await administrator(t);
	const { user } = await t.signUp(t.browser(), "bob@example.com", "Bob");
	const other = await t.signUp(t.browser(), "carol@example.com", "Carol");
	await t.db.update("user", { role: "admin" }, { id: other.user.id });
	t.data(await api.impersonateUser({ userId: user.id }));
	const session = t.data(await admin.client.getSession());
	t.check(session.user.email === "bob@example.com" && session.session.impersonatedBy, "is Bob now");
	await admin.request("/admin/list-users", { label: "as Bob" });
	t.data(await admin.client.listSessions());
	t.data(await api.stopImpersonating());
	t.check(t.data(await admin.client.getSession()).user.email === "root@example.com", "is root again");
	await admin.request("/admin/stop-impersonating", { method: "POST", label: "stop twice" });
	await admin.request("/admin/impersonate-user", { json: { userId: other.user.id }, label: "impersonate an admin" });
	await admin.request("/admin/impersonate-user", { json: { userId: "unknown" } });
	t.data(await api.impersonateUser({ userId: user.id }));
	await t.advance("61m");
	await admin.request("/get-session", { label: "after an hour" });
});

scenario("admin", "without permission", async (t) => {
	const bob = t.browser();
	const { user } = await t.signUp(bob, "bob@example.com", "Bob");
	const requests: [string, string, unknown?][] = [["GET", "/admin/list-users"], ["GET", `/admin/get-user?id=${user.id}`], ["POST", "/admin/create-user", { email: "x@example.com", password, name: "X" }], ["POST", "/admin/update-user", { userId: user.id, data: { role: "admin" } }], ["POST", "/admin/set-role", { userId: user.id, role: "admin" }], ["POST", "/admin/ban-user", { userId: user.id }], ["POST", "/admin/unban-user", { userId: user.id }], ["POST", "/admin/impersonate-user", { userId: user.id }], ["POST", "/admin/list-user-sessions", { userId: user.id }], ["POST", "/admin/revoke-user-session", { sessionToken: "x" }], ["POST", "/admin/revoke-user-sessions", { userId: user.id }], ["POST", "/admin/remove-user", { userId: user.id }], ["POST", "/admin/set-user-password", { userId: user.id, newPassword: "a new password" }]];
	for (const [method, path, json] of requests) {
		t.status(await bob.request(path, { method, json }), 403);
		t.status(await t.browser().request(path, { method, json }), 401);
	}
	await bob.request("/update-user", { json: { role: "admin" }, label: "promote yourself" });
	await bob.request("/update-user", { json: { banned: false, banReason: "x" } });
	await bob.request("/sign-up/email", { json: { email: "eve@example.com", password, name: "Eve", role: "admin" } });
	await bob.request("/admin/has-permission", { json: { permissions: { user: ["list"] } } });
	await bob.request("/admin/has-permission", { json: {} });
	await t.call("userHasPermission", { body: { userId: user.id, permissions: { user: ["list"] } } });
	await t.call("userHasPermission", { body: { role: "admin", permissions: { user: ["list"], session: ["revoke"] } } });
	await t.call("userHasPermission", { body: { role: "admin", permissions: { user: ["fly"] } } });
	await t.call("userHasPermission", { body: { permissions: { user: ["list"] } } });
});

scenario("admin-roles", "custom access control", async (t) => {
	const { admin, api } = await administrator(t);
	const support = t.browser();
	const { user } = await t.signUp(support, "bob@example.com", "Bob");
	t.data(await api.setRole({ userId: user.id, role: "support" }));
	t.status(await support.request("/admin/list-users"), 200);
	t.status(await support.request("/admin/list-user-sessions", { json: { userId: user.id } }), 200);
	t.status(await support.request("/admin/ban-user", { json: { userId: user.id } }), 403);
	for (const permissions of [{ report: ["read"] }, { user: ["list", "delete"] }, { nothing: ["x"] }]) {
		await support.request("/admin/has-permission", { json: { permissions } });
		await admin.request("/admin/has-permission", { json: { permissions } });
	}
	t.data(await api.banUser({ userId: user.id }));
	t.data(await api.unbanUser({ userId: user.id }));
	t.data(await api.impersonateUser({ userId: user.id }));
	t.data(await admin.client.getSession());
	await t.advance("11m");
	await admin.request("/get-session");
	await admin.request("/admin/update-user", { json: { userId: user.id, data: { email: "new@example.com" } } });
});
