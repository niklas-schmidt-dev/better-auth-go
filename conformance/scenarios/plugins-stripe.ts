import type { Browser } from "../src/browser.ts";
import { type Context, interop, scenario } from "../src/scenario.ts";

// The basic flows are in enterprise-directory.ts.

type Item = Record<string, any>;

const machine = { origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null };
const pages = { successUrl: "/success?a=1&b=2", cancelUrl: "/pricing", returnUrl: "/billing" };

const upgrade = (browser: Browser, json: Item, label?: string) => browser.request("/subscription/upgrade", { json: { ...pages, ...json }, label: label ?? `upgrade to ${json.plan}` });

function send(t: Context, type: string, object: Item, label = type) {
	const { body, headers } = t.world.stripe.event(type, object);
	return t.browser().request("/stripe/webhook", { method: "POST", body, headers: { ...machine, ...headers }, label: `webhook ${label}` });
}

const lastSession = (t: Context): Item => [...t.world.stripe.sessions.values()].at(-1)!;

/** Goes through the payment page and returns the subscription at Stripe. */
async function subscribe(t: Context, browser: Browser, json: Item): Promise<Item> {
	t.status(await upgrade(browser, json), 200);
	const session = lastSession(t);
	const subscription = t.world.stripe.pay(session.id);
	t.status(await send(t, "checkout.session.completed", session), 200);
	return subscription;
}

/** Answers some requests to Stripe in place of the fake. */
function answer(t: Context, answers: Record<string, () => { status?: number; json: unknown } | undefined>) {
	t.world.on("api.stripe.com", (request) => answers[`${request.method} ${request.url.pathname.replace("/v1/", "")}`]?.() ?? t.world.stripe.handle(request));
}
const refusal = (message: string, code?: string, status = 400) => () => ({ status, json: { error: { type: "invalid_request_error", message, ...(code ? { code } : {}) } } });

const dashboard = (t: Context, customer: string, change: Item = {}): Item => {
	const start = Math.floor(t.now() / 1000);
	const price = (id: string) => ({ id, object: "price", lookup_key: null, recurring: { interval: "month", usage_type: "licensed" } });
	const { items = [["price_starter", 2]], ...rest } = change;
	return {
		id: "sub_dashboard", object: "subscription", customer, status: "active", cancel_at_period_end: false, cancel_at: null, canceled_at: null, ended_at: null, trial_start: null, trial_end: null, schedule: null, metadata: {},
		items: { object: "list", data: items.map(([id, quantity]: [string, number], i: number) => ({ id: `si_${i}`, quantity, price: price(id), current_period_start: start, current_period_end: start + 30 * 86_400 })) },
		...rest,
	};
};

for (const config of ["stripe-options", "stripe-verified"]) {
	scenario(config, "schema", async (t) => {
		t.observe("structure", await t.db.structure());
	});
}

scenario("stripe-options", "plans with several prices", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const subscription = await subscribe(t, browser, { plan: "basic", metadata: { note: "a b", n: 5, on: true, userId: "ignored" } });
	await browser.request("/subscription/list");
	await upgrade(browser, { plan: "basic" }, "the same plan");
	await upgrade(browser, { plan: "Basic" }, "the same plan in capitals");
	await upgrade(browser, { plan: "plus", seats: 2 });
	await browser.request("/subscription/list", { label: "with other items" });
	await upgrade(browser, { plan: "plus", annual: true, seats: 2 }, "by the year");
	await upgrade(browser, { plan: "basic", scheduleAtPeriodEnd: true }, "back at the end of the period");
	await browser.request("/subscription/list", { label: "with a schedule" });
	await upgrade(browser, { plan: "usage", scheduleAtPeriodEnd: true, disableRedirect: true }, "by usage instead");
	await browser.request("/subscription/restore", { json: {} });
	await browser.request("/subscription/restore", { json: {}, label: "nothing left to restore" });
	await browser.request("/subscription/list", { label: "without a schedule" });
	await upgrade(browser, { plan: "usage", subscriptionId: subscription.id }, "by id");
	await upgrade(browser, { plan: "usage", subscriptionId: "sub_unknown" }, "by unknown id");
	await upgrade(browser, { plan: "free" });
});

scenario("stripe-options", "one trial", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const subscription = await subscribe(t, browser, { plan: "trial" });
	Object.assign(subscription, { status: "active" });
	await send(t, "customer.subscription.updated", subscription, "end of the trial");
	Object.assign(subscription, { status: "canceled", ended_at: Math.floor(t.now() / 1000), canceled_at: Math.floor(t.now() / 1000) });
	await send(t, "customer.subscription.deleted", subscription);
	await upgrade(browser, { plan: "trial" }, "again");
	const other = t.browser();
	await t.signUp(other, "bob@example.com");
	const second = await subscribe(t, other, { plan: "trial" });
	await send(t, "customer.subscription.updated", { ...second, status: "incomplete_expired" }, "expired trial");
	await other.request("/subscription/list");
});

scenario("stripe-options", "references", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	await upgrade(browser, { plan: "basic", referenceId: "workspace" }, "for a workspace");
	const session = lastSession(t);
	t.world.stripe.pay(session.id);
	await send(t, "checkout.session.completed", session);
	await upgrade(browser, { plan: "usage" }, "for the user");
	await upgrade(browser, { plan: "basic", referenceId: user.id }, "for the user by id");
	await upgrade(browser, { plan: "basic", referenceId: "forbidden" }, "for somebody else");
	await upgrade(browser, { plan: "team", customerType: "organization" }, "without an organization");
	await upgrade(browser, { plan: "team", customerType: "organization", referenceId: "unknown" }, "for an unknown organization");
	for (const referenceId of ["workspace", "forbidden", "unknown"]) {
		await browser.request("/subscription/list", { query: { referenceId }, label: `list ${referenceId}` });
		await browser.request("/subscription/billing-portal", { json: { referenceId, locale: "de", returnUrl: "account" }, label: `portal ${referenceId}` });
		await browser.request(`/subscription/cancel?referenceId=${referenceId}`, { json: { returnUrl: "/" }, label: `cancel ${referenceId}` });
	}
	await browser.request("/subscription/list", { query: { customerType: "organization" }, label: "list without an organization" });
	await browser.request("/subscription/list");
});

scenario("stripe-options", "success page", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.status(await upgrade(browser, { plan: "basic" }), 200);
	const session = lastSession(t);
	const success = (callbackURL: string, id: string, label: string, by = browser) => by.open(`/subscription/success?${new URLSearchParams({ callbackURL, checkoutSessionId: id })}`, { label });
	await success("/done?id={CHECKOUT_SESSION_ID}", session.id, "before the payment");
	Object.assign(session, { subscription: null, payment_status: "unpaid" });
	await success("/done", session.id, "unpaid");
	const subscription = t.world.stripe.pay(session.id);
	await success("/done?id={CHECKOUT_SESSION_ID}", session.id, "signed out", t.browser());
	await success("/done?id={CHECKOUT_SESSION_ID}", session.id, "paid");
	t.check((await browser.request("/subscription/list")).body.length === 1, "active without a webhook");
	Object.assign(subscription, { status: "past_due" });
	await success("/done", session.id, "again");
	await success("/done", "cs_unknown", "unknown page");
	await success("http://{CHECKOUT_SESSION_ID}@localhost:3000/", "evil.example.net/", "id that changes the origin");
	await browser.open("/subscription/success", { label: "without parameters" });
	await browser.open("/subscription/success?callbackURL=/a&callbackURL=/b", { label: "with two targets" });
});

scenario("stripe-options", "subscriptions from the dashboard", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const customer = [...t.world.stripe.customers.keys()][0]!;
	const subscription = dashboard(t, customer, { items: [["price_basic", 3]] });
	await send(t, "customer.subscription.created", dashboard(t, "cus_unknown"), "unknown customer");
	await send(t, "customer.subscription.created", dashboard(t, customer), "unknown price");
	await send(t, "customer.subscription.created", subscription);
	await send(t, "customer.subscription.created", subscription, "again");
	await browser.request("/subscription/list");
	const now = Math.floor(t.now() / 1000);
	for (const [label, change] of Object.entries<Item>({
		"another plan": { items: [["price_x", 1], ["price_plus", 4]] },
		"unknown prices": { items: [["price_x", 1], ["price_y", 4]] },
		"one unknown price": { items: [["price_x", 6]] },
		"past due": { status: "past_due", items: [["price_basic", 3]] },
		"to be canceled": { cancel_at: now + 86_400, canceled_at: now, items: [["price_basic", 3]], cancellation_details: { reason: "cancellation_requested", comment: null, feedback: "too_expensive" } },
		"still to be canceled": { cancel_at_period_end: true, canceled_at: now, items: [["price_basic", 3]] },
		"restored with a schedule": { schedule: "sub_sched_1", items: [["price_basic", 3]] },
	})) {
		await send(t, "customer.subscription.updated", dashboard(t, customer, change), label);
		await browser.request("/subscription/list", { label: `list ${label}` });
	}
	await send(t, "customer.subscription.updated", dashboard(t, "cus_unknown", { id: "sub_unknown" }), "update for an unknown customer");
	await send(t, "customer.subscription.deleted", dashboard(t, customer, { id: "sub_unknown" }), "unknown subscription");
	await send(t, "customer.subscription.deleted", dashboard(t, customer, { status: "canceled", ended_at: now, canceled_at: now, trial_start: now - 1000, trial_end: now }));
	await send(t, "invoice.paid", { id: "in_1", object: "invoice" });
	await send(t, "checkout.session.completed", { id: "cs_x", object: "checkout.session", mode: "payment", subscription: null }, "a single payment");
	await send(t, "checkout.session.completed", { id: "cs_y", object: "checkout.session", mode: "subscription", subscription: "sub_unknown", metadata: {} }, "a foreign page");
});

scenario("stripe-options", "refusals", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const subscription = await subscribe(t, browser, { plan: "basic" });
	const cancel = (label: string) => browser.request("/subscription/cancel", { json: { returnUrl: "/account", disableRedirect: true }, label });
	answer(t, { "POST billing_portal/sessions": refusal("No configuration provided") });
	await cancel("cancel without a portal");
	await browser.request("/subscription/billing-portal", { json: {} });
	Object.assign(subscription, { cancel_at: Math.floor(t.now() / 1000) + 86_400, canceled_at: Math.floor(t.now() / 1000) });
	answer(t, { "POST billing_portal/sessions": refusal("This subscription is already set to be canceled", "subscription_canceled") });
	await cancel("cancel again");
	await browser.request("/subscription/list");
	answer(t, { [`POST subscriptions/${subscription.id}`]: refusal("Your card was declined.", "card_declined", 402), "POST subscription_schedules": refusal("No schedule") });
	await browser.request("/subscription/restore", { json: {}, label: "refused restore" });
	await upgrade(browser, { plan: "plus" }, "refused change");
	await upgrade(browser, { plan: "plus", scheduleAtPeriodEnd: true }, "refused schedule");
	answer(t, { [`GET subscriptions/${subscription.id}`]: refusal("No permission", undefined, 403) });
	await cancel("cancel without permission");
	answer(t, {});
	await browser.request("/subscription/restore", { json: {} });
	answer(t, { [`GET subscriptions/${subscription.id}`]: refusal("No such subscription", "resource_missing", 404) });
	await cancel("cancel what is gone");
	await browser.request("/subscription/list", { label: "without subscriptions" });
	answer(t, { "POST checkout/sessions": refusal("Invalid price", "parameter_invalid"), "GET prices/price_basic": refusal("No such price", "resource_missing", 404) });
	await upgrade(browser, { plan: "basic", metadata: { deep: { list: [1, "x", null], n: 1.5, big: 1e21 }, empty: "", none: null, constructor: "x" } }, "refused payment page");
	answer(t, { "GET subscriptions": refusal("down", undefined, 500) });
	await upgrade(browser, { plan: "basic" }, "without a list");
});

scenario("stripe-options", "customers that already exist", async (t) => {
	const search = { "GET customers/search": refusal("search feature unavailable for merchant") };
	const known = (id: string, email: string, metadata: Item) => t.world.stripe.customers.set(id, { id, object: "customer", email, name: null, metadata });
	const verify = (user: string) => t.db.update("user", { emailVerified: true, stripe_customer: null }, { id: user });
	known("cus_org", "ada@example.com", { customerType: "organization", organizationId: "x" });
	known("cus_free", "ada@example.com", {});
	const ada = t.browser();
	const { user } = await t.signUp(ada); // not verified
	await verify(user.id);
	const fresh = t.browser();
	t.data(await fresh.client.signIn.email({ email: "ada@example.com", password: "password1234" }));
	await upgrade(fresh, { plan: "usage" }, "take over");
	await verify(user.id);
	answer(t, search);
	await upgrade(fresh, { plan: "usage" }, "take over from the list");

	known("cus_other", "bob@example.com", { customerType: "user", userId: "somebody" });
	const bob = t.browser();
	const { user: other } = await t.signUp(bob, "bob@example.com");
	await verify(other.id);
	await upgrade(bob, { plan: "usage" }, "the customer of somebody else");
	t.data(await fresh.client.updateUser({ name: "Ada" }));
});

scenario("stripe-options", "subscription with a shared customer", async (t) => {
	const browsers = [];
	for (const email of ["ada@example.com", "bob@example.com"]) {
		const browser = t.browser();
		browsers.push({ browser, id: (await t.signUp(browser, email)).user.id });
	}
	await t.db.update("user", { stripe_customer: "cus_shared" }, { email: "ada@example.com" });
	await t.db.update("user", { stripe_customer: "cus_shared" }, { email: "bob@example.com" });
	const create = (label: string, id: string) => send(t, "customer.subscription.created", dashboard(t, "cus_shared", { id, items: [["price_basic", 1]] }), label);
	const owner = (metadata: Item) => t.world.stripe.customers.set("cus_shared", { id: "cus_shared", object: "customer", metadata });
	owner({});
	await create("without an owner", "sub_a");
	owner({ customerType: "user", userId: "somebody" });
	await create("with another owner", "sub_b");
	owner({ customerType: "user", userId: browsers[1]!.id });
	await create("with an owner", "sub_c");
	await browsers[1]!.browser.request("/subscription/list");
});

scenario("stripe-options", "seats of an organization", async (t) => {
	const owner = t.browser();
	await t.signUp(owner);
	const organization = t.data(await owner.client.organization.create({ name: "Acme", slug: "acme" }));
	const billing = { customerType: "organization" };
	const add = async (name: string) => {
		const { user } = await t.signUp(t.browser(), `${name}@example.com`, name);
		await t.call("addMember", { body: { userId: user.id, organizationId: organization.id, role: "member" } });
	};
	await add("bob");
	const subscription = await subscribe(t, owner, { plan: "team", seats: 9, ...billing, metadata: { organizationId: "ignored", slug: "client" } });
	await add("carol");
	await upgrade(owner, { plan: "team", ...billing }, "the same plan");
	await upgrade(owner, { plan: "large", ...billing, scheduleAtPeriodEnd: true }, "other seats at the end of the period");
	await upgrade(owner, { plan: "large", ...billing }, "other seats");
	await upgrade(owner, { plan: "seats", ...billing }, "only seats");
	t.data(await owner.client.organization.removeMember({ memberIdOrEmail: "bob@example.com", organizationId: organization.id }));
	await owner.request("/subscription/list", { query: billing });
	await owner.request("/subscription/billing-portal", { json: { ...billing, returnUrl: "myapp://billing" } });
	await owner.request("/subscription/cancel", { json: { ...billing, returnUrl: "https://app.example.com/account" } });
	Object.assign(subscription, { cancel_at_period_end: true });
	await send(t, "customer.subscription.updated", subscription);
	await owner.request("/subscription/restore", { json: billing });
	await owner.request("/organization/delete", { json: { organizationId: organization.id }, label: "delete with a subscription" });
	Object.assign(subscription, { status: "canceled" });
	await send(t, "customer.subscription.deleted", subscription);
	await add("dave");
	await owner.request("/organization/delete", { json: { organizationId: organization.id }, label: "delete without one" });
});

scenario("stripe-options", "only seats", async (t) => {
	const owner = t.browser();
	await t.signUp(owner);
	t.data(await owner.client.organization.create({ name: "Acme", slug: "acme" }));
	await subscribe(t, owner, { plan: "seats", customerType: "organization" });
	await owner.request("/subscription/list", { query: { customerType: "organization" } });
	await upgrade(owner, { plan: "team", customerType: "organization", scheduleAtPeriodEnd: true });
	await upgrade(owner, { plan: "team", seats: 3 }, "for the user");
});

scenario("stripe-verified", "unverified users and a missing secret", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	await upgrade(browser, { plan: "starter" });
	await upgrade(browser, { plan: "starter", referenceId: "workspace" }, "for a workspace");
	await upgrade(browser, { plan: "starter", customerType: "organization" }, "for an organization");
	await browser.request("/subscription/billing-portal", { json: {} });
	await t.db.update("user", { emailVerified: true }, { id: user.id });
	await upgrade(browser, { plan: "starter", locale: "en" }, "verified");
	await upgrade(browser, { plan: "starter", locale: "" }, "with an empty locale");
	await send(t, "customer.subscription.updated", dashboard(t, "cus_1"));
	await t.browser().request("/stripe/webhook", { method: "POST", headers: machine, label: "webhook without a body" });
});

interop("stripe-options", "a subscription moves between the servers", async (t) => {
	const begin = t.first.browser();
	await t.signUp(begin);
	t.status(await upgrade(begin, { plan: "trial" }), 200);
	const session = lastSession(t);
	const subscription = t.world.stripe.pay(session.id);
	const deliver = (server: { browser: () => Browser }, type: string, object: Item) => {
		const { body, headers } = t.world.stripe.event(type, object);
		return server.browser().request("/stripe/webhook", { method: "POST", body, headers: { ...machine, ...headers }, label: `webhook ${type}` });
	};
	t.status(await deliver(t.second, "checkout.session.completed", session), 200);
	const go = t.second.take(begin);
	await go.request("/subscription/list");
	await upgrade(go, { plan: "basic", scheduleAtPeriodEnd: true });
	await begin.request("/subscription/restore", { json: {} });
	Object.assign(subscription, { status: "active", cancel_at_period_end: true });
	await deliver(t.first, "customer.subscription.updated", subscription);
	await deliver(t.second, "customer.subscription.updated", subscription);
	await go.request("/subscription/restore", { json: {} });
	await deliver(t.second, "customer.subscription.deleted", { ...subscription, status: "canceled" });
	await upgrade(begin, { plan: "trial" }, "without a second trial");
	const customer = [...t.world.stripe.customers.keys()][0]!;
	for (const server of [t.first, t.second, t.first]) await deliver(server, "customer.subscription.created", dashboard(t, customer, { items: [["price_basic", 1]] }));
	await begin.request("/subscription/list", { label: "from the dashboard" });
});
