import { createHmac } from "node:crypto";
import type { WorldRequest, WorldResponse } from "./index.ts";

type Item = Record<string, any>;

/** The part of Stripe's API that the plugin uses, with counted ids. */
export class Stripe {
	readonly customers = new Map<string, Item>();
	readonly subscriptions = new Map<string, Item>();
	readonly sessions = new Map<string, Item>();
	private readonly schedules = new Map<string, Item>();
	private counter = 0;
	private readonly now: () => number;

	constructor(now: () => number) {
		this.now = now;
	}

	private id(prefix: string) {
		return `${prefix}_${++this.counter}`;
	}

	private seconds(offset = 0) {
		return Math.floor(this.now() / 1000) + offset;
	}

	private price(id: string): Item {
		return { id, object: "price", active: true, currency: "usd", lookup_key: null, metadata: {}, product: `prod_${id}`, recurring: { interval: id.includes("annual") ? "year" : "month", interval_count: 1, usage_type: id.includes("metered") ? "metered" : "licensed" }, type: "recurring", unit_amount: 1000 };
	}

	/** Completes a checkout as the hosted page would. */
	pay(sessionId: string, change: Item = {}): Item {
		const session = this.sessions.get(sessionId)!;
		const items = Object.values<Item>(session.line_items ?? {});
		const trial = Number(session.subscription_data?.trial_period_days ?? 0) * 86_400;
		const subscription: Item = {
			id: this.id("sub"),
			object: "subscription",
			customer: session.customer,
			status: trial ? "trialing" : "active",
			cancel_at_period_end: false,
			cancel_at: null,
			canceled_at: null,
			ended_at: null,
			trial_start: trial ? this.seconds() : null,
			trial_end: trial ? this.seconds(trial) : null,
			metadata: session.subscription_data?.metadata ?? {},
			schedule: null,
			items: { object: "list", data: items.map((item) => ({ id: this.id("si"), object: "subscription_item", current_period_start: this.seconds(), current_period_end: this.seconds(30 * 86_400), ...(item.price?.includes("metered") ? {} : { quantity: Number(item.quantity ?? 1) }), price: this.price(item.price) })) },
			...change,
		};
		this.subscriptions.set(subscription.id, subscription);
		Object.assign(session, { subscription: subscription.id, status: "complete", payment_status: "paid" });
		return subscription;
	}

	/** A signed webhook request. */
	event(type: string, object: Item, secret = "whsec_test", offset = 0): { body: string; headers: Record<string, string> } {
		const body = JSON.stringify({ id: this.id("evt"), object: "event", type, created: this.seconds(), data: { object } });
		const timestamp = this.seconds(offset);
		const signature = createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex");
		return { body, headers: { "stripe-signature": `t=${timestamp},v1=${signature}`, "content-type": "application/json" } };
	}

	handle = async ({ method, url, body }: WorldRequest): Promise<WorldResponse> => {
		const input = nested({ ...Object.fromEntries(url.searchParams), ...(body ?? {}) });
		const [, , resource, id, action] = url.pathname.split("/");
		const list = (data: Item[]) => ({ json: { object: "list", url: url.pathname, has_more: false, data } });
		const missing = (kind: string) => ({ status: 404, json: { error: { type: "invalid_request_error", code: "resource_missing", message: `No such ${kind}: '${id}'` } } });
		const route = `${method} ${resource}${id === "search" ? "/search" : id ? (resource === "checkout" || resource === "billing_portal" ? `/${id}` : "/:id") : ""}${action && resource !== "checkout" ? `/${action}` : ""}`;
		switch (route) {
			case "POST customers": {
				const customer = { id: this.id("cus"), object: "customer", email: null, name: null, metadata: {}, ...input };
				this.customers.set(customer.id, customer);
				return { json: customer };
			}
			case "GET customers":
				return list([...this.customers.values()].filter((c) => !input.email || c.email === input.email));
			case "GET customers/search": {
				const email = String(input.query).match(/email:"([^"]+)"/)?.[1];
				const metadata = [...String(input.query).matchAll(/(-?)metadata\["([^"]+)"\]:"([^"]*)"/g)];
				return list([...this.customers.values()].filter((c) => (!email || c.email === email) && metadata.every(([, not, key, value]) => (c.metadata?.[key!] === value) !== (not === "-"))));
			}
			case "GET customers/:id":
				return this.customers.has(id!) ? { json: this.customers.get(id!) } : missing("customer");
			case "POST customers/:id": {
				const customer = this.customers.get(id!);
				return customer ? { json: Object.assign(customer, input) } : missing("customer");
			}
			case "POST checkout/sessions": {
				const session = { id: this.id("cs"), object: "checkout.session", status: "open", url: `https://checkout.stripe.com/c/pay/${this.counter}`, ...input };
				this.sessions.set(session.id, session);
				return { json: session };
			}
			case "GET checkout/sessions":
				return this.sessions.has(action!) ? { json: this.sessions.get(action!) } : missing("checkout.session");
			case "POST billing_portal/sessions/sessions":
			case "POST billing_portal/sessions":
				return { json: { id: this.id("bps"), object: "billing_portal.session", url: `https://billing.stripe.com/p/session/${this.counter}`, ...input } };
			case "GET subscriptions":
				return list([...this.subscriptions.values()].filter((s) => !input.customer || s.customer === input.customer));
			case "GET subscriptions/:id":
				return this.subscriptions.has(id!) ? { json: this.subscriptions.get(id!) } : missing("subscription");
			case "POST subscriptions/:id": {
				const subscription = this.subscriptions.get(id!);
				if (!subscription) return missing("subscription");
				const { items, ...rest } = input;
				for (const { id, deleted, price, quantity } of Object.values<Item>(items ?? {})) {
					const list: Item[] = subscription.items.data;
					if (deleted === "true") {
						list.splice(list.findIndex((i) => i.id === id), 1);
						continue;
					}
					if (!id) list.push({ id: this.id("si"), object: "subscription_item", current_period_start: this.seconds(), current_period_end: this.seconds(30 * 86_400) });
					Object.assign(id ? (list.find((i) => i.id === id) ?? {}) : list.at(-1)!, price ? { price: this.price(price) } : {}, quantity ? { quantity: Number(quantity) } : {});
				}
				if (rest.cancel_at_period_end !== undefined) rest.cancel_at_period_end = rest.cancel_at_period_end === "true";
				if (rest.cancel_at === "") rest.cancel_at = null;
				return { json: Object.assign(subscription, rest) };
			}
			case "GET subscription_schedules":
				return list([...this.schedules.values()].filter((s) => !input.customer || s.customer === input.customer));
			case "POST subscription_schedules": {
				const subscription = this.subscriptions.get(input.from_subscription);
				const schedule = { id: this.id("sub_sched"), object: "subscription_schedule", status: "active", customer: subscription?.customer, subscription: subscription?.id, metadata: {}, phases: [{ start_date: this.seconds(), end_date: this.seconds(30 * 86_400), items: (subscription?.items.data ?? []).map((i: Item) => ({ price: i.price.id, quantity: i.quantity })) }] };
				this.schedules.set(schedule.id, schedule);
				if (subscription) subscription.schedule = schedule.id;
				return { json: schedule };
			}
			case "GET subscription_schedules/:id":
			case "POST subscription_schedules/:id":
				return this.schedules.has(id!) ? { json: Object.assign(this.schedules.get(id!)!, method === "POST" && input.metadata ? { metadata: input.metadata } : {}) } : missing("subscription_schedule");
			case "POST subscription_schedules/:id/release": {
				const schedule = this.schedules.get(id!);
				if (!schedule) return missing("subscription_schedule");
				for (const s of this.subscriptions.values()) if (s.schedule === id) s.schedule = null;
				return { json: Object.assign(schedule, { status: "released" }) };
			}
			case "GET prices":
				return list([{ ...this.price(`price_for_${input.lookup_keys?.[0] ?? "unknown"}`), lookup_key: input.lookup_keys?.[0] }]);
			case "GET prices/:id":
				return { json: this.price(id!) };
		}
		return { status: 404, json: { error: { type: "invalid_request_error", message: `Unrecognized request URL (${method}: ${url.pathname})` } } };
	};
}

/** Turns a[b][0]=c into {a: {b: ["c"]}}. */
function nested(flat: Item): Item {
	const out: Item = {};
	for (const [key, value] of Object.entries(flat)) {
		const path = key.split(/\[|\]\[|\]/).filter((part, i, all) => part !== "" || i < all.length - 1);
		let at = out;
		for (const [i, part] of path.entries()) {
			if (i === path.length - 1) at[part || Object.keys(at).length] = value;
			else at = at[part] ??= /^\d*$/.test(path[i + 1]!) ? [] : {};
		}
	}
	return out;
}
