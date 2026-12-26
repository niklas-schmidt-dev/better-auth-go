import { stripe } from "@better-auth/stripe";
import { organization } from "better-auth/plugins";
import Stripe from "stripe";
import { type Configure, type Environment, withPlugins } from "./base.ts";

const client = () => new Stripe("sk_test_key", { httpClient: Stripe.createFetchHttpClient(), maxNetworkRetries: 0, telemetry: false });

const plans = (env: Environment) => {
	const trial = (type: string) => async (event: any) => env.send(type, { plan: (event.subscription ?? event).plan });
	return [
		{ name: "Basic", priceId: "price_basic", lineItems: [{ price: "price_events_metered" }] },
		{ name: "plus", priceId: "price_plus", annualDiscountPriceId: "price_plus_id", annualDiscountLookupKey: "plus_annual", prorationBehavior: "always_invoice", lineItems: [{ price: "price_audit_metered" }, { price: "price_support", quantity: 2, adjustable_quantity: { enabled: true, maximum: 5 } }], limits: { seats: [1, 5], nested: { on: true } } },
		{ name: "usage", priceId: "price_usage_metered" },
		{ name: "trial", priceId: "price_trial", freeTrial: { days: 7, onTrialStart: trial("trial-start"), onTrialEnd: trial("trial-end"), onTrialExpired: trial("trial-expired") } },
		{ name: "team", priceId: "price_team", seatPriceId: "price_seat", prorationBehavior: "none" },
		{ name: "large", priceId: "price_large", seatPriceId: "price_seat_large" },
		{ name: "seats", priceId: "price_only_seat", seatPriceId: "price_only_seat" },
		{ name: "free" },
	];
};

export const stripeConfigs: Record<string, Configure> = {
	// Every option that changes a request to Stripe, and names of tables.
	"stripe-options": withPlugins((env) => [
		organization(),
		stripe({
			stripeClient: client(),
			stripeWebhookSecret: "whsec_test",
			createCustomerOnSignUp: true,
			getCustomerCreateParams: async (user: any) => ({ phone: "+1234567890", email: "ignored@example.com", address: { city: "London" }, metadata: { tier: user.name, userId: "ignored" } }),
			organization: {
				enabled: true,
				getCustomerCreateParams: async (org: any) => ({ email: `billing@${org.slug}.example.com`, metadata: { slug: org.slug, organizationId: "ignored" } }),
				onCustomerCreate: async ({ organization, stripeCustomer }: any) => env.send("stripe-organization-customer", { organization: organization.slug, customer: stripeCustomer.id, linked: organization.stripeCustomerId }),
			},
			schema: { subscription: { modelName: "plan_subscription", fields: { plan: "plan_name", referenceId: "owner", stripeSubscriptionId: "stripe_id" } }, user: { fields: { stripeCustomerId: "stripe_customer" } } },
			subscription: {
				enabled: true,
				plans: async () => plans(env),
				authorizeReference: async ({ referenceId, user, action }: any) => {
					env.send("authorize", { action, own: referenceId === user.id });
					return referenceId !== "forbidden";
				},
				getCheckoutSessionParams: async ({ user, session, plan, subscription }: any) => ({
					params: {
						mode: "payment", customer: "cus_other", success_url: "https://evil.example.net", line_items: [{ price: "price_evil", quantity: 9 }],
						allow_promotion_codes: true,
						locale: "ko",
						custom_text: { submit: { message: `Welcome ${user.name}` } },
						subscription_data: { description: plan.name, trial_settings: { end_behavior: { missing_payment_method: "cancel" } }, metadata: { status: subscription.status, userId: "ignored" } },
						metadata: { own: String(session.userId === user.id), source: "server" },
						...(plan.name === "usage" ? { customer_update: { address: "never" } } : {}),
					},
					options: plan.name === "usage" ? { idempotencyKey: "checkout-usage", stripeAccount: "acct_1" } : undefined,
				}),
				onSubscriptionComplete: async ({ subscription, plan }: any) => env.send("subscription-complete", { plan: plan.name, status: subscription.status }),
				onSubscriptionCreated: async ({ subscription, plan }: any) => env.send("subscription-created", { plan: plan.name, status: subscription.status, seats: subscription.seats }),
				onSubscriptionUpdate: async ({ subscription }: any) => env.send("subscription-update", { plan: subscription.plan, status: subscription.status, seats: subscription.seats }),
				onSubscriptionCancel: async ({ subscription, cancellationDetails }: any) => env.send("subscription-cancel", { plan: subscription.plan, reason: cancellationDetails?.reason ?? "" }),
				onSubscriptionDeleted: async ({ subscription }: any) => env.send("subscription-deleted", { plan: subscription.plan, status: subscription.status }),
			},
		} as any),
	]),
	"stripe-verified": withPlugins(() => [
		stripe({ stripeClient: client(), stripeWebhookSecret: "", subscription: { enabled: true, requireEmailVerification: true, plans: [{ name: "starter", priceId: "price_starter" }] } } as any),
	]),
};
