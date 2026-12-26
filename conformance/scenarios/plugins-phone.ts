import { type Browser } from "../src/browser.ts";
import { type Context, interop, password, scenario } from "../src/scenario.ts";

// Numbers that the application has set, so nobody has proved them yet, and what
// proves that such an account belongs to the caller.

const phoneNumber = "+491701234567";
const second = "+491707654321";

const code = async (t: Context, browser: Browser, number = phoneNumber) => {
	t.data(await browser.client.phoneNumber.sendOtp({ phoneNumber: number }));
	return (await t.mail("phone-otp", (m) => m.to === number)).otp as string;
};

const join = async (t: Context, email: string, number?: string) => {
	const browser = t.browser();
	await t.signUp(browser, email);
	if (number) await t.db.update("user", { phoneNumber: number }, { email });
	return browser;
};

scenario("phone-number", "who may verify a claimed number", async (t) => {
	const owner = await join(t, "ada@example.com", phoneNumber);
	const other = await join(t, "eve@example.com");
	const verify = async (browser: Browser, label: string, more = {}) =>
		browser.request("/phone-number/verify", { json: { phoneNumber, code: await code(t, t.browser()), ...more }, label });
	await verify(t.browser(), "nobody");
	await verify(t.browser(), "nobody, without a session", { disableSession: true });
	await verify(other, "somebody else");
	t.status(await verify(owner, "the owner", { disableSession: true }), 200);
	t.status(await verify(t.browser(), "verified by now"), 200);
	await verify(other, "taken", { updatePhoneNumber: true });
});

scenario("phone-number", "a claim moves to whoever proves the number", async (t) => {
	const claimant = await join(t, "eve@example.com", phoneNumber);
	const owner = await join(t, "ada@example.com");
	const move = async (browser: Browser, label: string) =>
		browser.request("/phone-number/verify", { json: { phoneNumber, code: await code(t, browser), updatePhoneNumber: true }, label });
	t.status(await move(owner, "the owner"), 200);
	await claimant.client.getSession();
	await move(claimant, "too late");
	await t.db.update("user", { phoneNumber: second }, { email: "eve@example.com" });
	t.status(await claimant.request("/phone-number/verify", { json: { phoneNumber: second, code: await code(t, claimant, second), updatePhoneNumber: true }, label: "a claim of one's own" }), 200);
});

scenario("phone-number", "a claimed number does not reset the password", async (t) => {
	const browser = await join(t, "ada@example.com", phoneNumber);
	await browser.request("/phone-number/request-password-reset", { json: { phoneNumber } });
	const row = (await t.db.rows("verification"))[0];
	await browser.request("/phone-number/reset-password", { json: { phoneNumber, otp: String(row!.value).split(":")[0], newPassword: "a new password" }, label: "reset" });
	t.data(await t.browser().client.signIn.phoneNumber({ phoneNumber, password }));
});

scenario("phone-number-strict", "a proof of the password", async (t) => {
	await join(t, "ada@example.com", phoneNumber);
	await join(t, "eve@example.com", second);
	const attempt = async (browser: Browser, number: string, label: string) => {
		await browser.request("/sign-in/phone-number", { json: { phoneNumber: number, password }, label });
		return (await t.mail("phone-otp", (m) => m.to === number)).otp as string;
	};
	const verify = (browser: Browser, number: string, otp: string, label: string) => browser.request("/phone-number/verify", { json: { phoneNumber: number, code: otp }, label });

	const browser = t.browser();
	await browser.request("/sign-in/phone-number", { json: { phoneNumber, password: "wrong password" }, label: "wrong password" });
	t.check((await t.db.rows("verification")).length === 0, "nothing is stored");
	await verify(t.browser(), phoneNumber, await attempt(browser, phoneNumber, "right password"), "in another browser");
	await verify(browser, second, await code(t, browser, second), "the number of somebody else");
	await verify(browser, phoneNumber, await code(t, browser), "the proof is used up");
	t.status(await verify(browser, phoneNumber, await attempt(browser, phoneNumber, "once more"), "with the proof"), 200);
	t.data(await browser.client.getSession());

	const late = t.browser();
	await attempt(late, second, "too early");
	await t.advance("61s");
	await verify(late, second, await code(t, late, second), "the proof has expired");
});

interop("phone-number-strict", "the proof of one server is good for the other", async (t) => {
	await t.signUp(t.first.browser());
	await t.db.update("user", { phoneNumber }, { email: "ada@example.com" });
	const browser = t.first.browser();
	t.error(await browser.client.signIn.phoneNumber({ phoneNumber, password }), "PHONE_NUMBER_NOT_VERIFIED");
	const { otp } = await t.mail("phone-otp");
	const verified = t.data(await t.second.take(browser).client.phoneNumber.verify({ phoneNumber, code: otp }));
	t.check(verified.user.phoneNumberVerified, "verified");
});
