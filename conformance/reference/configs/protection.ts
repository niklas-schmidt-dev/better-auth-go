import { passkey } from "@better-auth/passkey";
import * as p from "better-auth/plugins";
import { type Configure, type Environment, withPlugins } from "./base.ts";

const sendCode = (env: Environment) => async ({ user, otp }: { user: { email: string }; otp: string }) => env.send("two-factor-otp", { to: user.email, otp });

/** Combinations of plugins and rare options of those that protect accounts. */
export const protection: Record<string, Configure> = {
	"two-factor-messages": withPlugins((env) => [
		p.twoFactor({
			totpOptions: { disable: true },
			otpOptions: { sendOTP: sendCode(env), storeOTP: "encrypted" },
			backupCodeOptions: { customBackupCodesGenerate: () => ["one", "two"] },
			accountLockout: { enabled: false },
		}),
	]),
	"two-factor-lenient": withPlugins(() => [
		p.twoFactor({
			allowPasswordless: true,
			totpOptions: { allowPasswordless: false },
			backupCodeOptions: { customBackupCodesGenerate: () => ["one", "two"], allowPasswordless: false },
		}),
	]),
	// Every plugin that reacts to a new session, before and after two-factor.
	"session-plugins": withPlugins(
		(env) => [p.lastLoginMethod({ storeInDatabase: true }), p.bearer(), p.twoFactor({ otpOptions: { sendOTP: sendCode(env) } }), p.multiSession(), p.oneTimeToken({ setOttHeaderOnNewSession: true })],
		() => ({ session: { cookieCache: { enabled: true, maxAge: 60 } } }),
	),
	"passkey-options": withPlugins((env) => [
		passkey({
			authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "discouraged", userVerification: "discouraged" },
			advanced: { webAuthnChallengeCookie: "my-challenge" },
			registration: {
				supportedAlgorithmIDs: [-257, -7],
				extensions: { largeBlob: { support: "preferred" } } as any,
				afterVerification: async ({ verification, user, context, clientData }) => {
					env.send("passkey-registered", { user: user.name, context: context ?? null, aaguid: verification.registrationInfo?.aaguid, id: clientData.id });
					return { name: "  Named by the server " };
				},
			},
			authentication: {
				extensions: async () => ({ appid: "https://app.example.com" }),
				afterVerification: async ({ verification, clientData }) => env.send("passkey-used", { counter: verification.authenticationInfo.newCounter, id: clientData.id }),
			},
		}),
	]),
	"passkey-invited": withPlugins((env) => [
		passkey({
			registration: {
				requireSession: false,
				resolveUser: async ({ context }) => ({ id: context === "nobody" ? "" : "pending", name: String(context) }),
				afterVerification: async ({ ctx, context }) => {
					if (context === "refused") return;
					const user = await ctx.context.internalAdapter.createUser({ name: "Invited", email: `${context}@example.com` }, { method: "passkey" } as any);
					env.send("passkey-registered", { context: context ?? null });
					return { userId: user.id };
				},
			},
		}),
	]),
};
