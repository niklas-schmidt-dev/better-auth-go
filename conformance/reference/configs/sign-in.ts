import { apiKey } from "@better-auth/api-key";
import { electron } from "@better-auth/electron";
import * as p from "better-auth/plugins";
import { type Configure, type Environment, withPlugins } from "./base.ts";

const twoFactor = (env: Environment) => p.twoFactor({ otpOptions: { sendOTP: async ({ user, otp }) => env.send("two-factor-otp", { to: user.email, otp }) } });

/** Plugins for signing in that have to agree with each other. */
export const signIn: Record<string, Configure> = {
	"electron-two-factor": withPlugins((env) => [
		electron({ clientID: "desktop", codeExpiresIn: 120 } as any),
		p.magicLink({ sendMagicLink: async ({ email, url, token }) => env.send("magic-link", { to: email, url, token }) }),
		twoFactor(env),
	]),
	"api-key-factors": withPlugins((env) => [
		apiKey({ enableSessionForAPIKeys: true, rateLimit: { enabled: false } }),
		p.phoneNumber({ sendOTP: async ({ phoneNumber, code }) => env.send("phone-otp", { to: phoneNumber, otp: code }) }),
		p.organization(),
		twoFactor(env),
	]),
};
