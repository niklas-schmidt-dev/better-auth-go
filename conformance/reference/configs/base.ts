import { type BetterAuthOptions, betterAuth } from "better-auth";

export type Environment = {
	baseURL: string;
	secret: string;
	/** A pg.Pool or a node:sqlite database; undefined without --database. */
	database: any;
	/** redis://host:port/db#key-prefix, or empty. */
	redis: string;
	/** Puts a message into the outbox. */
	send: (type: string, message: Record<string, unknown>) => void;
};

export type Configure = (env: Environment) => any;

/** The origins of the imaginary application that uses the auth server. */
export const trustedOrigins = ["https://app.example.com", "https://*.preview.example.com", "myapp://"];

type Plugins = NonNullable<BetterAuthOptions["plugins"]>;
type Overrides = Partial<BetterAuthOptions> & { plugins?: Plugins };

/** What all configurations share. Overrides replace whole top-level options. */
export function options(env: Environment, overrides: Overrides = {}): BetterAuthOptions {
	return {
		appName: "Conformance",
		baseURL: env.baseURL,
		secret: env.secret,
		...(env.database ? { database: env.database } : {}),
		trustedOrigins,
		emailAndPassword: { enabled: true },
		rateLimit: { enabled: false },
		telemetry: { enabled: false },
		logger: { level: "error" },
		...overrides,
	};
}

export const auth = (env: Environment, overrides: Overrides = {}) => betterAuth(options(env, overrides));
/** A configuration that only adds plugins. */
export const withPlugins =
	(make: (env: Environment) => Plugins, overrides: (env: Environment) => Overrides = () => ({})): Configure =>
	(env) =>
		auth(env, { plugins: make(env), ...overrides(env) });

export const sendResetPassword = (env: Environment) => async ({ user, url, token }: { user: { email: string }; url: string; token: string }) => env.send("reset-password", { to: user.email, url, token });
export const sendVerificationEmail = (env: Environment) => async ({ user, url, token }: { user: { email: string }; url: string; token: string }) => env.send("verification-email", { to: user.email, url, token });
