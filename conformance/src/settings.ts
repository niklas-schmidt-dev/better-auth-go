/** What the runner has to know about a configuration. The configuration itself
 * lives in each server; see README.md. */
export type Settings = { baseURL: string; basePath: string; secret: string; database: boolean; redis: boolean };

const defaults: Settings = {
	baseURL: "http://localhost:3000",
	basePath: "/api/auth",
	secret: "conformance-secret-0123456789-abcdefghijklmnopqrstuvwxyz",
	database: true,
	redis: false,
};

const special: Record<string, Partial<Settings>> = {
	secure: { baseURL: "https://auth.example.com" },
	paths: { basePath: "/custom/auth" },
	stateless: { database: false },
	"secondary-storage": { redis: true },
	"api-key-secondary": { redis: true },
	"api-key-fallback": { redis: true },
};

export const settingsOf = (config: string): Settings => ({ ...defaults, ...special[config] });
