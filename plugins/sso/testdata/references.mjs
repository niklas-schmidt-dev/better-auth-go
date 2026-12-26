// Prints the references that the TypeScript plugin computes, for references.json:
//
//	node references.mjs > references.json
//
// It uses the packages of the conformance suite.
import { registerHooks } from "node:module";

const dist = new URL("../../../conformance/node_modules/@better-auth/sso/dist/index.mjs", import.meta.url);
registerHooks({
	load(url, context, next) {
		const loaded = next(url, context);
		if (!url.endsWith("/sso/dist/index.mjs")) return loaded;
		return { ...loaded, source: `${loaded.source}\nexport { computeSSOProviderReference };` };
	},
});
const { computeSSOProviderReference } = await import(dist.href);

const oidc = { issuer: "https://idp.example.com", clientId: "client", clientSecret: "secret", pkce: true, scopes: ["openid", "email"], mapping: { email: "mail", extraFields: { b: "x", a: "y" } }, overrideUserInfo: false, unknown: { n: [1, 1.5, 1e21, -0.0, null, true] } };
const saml = { issuer: "https://sp.example.com", entryPoint: "https://idp.example.com/sso", cert: ["one", "two"], privateKey: "secret", wantAssertionsSigned: true, spMetadata: { entityID: "sp", privateKey: "secret", privateKeyPass: "secret", encPrivateKey: "secret", encPrivateKeyPass: "secret" }, idpMetadata: { entityID: "idp", cert: "x", privateKey: "secret", privateKeyPass: "secret", encPrivateKey: "secret", encPrivateKeyPass: "secret" } };
const rows = {
	"stored, OpenID Connect": { id: "row-1", organizationId: null, oidcConfig: oidc },
	"stored, SAML": { id: "row-1", organizationId: null, samlConfig: saml },
	"stored, both": { id: "row-1", organizationId: null, oidcConfig: oidc, samlConfig: saml },
	"organization": { id: "row-1", organizationId: "org-1", oidcConfig: oidc },
	"verified domain": { id: "row-1", organizationId: null, domainVerified: true, oidcConfig: oidc },
	"unverified domain": { id: "row-1", organizationId: null, domainVerified: false, oidcConfig: oidc },
	"SAML without metadata": { id: "row-1", organizationId: null, samlConfig: { issuer: "x", entryPoint: "y" } },
	"text": { id: "row-1", organizationId: null, oidcConfig: { clientId: "<a href=\"x\">&'é\u2028\u0001\n\\/😀", "zé": "1", "Z": "2", "": "3" } },
	"another domain": { id: "row-1", organizationId: null, domain: "other.com", oidcConfig: oidc },
};
const out = {};
for (const [name, row] of Object.entries(rows)) {
	const provider = { providerId: "corp", issuer: "https://idp.example.com", domain: "example.com", ...row };
	const { oidcConfig, samlConfig, ...columns } = provider;
	out[name] = {
		row: { ...columns, oidcConfig: oidcConfig && JSON.stringify(oidcConfig), samlConfig: samlConfig && JSON.stringify(samlConfig) },
		reference: await computeSSOProviderReference(provider),
	};
}
console.log(JSON.stringify(out, null, "\t"));
