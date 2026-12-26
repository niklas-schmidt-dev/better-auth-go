// Creates SAML messages with samlify, xml-crypto and xml-encryption, the
// packages the TypeScript implementation uses, and records what samlify makes of
// each of them.
//
//   node vectors.mjs > vectors.json
//
// SSO_DIR is a directory with @better-auth/sso in its node_modules, by default
// the conformance suite. Keys come from the openssl command and are new in every
// run.
import { execFileSync } from "node:child_process";
import { createHmac, createPublicKey } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = process.env.SSO_DIR ?? join(import.meta.dirname, "../../../../../conformance");
const sso = createRequire(createRequire(join(dir, "/")).resolve("@better-auth/sso"));
const saml = sso("samlify");
const samlify = createRequire(sso.resolve("samlify"));
const { SignedXml } = samlify("xml-crypto");
const xmlenc = samlify("@authenio/xml-encryption");
saml.setSchemaValidator({ validate: async () => "ok" });
console.warn = console.error = () => {};

const tmp = mkdtempSync(join(tmpdir(), "saml-"));
function pair(name, ...algorithm) {
	const key = join(tmp, `${name}.key`), cert = join(tmp, `${name}.crt`);
	execFileSync("openssl", ["req", "-x509", "-nodes", "-newkey", ...algorithm, "-keyout", key, "-out", cert, "-days", "36500", "-subj", `/CN=${name}.example.com`], { stdio: "ignore" });
	return { key: readFileSync(key, "utf8"), cert: readFileSync(cert, "utf8"), file: key };
}
const idp = pair("idp", "rsa:2048"), other = pair("other", "rsa:2048"), sp = pair("sp", "rsa:2048"), ec = pair("ec", "ec", "-pkeyopt", "ec_paramgen_curve:P-256");
const openssl = (...args) => execFileSync("openssl", args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
const encryptedKeys = {
	"pkcs8 aes-256": openssl("pkcs8", "-topk8", "-in", sp.file, "-passout", "pass:secret", "-v2", "aes-256-cbc"),
	"pkcs8 aes-128 sha512": openssl("pkcs8", "-topk8", "-in", sp.file, "-passout", "pass:secret", "-v2", "aes-128-cbc", "-v2prf", "hmacWithSHA512"),
	"pkcs8 3des sha1": openssl("pkcs8", "-topk8", "-in", sp.file, "-passout", "pass:secret", "-v2", "des3", "-v2prf", "hmacWithSHA1"),
	"traditional aes": openssl("rsa", "-in", sp.file, "-traditional", "-aes256", "-passout", "pass:secret"),
};
const spki = openssl("rsa", "-in", sp.file, "-traditional");
rmSync(tmp, { recursive: true });

const body = (pem) => pem.replace(/-----[^-]+-----|\s/g, "");
const issuer = "https://idp.example.com/metadata", entity = "https://sp.example.com", acs = "https://sp.example.com/acs", slo = "https://sp.example.com/slo";
const now = Date.UTC(2026, 0, 15, 12, 0, 0);
const at = (seconds) => new Date(now + seconds * 1000).toISOString();

const response = ({ head = "", root = "", assertion = "", nameID = "ada@example.com", attributes = `<saml:Attribute Name="email"><saml:AttributeValue xsi:type="xs:string">ada@example.com</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>a</saml:AttributeValue><saml:AttributeValue>b</saml:AttributeValue></saml:Attribute><saml:Attribute Name="none"/>`, schema = `xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"` } = {}) =>
	`${head}<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ${root} ID="_response" Version="2.0" IssueInstant="${at(0)}" Destination="${acs}" InResponseTo="_request"><saml:Issuer>${issuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ${schema} ${assertion} ID="_assertion" Version="2.0" IssueInstant="${at(0)}"><saml:Issuer>${issuer}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${nameID}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${at(300)}" Recipient="${acs}" InResponseTo="_request"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${at(-10)}" NotOnOrAfter="${at(300)}"><saml:AudienceRestriction><saml:Audience>${entity}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${at(0)}" SessionIndex="_session"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>${attributes}</saml:AttributeStatement></saml:Assertion></samlp:Response>`;

const envelopedTransform = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const exclusive = "http://www.w3.org/2001/10/xml-exc-c14n#", inclusive = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const more = "http://www.w3.org/2001/04/xmldsig-more#";
const methods = {
	sha1: ["http://www.w3.org/2000/09/xmldsig#rsa-sha1", "http://www.w3.org/2000/09/xmldsig#sha1"],
	sha256: [`${more}rsa-sha256`, "http://www.w3.org/2001/04/xmlenc#sha256"],
	sha512: [`${more}rsa-sha512`, "http://www.w3.org/2001/04/xmlenc#sha512"],
	pss: ["http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1", "http://www.w3.org/2001/04/xmlenc#sha256"],
};
const paths = { assertion: "//*[local-name(.)='Assertion']", response: "/*[local-name(.)='Response']" };

function sign(xml, target, { key = idp, method = "sha256", canonicalization = exclusive, transforms = [envelopedTransform, canonicalization], prefixes, prefix = "ds", certificate = true, at: place = `${paths[target]}/*[local-name(.)='Issuer']` } = {}) {
	const s = new SignedXml({ privateKey: key.key, publicCert: key.cert, signatureAlgorithm: methods[method][0], canonicalizationAlgorithm: canonicalization, getKeyInfoContent: certificate ? undefined : () => null });
	s.addReference({ xpath: paths[target], transforms, digestAlgorithm: methods[method][1], ...(prefixes ? { inclusiveNamespacesPrefixList: prefixes } : {}) });
	s.computeSignature(xml, { prefix, location: { reference: place, action: "after" } });
	return s.getSignedXml();
}

const aes = (name) => (name.endsWith("gcm") ? `http://www.w3.org/2009/xmlenc11#${name}` : `http://www.w3.org/2001/04/xmlenc#${name}`);
const mgf1p = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p", oaep11 = "http://www.w3.org/2009/xmlenc11#rsa-oaep", rsa15 = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";
function encrypt(xml, { data = "aes256-cbc", key = mgf1p, ...options } = {}) {
	const { DOMParser } = createRequire(sso.resolve("samlify"))("@xmldom/xmldom");
	const doc = new DOMParser().parseFromString(xml, "text/xml");
	const node = doc.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:assertion", "Assertion")[0];
	return new Promise((resolve, reject) => {
		xmlenc.encrypt(node.toString(), { rsa_pub: createPublicKey(sp.key).export({ type: "spki", format: "pem" }), pem: sp.cert, encryptionAlgorithm: aes(data), keyEncryptionAlgorithm: key, disallowEncryptionWithInsecureAlgorithm: false, warnInsecureAlgorithm: false, ...options }, (error, result) => {
			if (error) return reject(error);
			const wrapped = new DOMParser().parseFromString(`<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">${result}</saml:EncryptedAssertion>`, "text/xml");
			doc.documentElement.replaceChild(doc.importNode(wrapped.documentElement, true), node);
			resolve(doc.toString());
		});
	});
}

const idpMetadata = (...certificates) => `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="${issuer}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">${certificates.map((c) => `<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${body(c)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`).join("")}<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/slo"/><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/slo-post"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`;
const idpEntity = (options = {}) => saml.IdentityProvider({ metadata: idpMetadata(idp.cert), privateKey: idp.key, ...options });
const spEntity = (options = {}) =>
	saml.ServiceProvider({
		metadata: saml.SPMetadata({ entityID: entity, assertionConsumerService: [{ Binding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST", Location: acs }], singleLogoutService: [{ Binding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST", Location: slo }, { Binding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect", Location: slo }] }).getMetadata(),
		encPrivateKey: sp.key,
		...options,
	});

// samlify asks the clock itself.
const RealDate = Date;
globalThis.Date = class extends RealDate {
	constructor(...args) {
		super(...(args.length ? args : [now]));
	}
	static now() {
		return now;
	}
};

const reason = (error) => String(error.message ?? error).replace(/value \S{60,} is/, "value is");
const responses = [];
async function add(name, xml, { encrypted = false } = {}) {
	xml = await xml;
	const entry = { name, encrypted, xml };
	try {
		const { extract } = await spEntity().parseLoginResponse(idpEntity({ isAssertionEncrypted: encrypted }), "post", { body: { SAMLResponse: Buffer.from(xml).toString("base64") } });
		Object.assign(entry, { accepted: true, nameID: extract.nameID, sessionIndex: extract.sessionIndex.sessionIndex, attributes: extract.attributes });
	} catch (error) {
		Object.assign(entry, { accepted: false, error: reason(error) });
	}
	responses.push(entry);
}

for (const target of ["assertion", "response"]) {
	await add(`${target} signed`, sign(response(), target));
	for (const method of ["sha1", "sha512", "pss"]) await add(`${target} signed with ${method}`, sign(response(), target, { method }));
	for (const [name, canonicalization] of Object.entries({ inclusive, "exclusive with comments": `${exclusive}WithComments`, "inclusive with comments": `${inclusive}#WithComments` })) await add(`${target} signed, ${name} canonicalization`, sign(response(), target, { canonicalization }));
	await add(`${target} signed, inclusive prefixes`, sign(response({ schema: "", root: `xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"` }), target, { prefixes: ["xs"] }));
	await add(`${target} signed, no key information`, sign(response(), target, { certificate: false }));
	await add(`${target} signed, no prefix`, sign(response(), target, { prefix: undefined }));
	await add(`${target} signed by somebody else`, sign(response(), target, { key: other }));
	await add(`${target} signed by somebody else without key information`, sign(response(), target, { key: other, certificate: false }));
	await add(`${target} signed, only the enveloped-signature transform`, sign(response(), target, { transforms: [envelopedTransform] }));
	await add(`${target} signed, no enveloped-signature transform`, sign(response(), target, { transforms: [exclusive] }));
	await add(`${target} signed, comment added to the name`, sign(response(), target).replace("ada@example.com</saml:NameID>", "ada@example<!-- x -->.com</saml:NameID>"));
	await add(`${target} signed, changed name`, sign(response(), target).replace("ada@example.com</saml:NameID>", "eve@example.com</saml:NameID>"));
	await add(`${target} signed, reindented`, sign(response(), target).replace("<saml:Subject>", "\n  <saml:Subject>"));
}
await add("both signed", sign(sign(response(), "assertion"), "response"));
await add("both signed, but the assertion was changed in between", sign(sign(response(), "assertion").replace("ada@example.com</saml:NameID>", "eve@example.com</saml:NameID>"), "response"));
await add("both signed, inherited prefixes", sign(sign(response({ schema: "", root: `xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"` }), "assertion", { prefixes: ["xs"] }), "response"));
await add("not signed", response());
await add("XML declaration", sign(response({ head: `<?xml version="1.0" encoding="UTF-8"?>\n` }), "assertion"));
await add("declared as UTF-16", sign(response({ head: `<?xml version="1.0" encoding="utf-16"?>` }), "assertion"));
await add("special characters", sign(response({ nameID: "ada&amp;&lt;b&gt;&quot;&#39;é😀\u00a0@example.com", attributes: `<saml:Attribute Name="a&quot;b'c&lt;"><saml:AttributeValue> x\ty\n&#10;z </saml:AttributeValue></saml:Attribute>` }), "assertion"));
await add("character data section", sign(response({ nameID: "<![CDATA[ada&co]]>@example.com" }), "assertion"));
await add("comments", sign(response({ nameID: "ada@example.com<!---->.evil.example" }), "assertion"));
await add("xml attributes", sign(response({ root: `xml:lang="en"`, assertion: `xml:space="preserve"` }), "assertion", { canonicalization: inclusive }));
await add("attribute names", sign(response({ attributes: ["email", "groups", "email", "groups"].map((n, i) => `<saml:Attribute Name="${n}"><saml:AttributeValue>${i}</saml:AttributeValue></saml:Attribute>`).join("") + `<saml:Attribute Name="empty"><saml:AttributeValue/></saml:Attribute><saml:Attribute Name="nested"><saml:AttributeValue><saml:NameID>x</saml:NameID></saml:AttributeValue></saml:Attribute>` }), "assertion"));

const signed = (options) => sign(response(), "assertion", options);
for (const data of ["aes128-cbc", "aes256-cbc", "aes128-gcm", "aes256-gcm"]) await add(`encrypted with ${data}`, encrypt(signed(), { data }), { encrypted: true });
await add("encrypted, OAEP with SHA-256", encrypt(signed(), { keyEncryptionDigest: "sha256" }), { encrypted: true });
await add("encrypted, OAEP 1.1", encrypt(signed(), { key: oaep11, keyEncryptionDigest: "sha256", keyEncryptionMgf: "sha256" }), { encrypted: true });
await add("encrypted, OAEP 1.1 with a label", encrypt(signed(), { key: oaep11, keyEncryptionDigest: "sha512", keyEncryptionMgf: "sha256", keyEncryptionOaepParams: Buffer.from("label") }), { encrypted: true });
await add("encrypted with RSA 1.5", encrypt(signed(), { key: rsa15 }), { encrypted: true });
await add("encrypted with Triple DES", encrypt(signed(), { data: "tripledes-cbc" }), { encrypted: true });
await add("encrypted, response signed before", encrypt(sign(response(), "response")), { encrypted: true });
await add("encrypted, response signed after", encrypt(response()).then((xml) => sign(xml, "response")), { encrypted: true });
await add("encrypted, both signed, response after", encrypt(signed()).then((xml) => sign(xml, "response")), { encrypted: true });
await add("encrypted, both signed, response before", encrypt(sign(signed(), "response")), { encrypted: true });
await add("encrypted, inherited prefixes", encrypt(sign(response({ schema: "", root: `xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"` }), "assertion", { prefixes: ["xs"] })), { encrypted: true });
await add("encrypted, not signed", encrypt(response()), { encrypted: true });
await add("encrypted, signed by somebody else", encrypt(signed({ key: other })), { encrypted: true });
await add("encrypted, although not expected", encrypt(signed()));
await add("not encrypted, although expected", signed(), { encrypted: true });

// An attacker who knows the certificate could use it as the key of an HMAC.
{
	const hmac = "http://www.w3.org/2000/09/xmldsig#hmac-sha1";
	const xml = signed().replace(methods.sha256[0], hmac);
	const info = xml.match(/<ds:SignedInfo>[\s\S]*<\/ds:SignedInfo>/)[0].replace("<ds:SignedInfo>", `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`);
	const value = createHmac("sha1", createPublicKey(idp.cert).export({ type: "spki", format: "pem" })).update(info).digest("base64");
	await add("HMAC with the public key", xml.replace(/<ds:SignatureValue>[^<]*/, `<ds:SignatureValue>${value}`));
}

const logouts = [];
async function logout(name, kind, binding, { wantSigned, sender = idpEntity(), change = (x) => x, relayState = "/after logout?a=1&b=2" }) {
	const receiver = spEntity({ [`want${kind}Signed`]: wantSigned });
	const target = spEntity({ [`want${kind}Signed`]: wantSigned });
	const user = { logoutNameID: "ada@example.com", sessionIndex: "_session" };
	const made = kind === "LogoutRequest" ? sender.createLogoutRequest(target, binding, user, { relayState }) : sender.createLogoutResponse(target, { extract: { request: { id: "_request" } } }, binding, { relayState });
	const parameter = kind === "LogoutRequest" ? "SAMLRequest" : "SAMLResponse";
	const entry = { name, kind, binding, signed: wantSigned };
	let request;
	if (binding === "redirect") {
		entry.query = change(made.context.split("?")[1]);
		const query = Object.fromEntries(new URLSearchParams(entry.query));
		entry.message = query[parameter];
		request = { query, octetString: entry.query.replace(/&Signature=.*/, "") };
	} else {
		entry.message = Buffer.from(change(Buffer.from(made.context, "base64").toString())).toString("base64");
		request = { body: { [parameter]: entry.message } };
	}
	try {
		await receiver[`parse${kind}`](idpEntity(), binding, request);
		entry.accepted = true;
	} catch (error) {
		Object.assign(entry, { accepted: false, error: reason(error) });
	}
	logouts.push(entry);
}
for (const kind of ["LogoutRequest", "LogoutResponse"]) {
	for (const binding of ["redirect", "post"]) {
		await logout(`${kind}, ${binding}`, kind, binding, { wantSigned: false });
		await logout(`${kind}, ${binding}, signed`, kind, binding, { wantSigned: true });
		await logout(`${kind}, ${binding}, signed with sha1`, kind, binding, { wantSigned: true, sender: idpEntity({ requestSignatureAlgorithm: methods.sha1[0] }) });
		await logout(`${kind}, ${binding}, signed by somebody else`, kind, binding, { wantSigned: true, sender: idpEntity({ metadata: idpMetadata(other.cert), privateKey: other.key }) });
	}
	await logout(`${kind}, redirect, another relay state`, kind, "redirect", { wantSigned: true, change: (q) => q.replace("after", "evil") });
	await logout(`${kind}, post, changed`, kind, "post", { wantSigned: true, change: (x) => x.replace("_request", "_other").replace("ada@example.com", "eve@example.com") });
	await logout(`${kind}, post, from somebody else`, kind, "post", { wantSigned: false, change: (x) => x.replace(issuer, "https://evil.example.com") });
	await logout(`${kind}, post, for somebody else`, kind, "post", { wantSigned: false, change: (x) => x.replace(slo, "https://evil.example.com") });
}

const strip = ({ key, cert }) => ({ key, cert });
process.stdout.write(`${JSON.stringify({ now: at(0), issuer, entity, acs, slo, keys: { idp: strip(idp), other: strip(other), sp: strip(sp), ec: strip(ec) }, encryptedKeys, traditionalKey: spki, metadata: idpMetadata(idp.cert), responses, logouts }, null, "\t")}\n`);
