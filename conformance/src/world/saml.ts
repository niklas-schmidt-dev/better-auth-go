import { execFileSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { inflateRawSync } from "node:zlib";
import { SignedXml } from "xml-crypto";

const pairs = new Map<string, { key: string; certificate: string }>();

/** A key and its certificate, made once per run by the openssl CLI. */
function credentials(name = "saml.example.com") {
	let pair = pairs.get(name);
	if (!pair) {
		const pem = execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "-", "-out", "-", "-days", "3650", "-subj", `/CN=${name}`], { stdio: ["ignore", "pipe", "ignore"] }).toString();
		const block = (type: string) => pem.match(new RegExp(`-----BEGIN ${type}-----[\\s\\S]+?-----END ${type}-----`))![0];
		pair = { key: block("PRIVATE KEY"), certificate: block("CERTIFICATE") };
		new X509Certificate(pair.certificate);
		pairs.set(name, pair);
	}
	return pair;
}

export type SAMLResponseOptions = {
	acs: string;
	audience: string;
	inResponseTo?: string;
	nameID?: string;
	/** null leaves the attribute out. */
	nameIDFormat?: string | null;
	attributes?: Record<string, string>;
	sign?: ("assertion" | "response")[];
	/** Offsets from now in seconds. */
	notBefore?: number;
	notOnOrAfter?: number;
	issuer?: string;
	destination?: string;
	recipient?: string;
	status?: string;
	id?: string;
	/** Changes the XML after it was signed. */
	tamper?: (xml: string) => string;
};

/** A SAML 2.0 identity provider. Ids are counted so that both runs agree. */
export class SAMLIdentityProvider {
	readonly entityID = "https://saml.example.com/metadata";
	readonly ssoURL = "https://saml.example.com/sso";
	readonly sloURL = "https://saml.example.com/slo";
	private counter = 0;
	private readonly now: () => number;

	constructor(now: () => number) {
		this.now = now;
	}

	get certificate() {
		return credentials().certificate;
	}

	/** A key for the server under test, to sign requests and to decrypt. */
	get serviceProvider() {
		return credentials("app.example.com");
	}

	get metadata() {
		const body = this.certificate.replace(/-----[^-]+-----|\s/g, "");
		const post = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
		const redirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
		return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="${this.entityID}"><md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${body}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="${redirect}" Location="${this.sloURL}"/><md:SingleLogoutService Binding="${post}" Location="${this.sloURL}"/><md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat><md:SingleSignOnService Binding="${redirect}" Location="${this.ssoURL}"/><md:SingleSignOnService Binding="${post}" Location="${this.ssoURL}"/></md:IDPSSODescriptor></md:EntityDescriptor>`;
	}

	/** Reads the request in a redirect to the provider. */
	static request(url: string): { xml: string; id: string; relayState: string | null; attributes: Record<string, string> } {
		const params = new URL(url).searchParams;
		const xml = inflateRawSync(Buffer.from(params.get("SAMLRequest") ?? "", "base64")).toString();
		const attributes = Object.fromEntries([...(xml.match(/<[^>]*(AuthnRequest|LogoutRequest)[^>]*>/)?.[0] ?? "").matchAll(/(\w+)="([^"]*)"/g)].map((m) => [m[1]!, m[2]!]));
		return { xml, id: attributes.ID ?? "", relayState: params.get("RelayState"), attributes };
	}

	/** A base64 LogoutRequest for the user of the last response. */
	logoutRequest(destination: string, nameID = "idp.user@example.com"): string {
		const session = this.counter;
		return Buffer.from(
			`<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_logout-${++this.counter}" Version="2.0" IssueInstant="${new Date(this.now()).toISOString()}" Destination="${destination}"><saml:Issuer>${this.entityID}</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${nameID}</saml:NameID><samlp:SessionIndex>_session-${session}</samlp:SessionIndex></samlp:LogoutRequest>`,
		).toString("base64");
	}

	/** A base64 SAMLResponse. */
	respond(options: SAMLResponseOptions): string {
		const n = ++this.counter;
		const time = (offset: number) => new Date(this.now() + offset * 1000).toISOString();
		const issuer = `<saml:Issuer>${options.issuer ?? this.entityID}</saml:Issuer>`;
		const inResponseTo = options.inResponseTo ? ` InResponseTo="${options.inResponseTo}"` : "";
		const attributes = Object.entries(options.attributes ?? { email: "idp.user@example.com", firstName: "Idp", lastName: "User" })
			.map(([name, value]) => `<saml:Attribute Name="${name}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic"><saml:AttributeValue xsi:type="xs:string">${value}</saml:AttributeValue></saml:Attribute>`)
			.join("");
		const assertionID = options.id ?? `_assertion-${n}`;
		let xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response-${n}" Version="2.0" IssueInstant="${time(0)}" Destination="${options.destination ?? options.acs}"${inResponseTo}>${issuer}<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:${options.status ?? "Success"}"/></samlp:Status><saml:Assertion xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="${assertionID}" Version="2.0" IssueInstant="${time(0)}">${issuer}<saml:Subject><saml:NameID${options.nameIDFormat === null ? "" : ` Format="${options.nameIDFormat ?? "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"}"`}>${options.nameID ?? "idp.user@example.com"}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${time(options.notOnOrAfter ?? 300)}" Recipient="${options.recipient ?? options.acs}"${inResponseTo}/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${time(options.notBefore ?? -5)}" NotOnOrAfter="${time(options.notOnOrAfter ?? 300)}"><saml:AudienceRestriction><saml:Audience>${options.audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${time(0)}" SessionIndex="_session-${n}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>${attributes}</saml:AttributeStatement></saml:Assertion></samlp:Response>`;
		for (const target of options.sign ?? ["assertion"]) xml = sign(xml, target === "assertion" ? "//*[local-name(.)='Assertion']" : "/*[local-name(.)='Response']");
		if (options.tamper) xml = options.tamper(xml);
		return Buffer.from(xml).toString("base64");
	}
}

function sign(xml: string, reference: string): string {
	const { key, certificate } = credentials();
	const signer = new SignedXml({ privateKey: key, publicCert: certificate, signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#" });
	signer.addReference({ xpath: reference, transforms: ["http://www.w3.org/2000/09/xmldsig#enveloped-signature", "http://www.w3.org/2001/10/xml-exc-c14n#"], digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256" });
	signer.computeSignature(xml, { prefix: "ds", location: { reference: `${reference}/*[local-name(.)='Issuer']`, action: "after" } });
	return signer.getSignedXml();
}
