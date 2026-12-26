import { type Context, interop, scenario } from "../src/scenario.ts";

const scimToken = "scim-token-0123456789abcdef0123456789abcdef";
const userSchema = "urn:ietf:params:scim:schemas:core:2.0:User";
const enterpriseSchema = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
const groupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group";
const patchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const entraGroupSchema = "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group";
const machine = { origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null };

type Server = Pick<Context, "browser">;
const directory = (server: Server, token = scimToken) => {
	const browser = server.browser();
	return (method: string, path: string, json?: unknown, label?: string) =>
		browser.request(`/scim/v2${path}`, { method, json, label: label && `${method} ${label}`, headers: { ...machine, authorization: `Bearer ${token}`, ...(json === undefined ? {} : { "content-type": "application/scim+json" }) } });
};
const person = (userName: string, change: Record<string, unknown> = {}) => ({ schemas: [userSchema], userName, ...change });
const query = (parameters: Record<string, string>) => `?${new URLSearchParams(parameters)}`;

const rich = person("Ada@Example.com", {
	schemas: [userSchema, enterpriseSchema],
	externalId: "ext-ada",
	name: { givenName: "Ada", familyName: "Lovelace", middleName: "King", honorificPrefix: "Countess", honorificSuffix: "I" },
	emails: [{ value: "Ada@Example.com", type: "Work", primary: true }, { value: "ada@home.example", type: "home" }],
	title: "Analyst",
	userType: "Employee",
	preferredLanguage: "en-GB",
	locale: "en-GB",
	timezone: "Europe/London",
	phoneNumbers: [{ value: "+44 1", type: "work", primary: true }, { value: "+44 2", type: "mobile" }, { value: "+44 3" }],
	addresses: [{ type: "work", streetAddress: "1 Engine Way", locality: "London", country: "GB", primary: false }],
	roles: [{ value: "engineer", display: "Engineer", type: "job" }],
	entitlements: [{ value: "license", primary: true }],
	[enterpriseSchema]: { employeeNumber: "7", costCenter: "C1", organization: "Engines", division: "R", department: "Notes", manager: { value: "babbage", $ref: "../Users/babbage", displayName: "Charles" } },
});

const filters = [
	"", "   ", 'userName eq "ada@example.com"', 'USERNAME EQ "ADA@EXAMPLE.COM"', 'userName Eq  "ada@example.com" ', 'id eq "unknown"', 'externalId eq "ext-ada"', 'externalId eq "EXT-ADA"',
	'externalId eq ""', 'emails.value eq "ada@home.example"', 'emails.value eq " ADA@HOME.example "', 'emails[type eq "work"].value eq "ada@example.com"', 'emails[type eq "work"].value eq "ada@home.example"',
	'emails[ type  eq "WORK" ].value eq "ada@example.com"', 'emails[type eq "home"].value eq "ada@home.example"', 'emails [type eq "work"].value eq "x"', 'emails[type eq "work"] eq "x"', `${userSchema}:userName eq "ada@example.com"`,
	`${userSchema.toUpperCase()}:externalid eq "ext-ada"`, `${enterpriseSchema}:department eq "Notes"`, 'userName eq "ada@example.com" and externalId eq "ext-ada"', 'userName eq "ada@example.com" AND externalId eq "other"',
	'userName eq "a and b"', 'userName eq "a\\" and \\"b"', 'userName eq "a[b"', 'userName eq "ada', "userName eq ada", "userName eq 'ada'", "userName eq true", "userName eq 5", "userName eq null", 'userName eq ["x"]', 'userName eq "x" or userName eq "y"',
	'userName ne "x"', 'userName co "x"', 'userName sw "x"', "userName pr", "userName", "eq", 'eq "x"', 'and userName eq "x"', ' and userName eq "x"', 'userName eq "x" and', 'userName eq "x" and ', 'userName eq "x" and and userName eq "x"',
	'not (userName eq "x")', '(userName eq "x")', 'userName eq"x"', 'userName eq "x" extra', "userName]", "emails[type", 'title eq "Analyst"', 'displayName eq "Ada"', 'name.familyName eq "Lovelace"', 'active eq true', 'userName  gt "a"', 'e2q "x"', 'userName e2q "x"',
	'userName eq "\\u0061da@example.com"', 'userName eq "\\x"', Array(10).fill('userName eq "ada@example.com"').join(" and "), Array(11).fill('userName eq "x"').join(" and "), 'meta.lastModified gt "2020-01-01T00:00:00Z"', 'emails eq "x"', "\u00a0userName\u00a0eq\u00a0\"ada@example.com\"",
];

scenario("scim", "filters of users", async (t) => {
	const call = directory(t);
	t.status(await call("POST", "/Users", rich), 201);
	t.status(await call("POST", "/Users", person("bob@example.com")), 201);
	for (const filter of filters) await call("GET", `/Users${query({ filter, attributes: "userName" })}`, undefined, `filter ${filter}`);
});

scenario("scim", "filters of groups", async (t) => {
	const call = directory(t);
	t.status(await call("POST", "/Groups", { schemas: [groupSchema], displayName: 'R&D "and" more', externalId: "g1" }), 201);
	t.status(await call("POST", "/Groups", { schemas: [groupSchema], displayName: "Sales" }), 201);
	for (const filter of ['displayName eq "R&D \\"and\\" more"', 'displayName eq "SALES"', `${groupSchema}:displayName eq "sales"`, 'externalId eq "g1"', 'externalId eq "G1"', 'id eq "x"', 'userName eq "x"', 'members.value eq "x"', 'members[value eq "x"] eq "y"', 'displayName co "a"', `${userSchema}:displayName eq "sales"`])
		await call("GET", `/Groups${query({ filter })}`, undefined, `filter ${filter}`);
});

scenario("scim", "pages", async (t) => {
	const call = directory(t);
	for (const name of ["a", "b", "c", "d"]) t.status(await call("POST", "/Users", person(`${name}@example.com`)), 201);
	for (const page of ["startIndex=2&count=2", "startIndex=0", "startIndex=-5&count=1", "startIndex=9", "count=0", "count=-1", "count=1000", "count=+1", "count=%201%20", "count=1.5", "count=", "count=abc", "startIndex=99999999999999999999", "startIndex=1&startIndex=2", "count=1&count=2", "filter=a&filter=b"])
		await call("GET", `/Users?attributes=userName&${page}`, undefined, `page ${page}`);
});

const selections = [
	"attributes=userName", "attributes=USERNAME,emails.VALUE", "attributes=name.givenName,name.familyName", "attributes=emails.type,emails.primary", "attributes=id", "attributes=schemas,meta", "attributes=meta.location", "attributes=nothing", "attributes=userName.x",
	`attributes=${userSchema}:userName`, `attributes=${enterpriseSchema}`, `attributes=${enterpriseSchema}:department`, `attributes=${enterpriseSchema}:manager.value`, "attributes=manager", "attributes=manager.value", "attributes=manager.displayName", `attributes=${enterpriseSchema}.department`, `attributes=${userSchema}`,
	"attributes=phoneNumbers", "attributes=phoneNumbers.type", "attributes=phoneNumbers.type.x", "attributes=userName&attributes=displayName", "attributes=", "attributes=,", "attributes=a,,b", "attributes=a%20b", "attributes=%20userName%20,%20id",
	"excludedAttributes=emails", "excludedAttributes=emails.value,name.formatted", "excludedAttributes=emails.value,emails.type,emails.primary", "excludedAttributes=id,schemas,meta", `excludedAttributes=${enterpriseSchema}:manager`, `excludedAttributes=${enterpriseSchema}`, "excludedAttributes=manager.value,name", "excludedAttributes=nothing",
	"attributes=userName&excludedAttributes=emails", "attributes=&excludedAttributes=emails",
];

scenario("scim", "selected attributes", async (t) => {
	const call = directory(t);
	const { id } = t.status(await call("POST", "/Users", rich), 201).body;
	for (const selection of selections) await call("GET", `/Users/${id}?${selection}`, undefined, `Users/x ${selection}`);
	await call("GET", `/Users?${selections[1]}`, undefined, "Users with a selection");
	await call("POST", "/Users?attributes=userName", person("bob@example.com"), "Users with a selection");
	await call("PUT", `/Users/${id}?excludedAttributes=meta,emails`, person("ada@example.com"), "Users/x with a selection");
	await call("PATCH", `/Users/${id}?attributes=title`, { schemas: [patchSchema], Operations: [{ op: "add", path: "title", value: "Lady" }] }, "Users/x with a selection");
	await call("PATCH", `/Users/${id}?attributes=a%20b`, { schemas: [patchSchema], Operations: [{ op: "add", path: "title", value: "x" }] }, "Users/x with a bad selection");
	const group = t.status(await call("POST", "/Groups?attributes=members.value,displayName", { schemas: [groupSchema], displayName: "G", members: [{ value: id }] }, "Groups with a selection"), 201).body;
	for (const selection of ["attributes=members", "attributes=members.display", `attributes=${groupSchema}:displayName`, "excludedAttributes=members", "excludedAttributes=members.value,meta", "attributes=manager"]) {
		await call("GET", `/Groups/${group.id}?${selection}`, undefined, `Groups/x ${selection}`);
		await call("GET", `/Groups?${selection}`, undefined, `Groups ${selection}`);
	}
});

type Operation = Record<string, unknown>;
/** Every list of operations is applied to a user that is complete again before. */
const userPatches: Record<string, Operation[]> = {
	"nothing": [],
	"no op": [{ path: "title", value: "x" }],
	"op in capitals": [{ op: "REPLACE", path: "title", value: "x" }],
	"op of another type": [{ op: 5, path: "title", value: "x" }],
	"null as path": [{ op: "add", path: null, value: { title: "x" } }],
	"path of another type": [{ op: "add", path: 5, value: "x" }],
	"blank path": [{ op: "add", path: "  ", value: { title: "x" } }],
	"path with blanks around it": [{ op: "add", path: " title ", value: "x" }],
	"path in capitals": [{ op: "add", path: "TITLE", value: "x" }],
	"path with core schema": [{ op: "add", path: `${userSchema}:title`, value: "x" }],
	"missing value": [{ op: "add", path: "title" }],
	"missing values": [{ op: "replace", path: "phoneNumbers" }],
	"missing name": [{ op: "replace", path: "displayName" }],
	"wrong type": [{ op: "add", path: "title", value: 5 }],
	"empty text": [{ op: "add", path: "title", value: "  " }],
	"text in a list": [{ op: "add", path: "title", value: ["x"] }],
	"texts in a list": [{ op: "add", path: "title", value: ["x", "y"] }],
	"unknown attribute": [{ op: "add", path: "nickName", value: "x" }],
	"unknown attribute without path": [{ op: "add", value: { nickName: "x" } }],
	"unknown sub-attribute": [{ op: "add", path: "phoneNumbers.x", value: "x" }],
	"path too deep": [{ op: "add", path: "name.givenName.x", value: "x" }],
	"path that ends in a dot": [{ op: "add", path: "name.", value: "x" }],
	"blanks in a path": [{ op: "add", path: "name . givenName", value: "x" }],
	"remove without path": [{ op: "remove" }],
	"remove with value only": [{ op: "remove", value: { title: "x" } }],
	"text without path": [{ op: "add", value: "x" }],
	"list without path": [{ op: "add", value: [{ title: "x" }] }],
	"read-only": [{ op: "add", path: "id", value: "x" }],
	"read-only schemas": [{ op: "remove", path: "schemas" }],
	"read-only meta": [{ op: "replace", path: "meta.location", value: "x" }],
	"read-only without path": [{ op: "add", value: { title: "x", ID: "x" } }],
	"user name": [{ op: "replace", path: "userName", value: " Augusta@Example.com " }],
	"remove the user name": [{ op: "remove", path: "userName" }],
	"empty user name": [{ op: "replace", path: "userName", value: "" }],
	"external id": [{ op: "replace", path: "externalId", value: "ext-2" }],
	"remove the external id": [{ op: "remove", path: "externalid" }],
	"active as text": [{ op: "replace", path: "active", value: "fAlSe" }, { op: "replace", path: `${userSchema}:Active`, value: "TRUE" }],
	"active as other text": [{ op: "replace", path: "active", value: " false" }],
	"active as number": [{ op: "replace", path: "active", value: 0 }],
	"active in a list": [{ op: "replace", path: "active", value: [false] }],
	"remove active": [{ op: "replace", path: "active", value: false }, { op: "remove", path: "active" }],
	"active null": [{ op: "replace", path: "active", value: null }],
	"active null without path": [{ op: "replace", value: { active: null } }],
	"display name": [{ op: "replace", path: "displayName", value: "Lady" }],
	"remove the display name": [{ op: "replace", path: "displayName", value: "Lady" }, { op: "remove", path: "displayName" }],
	"name": [{ op: "replace", path: "name", value: { givenName: "Augusta", FAMILYNAME: "Byron" } }],
	"name with formatted": [{ op: "replace", path: "name", value: { formatted: "A. Byron", givenName: "Augusta" } }],
	"name with unknown part": [{ op: "replace", path: "name", value: { nickName: "x" } }],
	"name with wrong type": [{ op: "replace", path: "name", value: { givenName: 5 } }],
	"name as text": [{ op: "replace", path: "name", value: "x" }],
	"name in a list": [{ op: "replace", path: "name", value: [{ givenName: "x" }] }],
	"remove the name": [{ op: "remove", path: "name" }],
	"parts of the name": [{ op: "add", path: "name.givenName", value: "A" }, { op: "remove", path: "name.familyName" }, { op: "add", path: "name.middleName", value: "B" }, { op: "remove", path: "name.honorificPrefix" }, { op: "add", path: "name.honorificSuffix", value: "II" }],
	"remove the formatted name": [{ op: "replace", path: "name.formatted", value: "X" }, { op: "remove", path: "name.formatted" }],
	"formatted name follows": [{ op: "replace", path: "name.formatted", value: "New" }],
	"formatted name does not follow": [{ op: "replace", path: "displayName", value: "Own" }, { op: "replace", path: "name.formatted", value: "New" }],
	"formatted, then display name": [{ op: "replace", value: { "name.formatted": "New", displayName: "Own" } }],
	"null in the name": [{ op: "replace", path: "name", value: { middleName: null, givenName: "A", formatted: null } }],
	"only null in the name": [{ op: "replace", path: "name", value: { middleName: null } }],
	"empty name": [{ op: "replace", path: "name", value: {} }],
	"name null": [{ op: "replace", path: "name", value: null }],
	"add emails": [{ op: "add", path: "emails", value: [{ value: "New@Example.com", type: "other" }, { value: "ADA@example.com", type: "WORK" }] }],
	"add a primary email": [{ op: "add", path: "emails", value: [{ value: "new@example.com", primary: true }] }],
	"add an email with a known type": [{ op: "add", path: "emails", value: [{ value: "new@example.com", type: "work" }] }],
	"add two primary emails": [{ op: "add", path: "emails", value: [{ value: "a@example.com", primary: true }, { value: "b@example.com", primary: true }] }],
	"add an email twice": [{ op: "add", path: "emails", value: [{ value: "a@example.com", type: "x" }, { value: "A@example.com", type: "X", primary: true }] }],
	"add no email": [{ op: "add", path: "emails", value: [] }],
	"add an email as object": [{ op: "add", path: "emails", value: { value: "a@example.com" } }],
	"add a bad email": [{ op: "add", path: "emails", value: [{ value: "nope" }] }],
	"replace emails": [{ op: "replace", path: "emails", value: [{ value: "one@example.com" }, { value: "two@example.com", type: "work" }] }],
	"replace emails, primary as text": [{ op: "replace", path: "emails", value: [{ value: "one@example.com" }, { value: "two@example.com", type: "work", primary: "False" }, { value: "three@example.com", type: "x", primary: "TRUE" }] }],
	"replace emails, same type": [{ op: "replace", path: "emails", value: [{ value: "one@example.com", type: "a" }, { value: "two@example.com", type: "A" }] }],
	"replace emails, same value": [{ op: "replace", path: "emails", value: [{ value: "one@example.com" }, { value: "ONE@example.com" }] }],
	"replace emails with null in them": [{ op: "replace", path: "emails", value: [{ value: "one@example.com", type: null, primary: null }] }],
	"emails null": [{ op: "replace", path: "emails", value: null }],
	"remove emails": [{ op: "remove", path: "emails" }],
	"all addresses": [{ op: "replace", path: "emails.value", value: "all@example.com" }],
	"all addresses, bad": [{ op: "replace", path: "emails.value", value: ["x@example.com"] }],
	"remove all addresses": [{ op: "remove", path: "emails.value" }],
	"work address": [{ op: "replace", path: 'emails[type eq "work"].value', value: "Work@Example.com" }],
	"work address, blanks": [{ op: "replace", path: 'EMAILS [ type  eq "Work" ] . value', value: "work@example.com" }],
	"new address": [{ op: "add", path: 'emails[type eq "other"].value', value: "other@example.com" }],
	"remove an address": [{ op: "remove", path: 'emails[type eq "work"].value' }],
	"remove an unknown address": [{ op: "remove", path: 'emails[type eq "other"].value' }],
	"remove every address": [{ op: "remove", path: 'emails[type eq "work"].value' }, { op: "remove", path: 'emails[type eq "home"].value' }],
	"primary address": [{ op: "replace", path: "emails[primary eq true].value", value: "p@example.com" }],
	"primary address, quoted": [{ op: "replace", path: 'emails[primary eq "True"].value', value: "p@example.com" }],
	"remove the primary address": [{ op: "remove", path: "emails[primary eq true].value" }],
	"other addresses": [{ op: "replace", path: "emails[primary eq false].value", value: "p@example.com" }],
	"address by value": [{ op: "replace", path: 'emails[value eq "ada@home.example"].type', value: "x" }],
	"type of an address": [{ op: "replace", path: 'emails[type eq "home"].type', value: "x" }],
	"whole address": [{ op: "replace", path: 'emails[type eq "home"]', value: { value: "x@example.com" } }],
	"type of all addresses": [{ op: "replace", path: "emails.type", value: "x" }],
	"scalars": [{ op: "add", path: "userType", value: "Guest" }, { op: "remove", path: "locale" }, { op: "replace", path: "timezone", value: ["UTC"] }, { op: "replace", path: "preferredLanguage", value: null }],
	"add phones": [{ op: "add", path: "phoneNumbers", value: [{ value: "+1", type: "fax" }] }],
	"add a phone as object": [{ op: "add", path: "phoneNumbers", value: { value: "+1", type: "Fax", primary: true } }],
	"add a phone as text": [{ op: "add", path: "phoneNumbers", value: "+1" }],
	"add a phone with a known type": [{ op: "add", path: "phoneNumbers", value: [{ value: "+1", type: "WORK" }] }],
	"add two primary phones": [{ op: "add", path: "phoneNumbers", value: [{ value: "+1", primary: true }, { value: "+2", primary: true }] }],
	"replace phones": [{ op: "replace", path: "phoneNumbers", value: [{ value: "+1" }] }],
	"empty phones": [{ op: "replace", path: "phoneNumbers", value: [] }],
	"remove phones": [{ op: "remove", path: "phoneNumbers" }],
	"too many phones": [{ op: "replace", path: "phoneNumbers", value: Array.from({ length: 11 }, (_, i) => ({ value: `+${i}` })) }],
	"phone by type": [{ op: "replace", path: 'phoneNumbers[type eq "mobile"].value', value: "+9" }],
	"phone by unknown type": [{ op: "replace", path: 'phoneNumbers[type eq "Fax"].value', value: "+9" }],
	"phone by unknown type, whole": [{ op: "add", path: 'phoneNumbers[type eq "fax"]', value: { value: "+9", primary: true } }],
	"phone by unknown type, only null": [{ op: "add", path: 'phoneNumbers[type eq "fax"]', value: { value: null } }],
	"phone by unknown type, two": [{ op: "add", path: 'phoneNumbers[type eq "fax"]', value: [{ value: "1" }, { value: "2" }] }],
	"phone by type, whole": [{ op: "replace", path: 'phoneNumbers[type eq "mobile"]', value: { value: "+9", primary: "true" } }],
	"phone by type, null in it": [{ op: "replace", path: 'phoneNumbers[type eq "work"]', value: { primary: null, value: "+9", type: "office" } }],
	"phone by type, in a list": [{ op: "replace", path: 'phoneNumbers[type eq "mobile"]', value: [{ value: "+9" }] }],
	"phone by type, two": [{ op: "replace", path: 'phoneNumbers[type eq "mobile"]', value: [{ value: "+9" }, { value: "+8" }] }],
	"phone by type, text": [{ op: "replace", path: 'phoneNumbers[type eq "mobile"]', value: "+9" }],
	"remove a phone": [{ op: "remove", path: 'phoneNumbers[type eq "mobile"]' }],
	"remove an unknown phone": [{ op: "remove", path: 'phoneNumbers[type eq "fax"]' }],
	"remove the value of a phone": [{ op: "remove", path: 'phoneNumbers[type eq "mobile"].value' }],
	"remove the type of a phone": [{ op: "remove", path: 'phoneNumbers[type eq "mobile"].type' }],
	"make a phone primary": [{ op: "replace", path: 'phoneNumbers[type eq "mobile"].primary', value: "True" }],
	"make a new phone primary": [{ op: "replace", path: 'phoneNumbers[type eq "fax"].primary', value: true }],
	"primary phone": [{ op: "replace", path: "phoneNumbers[primary eq true].value", value: "+7" }],
	"other phones": [{ op: "replace", path: "phoneNumbers[primary eq false].value", value: "+7" }],
	"no primary role": [{ op: "replace", path: 'roles[primary eq "True"].value', value: "boss" }],
	"value of all roles": [{ op: "replace", path: "roles.value", value: "boss" }],
	"value of no role": [{ op: "remove", path: "roles" }, { op: "replace", path: "roles.value", value: "boss" }],
	"null in new roles": [{ op: "add", path: "roles", value: [{ value: "x", display: null }] }],
	"role null in a list": [{ op: "add", path: "roles", value: [null] }],
	"address part": [{ op: "replace", path: 'addresses[type eq "work"].country', value: "FR" }],
	"address without content": [{ op: "add", path: "addresses", value: [{ type: "home" }] }],
	"selector on a single value": [{ op: "replace", path: 'title[type eq "x"]', value: "x" }],
	"selector with another operator": [{ op: "replace", path: 'phoneNumbers[type ne "work"].value', value: "x" }],
	"selector without quotes": [{ op: "replace", path: "phoneNumbers[type eq work].value", value: "x" }],
	"selector with two conditions": [{ op: "replace", path: 'phoneNumbers[type eq "work" and primary eq true].value', value: "x" }],
	"unterminated selector": [{ op: "replace", path: 'phoneNumbers[type eq "work"', value: "x" }],
	"department": [{ op: "replace", path: `${enterpriseSchema}:department`, value: "Poetry" }],
	"department in a list": [{ op: "replace", path: `${enterpriseSchema}:department`, value: ["Poetry"] }],
	"remove the department": [{ op: "remove", path: `${enterpriseSchema.toLowerCase()}:Department` }],
	"department null": [{ op: "add", path: `${enterpriseSchema}:department`, value: null }],
	"department with the other schema": [{ op: "add", path: `${userSchema}:department`, value: "x" }],
	"unknown employee attribute": [{ op: "add", path: `${enterpriseSchema}:salary`, value: "x" }],
	"enterprise alias": [{ op: "replace", path: "enterprise", value: { department: null, division: "D" } }, { op: "add", path: "enterprise.costCenter", value: "C2" }],
	"extension": [{ op: "add", path: enterpriseSchema, value: { department: "Poetry", manager: { value: "byron" } } }],
	"extension, only null": [{ op: "add", path: enterpriseSchema, value: { department: null, costCenter: null } }],
	"extension, empty": [{ op: "add", path: enterpriseSchema, value: {} }],
	"extension, unknown attribute": [{ op: "add", path: enterpriseSchema, value: { salary: "x" } }],
	"extension, wrong type": [{ op: "add", path: enterpriseSchema, value: { department: 5 } }],
	"extension, text": [{ op: "add", path: enterpriseSchema, value: "x" }],
	"remove the extension": [{ op: "remove", path: enterpriseSchema }],
	"extension without path": [{ op: "replace", value: { [enterpriseSchema.toUpperCase()]: { DEPARTMENT: "Poetry" }, [`${enterpriseSchema}:division`]: "D" } }],
	"empty the extension": ["employeeNumber", "costCenter", "organization", "division", "department", "manager"].map((name) => ({ op: "remove", path: `${enterpriseSchema}:${name}` })),
	"manager as text": [{ op: "replace", path: "manager", value: "byron" }],
	"manager as object": [{ op: "replace", path: `${enterpriseSchema}:manager`, value: { value: "byron", displayName: "B" } }],
	"manager in a list": [{ op: "replace", path: "manager", value: [{ value: "byron" }] }],
	"manager empty": [{ op: "replace", path: "manager", value: "" }],
	"manager without content": [{ op: "replace", path: "manager", value: { displayName: "B" } }],
	"manager null in it": [{ op: "replace", path: "manager", value: { $ref: null, value: "byron" } }],
	"manager null": [{ op: "replace", path: "manager", value: null }],
	"manager wrong": [{ op: "replace", path: "manager", value: 5 }],
	"manager value": [{ op: "replace", path: "manager.value", value: "byron" }, { op: "remove", path: "manager.$ref" }],
	"remove both parts of the manager": [{ op: "remove", path: "manager.value" }, { op: "remove", path: "manager.$ref" }],
	"manager display name": [{ op: "replace", path: "manager.displayName", value: "B" }],
	"manager display name null": [{ op: "replace", path: "manager.displayName", value: null }],
	"manager without path": [{ op: "replace", value: { Manager: { VALUE: "byron" } } }],
	"Entra, flat keys": [{ op: "Replace", value: { "name.givenName": "A", 'emails[type eq "work"].value': "w@example.com", active: "True", [`${enterpriseSchema}:department`]: "P" } }],
	"same attribute twice": [{ op: "replace", value: { title: "a", Title: "b" } }],
	"same sub-attribute twice": [{ op: "replace", path: "name", value: { givenName: "a", givenname: "b" } }],
	"null without path": [{ op: "replace", value: { title: null, name: { middleName: null }, phoneNumbers: null, userType: "x", [enterpriseSchema]: { manager: { $ref: null } } } }],
	"user name null": [{ op: "replace", value: { userName: null } }],
	"external id null": [{ op: "replace", value: { externalId: null } }],
	"all or nothing": [{ op: "replace", path: "title", value: "x" }, { op: "replace", path: "nope", value: "x" }],
	"prototype": [{ op: "add", value: { __proto__x: 1 } }],
	"long title": [{ op: "add", path: "title", value: "x".repeat(1025) }],
};

const userPatch = async (t: Context, patches: Record<string, Operation[]>) => {
	const call = directory(t);
	const { id } = t.status(await call("POST", "/Users", rich), 201).body;
	for (const [label, Operations] of Object.entries(patches)) {
		const reply = await call("PATCH", `/Users/${id}`, { schemas: [patchSchema], Operations }, label);
		if (reply.status === 200) t.status(await call("PUT", `/Users/${id}`, rich, "back"), 200);
	}
};
const entries = Object.entries(userPatches);
const part = (from: number, to: number) => Object.fromEntries(entries.slice(from, to));
scenario("scim", "operations on users, part 1", (t) => userPatch(t, part(0, 60)));
scenario("scim", "operations on users, part 2", (t) => userPatch(t, part(60, 115)));
scenario("scim", "operations on users, part 3", (t) => userPatch(t, part(115, entries.length)));

scenario("scim", "what operations store", async (t) => {
	const call = directory(t);
	const { id } = t.status(await call("POST", "/Users", rich), 201).body;
	await call("PATCH", `/Users/${id}`, { schemas: [patchSchema], Operations: [...userPatches["parts of the name"]!, ...userPatches["add a primary email"]!, ...userPatches["phone by unknown type, whole"]!, ...userPatches["manager as text"]!, { op: "remove", path: "title" }] });
	const minimal = t.status(await call("POST", "/Users", person("bob@example.com")), 201).body;
	await call("PATCH", `/Users/${minimal.id}`, { schemas: [patchSchema], Operations: [{ op: "add", path: `${enterpriseSchema}:department`, value: "D" }] });
	await call("PATCH", `/Users/${minimal.id}`, { schemas: [patchSchema], Operations: [{ op: "remove", path: "roles" }] }, "no change");
	const rows = await t.db.rows("scimUser");
	t.observe("documents", rows.map((r) => [r.serializedAttributes, r.serializedEmails]));
	t.observe("keys", rows.map((r) => [r.connectionUserKey.length, r.userNameKey, r.externalIdKey, r.emailValueIndex, r.workEmailValueIndex]));
});

scenario("scim", "bodies of users", async (t) => {
	const call = directory(t);
	const bodies: Record<string, unknown> = {
		"minimal": person("a1@example.com"),
		"name from display name": person("a2@example.com", { displayName: "Ada" }),
		"name from parts": person("a3@example.com", { name: { familyName: "Lovelace" } }),
		"name not an email": person("ada"),
		"name not an email, with emails": person("ada", { emails: [{ value: "a4@example.com" }] }),
		"empty emails": person("a5@example.com", { emails: [] }),
		"capitals": { SCHEMAS: [userSchema], USERNAME: "a6@example.com", Name: { GIVENNAME: "A" }, EMAILS: [{ VALUE: "a6@example.com", Primary: "True" }] },
		"twice": { schemas: [userSchema], userName: "a7@example.com", USERNAME: "x" },
		"null": person("a8@example.com", { title: null, name: { givenName: null }, emails: null, phoneNumbers: [{ value: "1", type: null }], externalId: null }),
		"null in a list": person("a9@example.com", { emails: [null] }),
		"active null": person("a10@example.com", { active: null }),
		"user name null": person("x", { userName: null }),
		"active as text": person("a11@example.com", { active: "FALSE" }),
		"active as other text": person("a12@example.com", { active: "no" }),
		"declared extension": person("a13@example.com", { schemas: [enterpriseSchema, userSchema] }),
		"undeclared extension": person("a14@example.com", { [enterpriseSchema]: { department: "x" } }),
		"empty extension": person("a15@example.com", { schemas: [userSchema, enterpriseSchema], [enterpriseSchema]: {} }),
		"extension of null": person("a16@example.com", { schemas: [userSchema, enterpriseSchema], [enterpriseSchema]: { department: null } }),
		"manager as text": person("a17@example.com", { schemas: [userSchema, enterpriseSchema], [enterpriseSchema]: { manager: "m" } }),
		"manager in a list": person("a18@example.com", { schemas: [userSchema, enterpriseSchema], [enterpriseSchema]: { manager: [{ $ref: "m" }] } }),
		"manager without content": person("a19@example.com", { schemas: [userSchema, enterpriseSchema], [enterpriseSchema]: { manager: { displayName: "m" } } }),
		"manager wrong": person("a20@example.com", { schemas: [userSchema, enterpriseSchema], [enterpriseSchema]: { manager: { value: "" } } }),
		"schema twice": person("a21@example.com", { schemas: [userSchema, userSchema] }),
		"unknown schema": person("a22@example.com", { schemas: [userSchema, "urn:x"] }),
		"no schemas": { userName: "a23@example.com" },
		"unknown members": person("a24@example.com", { password: "x", groups: [], nickName: 5, id: "own" }),
		"same types": person("a25@example.com", { phoneNumbers: [{ value: "1", type: "a" }, { value: "2", type: "A " }], roles: [{ value: "1", primary: true }, { value: "2", primary: true }] }),
		"empty address": person("a26@example.com", { addresses: [{ type: "work" }] }),
		"title in a list": person("a27@example.com", { title: ["x"] }),
		"a list": [person("a28@example.com")],
		"a text": "x",
		"blanks": person("  a29@example.com ", { displayName: " A ", externalId: " e " }),
		"too large": person("a30@example.com", { addresses: Array.from({ length: 10 }, (_, i) => ({ formatted: "x".repeat(1024), streetAddress: "x".repeat(1024), locality: "x".repeat(256), type: `${i}` })), roles: Array.from({ length: 10 }, (_, i) => ({ value: "x".repeat(1024), display: "x".repeat(1024), type: `${i}` })), entitlements: Array.from({ length: 10 }, (_, i) => ({ value: "x".repeat(1024), display: "x".repeat(1024), type: `${i}` })) }),
		"with the marker for groups": person("a31@example.com", { schemas: [userSchema, entraGroupSchema] }),
	};
	for (const [label, body] of Object.entries(bodies)) await call("POST", "/Users", body, label);
	t.observe("documents", (await t.db.rows("scimUser")).map((r) => r.serializedAttributes));
});

scenario("scim", "media types and malformed bodies", async (t) => {
	const browser = t.browser();
	const send = (method: string, path: string, body: string | undefined, type: string | null, label: string) => browser.request(`/scim/v2${path}`, { method, body, label, headers: { ...machine, authorization: `Bearer ${scimToken}`, "content-type": type } });
	const body = JSON.stringify(person("ada@example.com"));
	await send("POST", "/Users", body, "text/plain", "text");
	await send("POST", "/Users", body, "application/xml", "xml");
	await send("POST", "/Users", body, "Application/JSON; charset=utf-8", "json");
	await send("POST", "/Users", "{", "application/scim+json", "broken");
	await send("POST", "/Users", "", "application/scim+json", "empty");
	await send("POST", "/Users", "null", "application/scim+json", "null");
	await send("PATCH", "/Users/x", "[]", "application/scim+json", "a list");
	await send("POST", "/Nope", body, "text/plain", "unknown path, text");
	await send("POST", "/Nope", body, "application/json", "unknown path");
	await send("PATCH", "/Users", body, "application/json", "patch the collection");
	await send("DELETE", "/Users", undefined, null, "delete the collection");
	await send("GET", "/Users/", undefined, null, "slash at the end");
	await send("GET", `/Schemas/${encodeURIComponent(userSchema)}`, undefined, null, "schema, escaped");
	await send("GET", `/Schemas/${enterpriseSchema}`, undefined, null, "enterprise schema");
	await send("GET", `/Schemas/${groupSchema}`, undefined, null, "group schema");
	await send("GET", "/ResourceTypes/Group", undefined, null, "resource type");
	await send("GET", "/ResourceTypes/user", undefined, null, "resource type, wrong case");
});

const groupPatches = (ids: string[], id: string): Record<string, Operation[]> => ({
	"nothing": [],
	"add as object": [{ op: "add", path: "members", value: { value: ids[1] } }],
	"add with type": [{ op: "add", path: "MEMBERS", value: [{ VALUE: ids[1], Type: "user", display: "x" }] }],
	"add a group": [{ op: "add", path: "members", value: [{ value: ids[1], type: "Group" }] }],
	"add nobody": [{ op: "add", path: "members", value: [] }],
	"add an unknown user": [{ op: "add", path: "members", value: [{ value: "x" }] }],
	"add without value": [{ op: "add", path: "members" }],
	"add null": [{ op: "add", path: "members", value: null }],
	"add a text": [{ op: "add", path: "members", value: [ids[1]] }],
	"add a blank id": [{ op: "add", path: "members", value: [{ value: " " }] }],
	"add twice and remove": [{ op: "add", path: "members", value: [{ value: ids[1] }, { value: ids[1] }] }, { op: "remove", path: `members[value eq "${ids[1]}"]` }],
	"remove an unknown user": [{ op: "remove", path: 'members[value eq "x"]' }],
	"remove by list": [{ op: "remove", path: "members", value: [{ value: ids[0] }] }],
	"remove by null": [{ op: "remove", path: "members", value: null }],
	"remove with blanks": [{ op: "remove", path: `Members [ Value  EQ "${ids[0]}" ]` }],
	"remove by type": [{ op: "remove", path: 'members[type eq "User"]' }],
	"remove with sub-attribute": [{ op: "remove", path: `members[value eq "${ids[0]}"].display` }],
	"remove an empty id": [{ op: "remove", path: 'members[value eq ""]' }],
	"replace a member": [{ op: "replace", path: `members[value eq "${ids[0]}"]`, value: { value: ids[1] } }],
	"replace members": [{ op: "replace", path: `${groupSchema}:members`, value: [{ value: ids[1] }] }],
	"replace members with nobody": [{ op: "replace", path: "members", value: [] }],
	"remove all, then add": [{ op: "remove", path: "members" }, { op: "add", path: "members", value: [{ value: ids[1] }] }],
	"rename": [{ op: "replace", path: "displayName", value: ["Renamed"] }],
	"rename to nothing": [{ op: "replace", path: "displayName", value: " " }],
	"remove the name": [{ op: "remove", path: "displayName" }],
	"name null": [{ op: "replace", path: "displayName", value: null }],
	"external id": [{ op: "add", path: "externalId", value: "g2" }],
	"remove the external id": [{ op: "remove", path: "externalId" }],
	"external id null": [{ op: "replace", value: { externalId: null } }],
	"Okta, with id": [{ op: "replace", value: { id, displayName: "Renamed" } }],
	"another id": [{ op: "replace", value: { id: "x", displayName: "Renamed" } }],
	"id by path": [{ op: "replace", path: "id", value: id }],
	"schemas and meta": [{ op: "replace", value: { schemas: [], meta: null, displayName: "Renamed" } }],
	"schemas by path": [{ op: "replace", path: "schemas", value: [] }],
	"members without path": [{ op: "add", value: { members: [{ value: ids[1] }] } }],
	"replace members without path": [{ op: "replace", value: { Members: [{ value: ids[1], type: null }], externalId: "g3" } }],
	"members null without path": [{ op: "replace", value: { members: null } }],
	"remove without path": [{ op: "remove" }],
	"text without path": [{ op: "add", value: "x" }],
	"unknown path": [{ op: "add", path: "description", value: "x" }],
	"unknown without path": [{ op: "add", value: { description: "x" } }],
	"all or nothing": [{ op: "remove", path: "members" }, { op: "add", path: "nope", value: "x" }],
	"twice": [{ op: "replace", value: { displayName: "a", DisplayName: "b" } }],
});

scenario("scim", "operations on groups", async (t) => {
	const call = directory(t);
	const ids: string[] = [];
	for (const name of ["ada", "bob"]) ids.push(t.status(await call("POST", "/Users", person(`${name}@example.com`)), 201).body.id);
	const group = { schemas: [groupSchema], displayName: "Engineers", externalId: "g1", members: [{ value: ids[0] }] };
	const { id } = t.status(await call("POST", "/Groups", group), 201).body;
	t.status(await call("POST", "/Groups", { schemas: [groupSchema], displayName: "Taken", externalId: "taken" }), 201);
	for (const [label, Operations] of Object.entries(groupPatches(ids, id))) {
		const reply = await call("PATCH", `/Groups/${id}`, { schemas: [patchSchema], Operations }, label);
		if (reply.status === 200) t.status(await call("PUT", `/Groups/${id}`, group, "back"), 200);
	}
	await call("PATCH", `/Groups/${id}`, { schemas: [patchSchema], Operations: [{ op: "replace", path: "displayName", value: "TAKEN" }] }, "taken name");
	await call("PATCH", `/Groups/${id}`, { schemas: [patchSchema], Operations: [{ op: "replace", path: "externalId", value: "taken" }] }, "taken external id");
	await call("PUT", `/Groups/${id}`, { ...group, displayName: "taken" }, "taken name");
	const other = directory(t, `other-${scimToken}`);
	await other("PATCH", `/Groups/${id}`, { schemas: [patchSchema], Operations: [] }, "of another connection");
	await other("DELETE", `/Groups/${id}`, undefined, "of another connection");
	await other("POST", "/Groups", { ...group, externalId: "g1" }, "with a member of another connection");
	await call("PATCH", "/Groups/unknown", { schemas: [patchSchema], Operations: [] }, "unknown");
	await call("PATCH", `/Groups/${id}`, { schemas: [groupSchema], Operations: [] }, "wrong schema");
	for (const [label, body] of Object.entries({ "no schemas": { displayName: "x" }, "two schemas": { schemas: [groupSchema, userSchema], displayName: "x" }, "enterprise schema": { schemas: [groupSchema, enterpriseSchema], displayName: "x" }, "blank name": { schemas: [groupSchema], displayName: " " }, "nested group": { ...group, displayName: "x", externalId: "x", members: [{ value: ids[0], type: "Group" }] }, "blank member": { ...group, displayName: "y", externalId: "y", members: [{ value: " " }] }, "marker": { schemas: [groupSchema, entraGroupSchema], displayName: "z" }, "marker with attributes": { schemas: [groupSchema], displayName: "z", [entraGroupSchema]: {} }, "null": { schemas: [groupSchema], displayName: "n", externalId: null, members: null }, "capitals": { Schemas: [groupSchema], DISPLAYNAME: "c", MEMBERS: [{ VALUE: ids[0], $REF: "x" }] } }))
		await call("POST", "/Groups", body, label);
});

scenario("scim-access", "roles and lifecycle", async (t) => {
	const okta = directory(t);
	const entra = directory(t, `entra-${scimToken}`);
	const { user } = await t.signUp(t.browser(), "carol@example.com", "Carol");
	const id = t.status(await okta("POST", "/Users", person("carol.scim@example.com", { externalId: `manage:${user.id}`, displayName: "Carol by Okta" })), 201).body.id;
	t.observe("profile", (await t.db.rows("user")).map((u) => [u.email, u.name, Boolean(u.emailVerified)]));
	await entra("POST", "/Users", person("carol@entra.example", { externalId: `manage:${user.id}` }), "a second one that manages the profile");
	const second = t.status(await entra("POST", "/Users", person("carol@entra.example", { externalId: `preserve:${user.id}` })), 201).body.id;
	await okta("POST", "/Users", person("other@example.com", { externalId: `preserve:${user.id}` }), "the same user again");
	await okta("POST", "/Users", person("ghost@example.com", { externalId: "preserve:unknown" }), "an unknown user");
	const admins = t.status(await okta("POST", "/Groups", { schemas: [groupSchema], displayName: "Admins", members: [{ value: id }] }), 201).body.id;
	t.status(await entra("POST", "/Groups", { schemas: [entraGroupSchema, groupSchema], displayName: "Staff", externalId: "staff", members: [{ value: second }] }), 201);
	await okta("POST", "/Groups", { schemas: [entraGroupSchema, groupSchema, entraGroupSchema], displayName: "x" }, "marker twice");
	await okta("PUT", `/Groups/${admins}`, { schemas: [entraGroupSchema, groupSchema], displayName: "x" }, "marker in another request");
	t.observe("grants", (await t.db.rows("scimProjectionGrant")).map((g) => [g.connectionId, g.sourceKind, g.sourceValue, g.role]).sort());
	await okta("PATCH", `/Groups/${admins}`, { schemas: [patchSchema], Operations: [{ op: "replace", path: "displayName", value: "Users" }] }, "rename");
	await okta("PATCH", `/Users/${id}`, { schemas: [patchSchema], Operations: [{ op: "replace", path: "active", value: false }] }, "deactivate in one");
	t.observe("sessions", (await t.db.rows("session")).length);
	await entra("PATCH", `/Users/${second}`, { schemas: [patchSchema], Operations: [{ op: "replace", path: "active", value: false }] }, "deactivate in both");
	t.observe("sessions", (await t.db.rows("session")).length);
	t.observe("grants", (await t.db.rows("scimProjectionGrant")).length);
	await okta("POST", "/Users", person("carol.new@example.com", { externalId: `manage:${user.id}` }), "again while inactive");
	t.status(await okta("DELETE", `/Users/${id}`), 204);
	t.observe("tombstones", (await t.db.rows("scimIdentityTombstone")).map((r) => [r.externalId === `manage:${user.id}`, r.profile]));
	await okta("POST", "/Users", person("carol.back@example.com", { externalId: `manage:${user.id}` }), "again after deletion");
	t.observe("profile", (await t.db.rows("user")).map((u) => [u.email, u.name]));
	await t.call("reconcileSCIMProjection", { body: { provisioningDomainId: "acme" } });
	await t.call("decommissionSCIMConnection", { body: { connectionId: "okta", provisioningDomainId: "acme" } });
	await t.call("decommissionSCIMConnection", { body: { connectionId: "okta" } });
	await t.call("decommissionSCIMConnection", { body: { connectionId: "never-used", provisioningDomainId: "acme" } });
	await t.call("decommissionSCIMConnection", { body: { connectionId: " " } });
	await okta("GET", "/Users", undefined, "after decommissioning");
	await entra("GET", "/Users", undefined, "of the other connection");
});

scenario("scim-access", "tokens of the application", async (t) => {
	const tenant = directory(t, "tenant-token");
	const { id } = t.status(await tenant("POST", "/Users", person("ada@example.com")), 201).body;
	await tenant("GET", `/Users/${id}`);
	await tenant("GET", "/Groups", undefined, "without the scope");
	for (const token of ["okta-token", "foreign-token", "expired-token", "unknown-token", "ba_scim_credential_x.y"]) {
		await directory(t, token)("GET", "/Users", undefined, `with ${token}`);
		await directory(t, token)("DELETE", `/Users/${id}`, undefined, `with ${token}`);
	}
	for (const authorization of ["bearer tenant-token", "Bearer  tenant-token", "Bearertenant-token", "Token tenant-token", "Bearer tenant-token x"]) await t.browser().request("/scim/v2/Users", { headers: { ...machine, authorization }, label: authorization });
});

scenario("scim", "conflicts between users", async (t) => {
	const call = directory(t);
	await t.signUp(t.browser(), "carol@example.com");
	const ada = t.status(await call("POST", "/Users", person("ada@example.com", { externalId: "a" })), 201).body.id;
	const bob = t.status(await call("POST", "/Users", person("bob@example.com", { externalId: "b" })), 201).body.id;
	await call("POST", "/Users", person("ADA@example.com"), "user name");
	await call("POST", "/Users", person("x@example.com", { externalId: "a" }), "external id of an active user");
	await call("POST", "/Users", person("x@example.com", { emails: [{ value: "Carol@example.com" }] }), "address");
	await call("PUT", `/Users/${bob}`, person("ada@example.com"), "user name");
	await call("PUT", `/Users/${bob}`, person("bob@example.com", { externalId: "a" }), "external id");
	await call("PUT", `/Users/${bob}`, person("bob@example.com", { emails: [{ value: "carol@example.com" }] }), "address");
	const patch = (id: string, label: string, ...Operations: Operation[]) => call("PATCH", `/Users/${id}`, { schemas: [patchSchema], Operations }, label);
	await patch(bob, "user name", { op: "replace", path: "userName", value: "ada@example.com" });
	await patch(bob, "external id", { op: "replace", path: "externalId", value: "a" });
	await patch(bob, "address", { op: "replace", path: "emails.value", value: "ada@example.com" });
	await patch(ada, "deactivate", { op: "replace", path: "active", value: "False" });
	await call("POST", "/Users", person("bob@example.com", { externalId: "a" }), "revive with the name of another");
	await call("POST", "/Users", person("ada.new@example.com", { externalId: "a", active: false, title: "Back" }), "revive");
	await patch("unknown", "unknown", { op: "add", path: "title", value: "x" });
	await call("PUT", "/Users/unknown", person("y@example.com"), "unknown");
	const other = directory(t, `other-${scimToken}`);
	await other("PATCH", `/Users/${ada}`, { schemas: [patchSchema], Operations: [] }, "of another connection");
	await other("DELETE", `/Users/${ada}`, undefined, "of another connection");
	await other("POST", "/Users", person("ada@example.com", { externalId: "a", emails: [{ value: "ada@other.example" }] }), "the same in another connection");
});

interop("scim", "a directory changes servers", async (t) => {
	const first = directory(t.first);
	const second = directory(t.second);
	const { id } = t.status(await first("POST", "/Users", rich), 201).body;
	const group = t.status(await second("POST", "/Groups", { schemas: [groupSchema], displayName: "Engineers", members: [{ value: id }] }), 201).body;
	await second("GET", `/Users${query({ filter: 'userName eq "ada@example.com"' })}`, undefined, "found by name");
	await second("GET", `/Users${query({ filter: 'emails.value eq "ada@home.example"' })}`, undefined, "found by address");
	t.status(await second("PATCH", `/Users/${id}`, { schemas: [patchSchema], Operations: [{ op: "replace", path: "title", value: "Lady" }, { op: "replace", path: "manager", value: "byron" }] }), 200);
	await first("GET", `/Users/${id}`);
	await second("PATCH", `/Users/${id}`, { schemas: [patchSchema], Operations: [{ op: "replace", path: "title", value: "Lady" }] }, "no change");
	await first("PATCH", `/Groups/${group.id}`, { schemas: [patchSchema], Operations: [{ op: "add", path: "members", value: [{ value: id }] }] }, "no change");
	t.status(await second("DELETE", `/Users/${id}`), 204);
	await first("GET", `/Groups/${group.id}`);
	const again = t.status(await first("POST", "/Users", rich), 201).body;
	t.check(again.id !== id, "a new resource");
	t.observe("one user", (await t.db.rows("user")).length);
});

interop("scim-managed", "a credential works on both servers", async (t) => {
	const expiresAt = new Date(t.now() + 86_400_000).toISOString();
	const created = await t.first.call("createSCIMManagedConnection", { body: { actorId: "admin", creationRequestId: "creation-request-0002", provisioningDomainId: "acme", scopes: ["scim.users.read", "scim.users.write"], expiresAt } });
	t.status(created, 200);
	const { connectionId, provisioningDomainId } = created.body.connection;
	const reference = { connectionId, provisioningDomainId };
	t.status(await directory(t.second, created.body.token)("POST", "/Users", person("ada@example.com")), 201);
	const rotated = await t.second.call("rotateSCIMManagedCredential", { body: { ...reference, actorId: "admin", scopes: ["scim.users.read"], expiresAt } });
	await directory(t.first, rotated.body.token)("GET", "/Users");
	await t.second.call("revokeSCIMManagedCredential", { body: { ...reference, actorId: "admin", credentialId: created.body.credential.credentialId } });
	await directory(t.first, created.body.token)("GET", "/Users", undefined, "with a revoked credential");
	await t.first.call("listSCIMManagedConnectionEvents", { body: { ...reference, limit: 2, offset: 1 } });
	await t.second.call("listSCIMManagedConnectionEvents", { body: { ...reference, sortDirection: "asc", limit: 2 } });
	await t.second.call("decommissionSCIMManagedConnection", { body: { ...reference, actorId: "root" } });
	await t.first.call("decommissionSCIMManagedConnection", { body: { ...reference, actorId: "root" } });
	await directory(t.first, rotated.body.token)("GET", "/Users", undefined, "after decommissioning");
});
