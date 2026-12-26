import { type Endpoint, inputs, manifest, methods } from "../src/inputs.ts";
import { scenario } from "../src/scenario.ts";

const core: Record<string, Endpoint> = manifest.core.endpoints;
const social = ["signInSocial", "linkSocialAccount", "callbackOAuth", "getAccessToken", "refreshToken", "accountInfo", "unlinkAccount"];
scenario("basic", "wrong values for every input", (t) => inputs(t, Object.fromEntries(Object.entries(core).filter(([name]) => !social.includes(name)))));
scenario("social", "wrong values for every input", (t) => inputs(t, Object.fromEntries(Object.entries(core).filter(([name]) => social.includes(name)))));
scenario("basic", "every method on every route", (t) => methods(t, core));
