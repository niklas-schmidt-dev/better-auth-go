import { scenario } from "../src/scenario.ts";

// Every step compares the whole document, so there is no scenario per endpoint.
// plugins-tokens.ts opens the document and the page of the other configurations.
for (const config of ["open-api", "open-api-plugins", "open-api-more"]) {
	scenario(config, "from the server and at other paths", async (t) => {
		t.status(await t.call("generateOpenAPISchema"), 200);
		await t.browser().open(config === "open-api-plugins" ? "/reference" : "/docs", { label: "no page" });
	});
}

scenario("open-api-more", "document and reference page", async (t) => {
	const browser = t.browser();
	const reply = t.status(await browser.request("/open-api/generate-schema"), 200);
	t.check(reply.body.openapi === "3.1.1", "a document");
	t.status(await browser.open("/reference"), 200);
});
