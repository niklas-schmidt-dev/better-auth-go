// Vectors from Node's URL parser and the published upstream packages.
// Regenerate with: node netx/testdata/gen.mjs > netx/testdata/vectors.json
// UPSTREAM_NPM names a node_modules directory with better-auth installed.
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const npm = process.env.UPSTREAM_NPM ?? path.join(os.homedir(), ".cache/better-auth-go/npm/node_modules");
const load = (p) => import(pathToFileURL(path.join(npm, p)).href);
const { classifyHost } = await load("@better-auth/core/dist/utils/host.mjs");
const { isValidIP, normalizeIP, getIPFromHeader, findInvalidTrustedProxies } = await load("@better-auth/core/dist/utils/ip.mjs");
const { appendQueryParams, normalizePathname, isSafeUrlScheme } = await load("@better-auth/core/dist/utils/url.mjs");
const redirect = await load("@better-auth/core/dist/utils/redirect-uri.mjs");
const { matchesOriginPattern } = await load("better-auth/dist/auth/trusted-origins.mjs");
const { wildcardMatch } = await load("better-auth/dist/utils/wildcard.mjs");
const urls = await load("better-auth/dist/utils/url.mjs");
const z = await load("zod/index.js");

let seed = 1;
const rnd = (n) => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 8) % n;
const pick = (a) => a[rnd(a.length)];
const many = (n, f) => Array.from({ length: n }, f);
const uniq = (a) => [...new Map(a.map((x) => [JSON.stringify(x), x])).values()];

// --- URLs ---
const hosts = ["example.com", "EXAMPLE.com", "a.b-c.d_e", "localhost", "127.0.0.1", "0x7f.1", "0x7F000001", "017700000001", "2130706433", "127.1", "127.0.1", "1.2.3.4.5", "256.1.1.1",
	"1.2.3.256", "1.2.3.08", "1.2.3.0x", "0x.0x.0", "4294967295", "4294967296", "foo.0x4", "foo.09", "foo.1.", "1.2.3.4.", "1.2.3.4..", "a..b", ".", "..", "", "a.", "-a-", "xn--nxasmq6b", "xn--a", "xn--", "XN--NXASMQ6B.com",
	"bücher.de", "ｅｖｉｌ.com", "ⓔxample.com", "faß.de", "a\u200db.com", "a\u00adb.com", "\u200d.com", "क्\u200dष.com", "אב.com", "אa.com", "1א.com", "a。b", "１２７.0.0.1", "例え.jp", "a\u0301.com", "ﬀ.com", "%65xample.com", "ex%61mple.com", "%00.com", "a%2fb", "a%40b", "a%zz", "%ff.com", "%E4%BE%8B.jp",
	"[::1]", "[::]", "[1:2:3:4:5:6:7:8]", "[1:0:0:4:0:0:0:8]", "[2001:db8::1]", "[::ffff:1.2.3.4]", "[::1.2.3.4]", "[1::2::3]", "[:1]", "[1:]", "[1:2:3:4:5:6:7::]", "[1:2:3:4:5:6:7::8]", "[::1%25eth0]", "[::1%eth0]", "[::1", "::1]", "[g::1]", "[12345::]", "[::1.2.3]", "[::1.2.3.04]", "[::256.1.1.1]", "[1.2.3.4]", "[::FFFF:0:0]", "[0:0:1:0:0:0:1:0]",
	"a b", "a<b", "a>b", "a^b", "a|b", "a\\b", "a`b", "a{b}", "a\"b", "a'b", "a*b", "a!b", "a$b", "a&b", "a,b;c", "a(b)", "a+b", "a=b", "a~b", "a\u007fb", "a\u0001b", "ẞ.de", "İ.com", "K.com", "\u3002", "a\u2024b", "日本語", "🚀.dev", "ab\ufffdc", "0", "09", "0x", "0xg", "1e3", "00000000000000000000000000000000001"];
const schemes = ["http", "https", "HTTP", "ws", "wss", "ftp", "file", "myapp", "exp", "javascript", "data", "blob:https", "com.example.app", "a+b-c.d", "1a", "a_b", ""];
const seps = ["://", ":/", ":", ":///", ":\\\\", ":/\\", ":////", ":\t//", "//"];
const ports = ["", ":", ":80", ":443", ":21", ":0", ":00080", ":65535", ":65536", ":99999999999", ":a", ":8a", ":-1", ":٣", ": 80"];
const users = ["", "", "", "u@", "u:p@", ":@", "@", "u:@", ":p@", "u:p:q@", "a@b@", "a%40b@", "ü:ñ@", "u'[]|^:/@", "https://evil.com\\@"];
const paths = ["", "/", "/a/b", "/a/../b", "/a/./b", "/..", "/../..", "/a/..", "/.", "/%2e%2e/b", "/a/%2E./b", "/.%2e", "\\a\\..\\b", "/a//b", "//a", "/a b", "/ü", "/a%zzb%2fc", "/a'b\"c<d>e`f{g}h|i^j", "/~!$&()*+,;=:@", "/C:/x", "/C|/x/..", "/\u0000", "/a\tb\nc", "/;p", "/a/", "x", "/.//b", "/..//b", "/[x]", "/\\evil.com"];
const tails = ["", "", "?", "#", "?q=1", "?a b\"<>'`#", "#f g`<>\"{}|\\^", "?ü#ü", "?%zz&x=%41", "?a?b#c#d", "#?x", "?x#", "? #", "?a\\b", "?a^b{c}|d"];
const inputs = [];
for (const h of hosts) for (const s of ["https://", "myapp://"]) inputs.push([s + h]);
for (const h of hosts) inputs.push([`http://u:p@${h}:8080/x`], [`file://${h}/x`]);
for (const s of schemes) for (const sep of seps) for (const h of ["example.com", "h/p", ""]) inputs.push([s + sep + h]);
for (const p of ports) inputs.push([`http://h${p}`], [`https://h${p}/x`], [`x://h${p}`], [`ftp://h${p}`], [`file://h${p}`]);
for (const u of users) inputs.push([`http://${u}h/`], [`x://${u}h/`], [`file://${u}h/`]);
for (const p of paths) for (const s of ["http://h", "x://h", "x:", "file://", "file:", "x://", "http:"]) inputs.push([s + p]);
for (const t of tails) for (const s of ["http://h/p", "x://h/p", "x:opaque", "http://h", "x:o p", "x:a  "]) inputs.push([s + t]);
const bases = ["https://b.example/p/q?r#s", "http://b.example", "file:///C:/d/e", "file://host/d/e", "mailto:a@b", "x://h/p/q", "x:/p/q", "x://h", "https://better-auth.invalid", "ftp://u:p@h:8/a/b/"];
for (const b of bases) for (const r of ["", "x", "/x", "//x", "///x", "?x", "#x", "../x", "../../../x", "./", "..", "\\x", "\\\\x", "/\\x", "https:x", "https:/x", "https:\\x", "HTTPS:x", "http:x", "file:x", "file:/x", "file:C|/x", "C|/x", "/C|/x", "C|", "/D:/x", "x:y", "x:/y", "x:", "mailto:y", " /x ", "/\t/x", "//evil.com:80/a", "//u@evil.com", "javascript:alert(1)", ":x", "1:x", "%2f%2fx", "/..//x", ".//x"]) inputs.push([r, b]);
inputs.push([" https://a.com "], ["\u0000\u001f https://a.com\u0000"], ["\u00a0https://a.com"], ["ht\ntps://a\t.com"], ["https://a.com\u3000"], ["https:a.com"], ["https:/a.com"], ["https:\\a.com"], ["https:/\\a.com\\@b"], ["blob:https://a.com/x"], ["blob:http://a.com:81/x"], ["blob:ftp://a.com/x"], ["blob:file:///x"], ["blob:x"], ["blob:blob:https://a.com/"], ["about:blank"], ["data:text/html,<b> x</b> ?q #f "], ["view-source://h/x"], ["mailto:a@b?subject=x y"], ["javascript:alert('x')//https://a"], ["file:///c|/a/../.."], ["file:///C:/.."], ["file:C:/x"], ["file://localhost/x"], ["file://LOCALHOST"], ["file:////h/x"], ["file:\\\\h\\x"], ["file://C|/x"], ["file:?q"], ["file:#f"], ["x"], ["/x"], [""], ["//x"]);
for (let i = 0; i < 1500; i++) {
	const u = pick(schemes) + pick(seps) + pick(users) + pick(hosts) + pick(ports) + pick(paths) + pick(paths) + pick(tails);
	inputs.push(rnd(4) ? [u] : [u.slice(rnd(12)), pick(bases)]);
}
const parse = ([input, base]) => {
	try {
		const u = new URL(input, base);
		return [u.href, u.username, u.password, u.host, u.port, u.pathname, u.search, u.hash, u.origin];
	} catch {
		return null;
	}
};
const urlVectors = uniq(inputs).filter(([i]) => i.isWellFormed()).map((i) => [i[0], i[1] ?? "", parse(i)]);

// --- hosts and addresses ---
const ipTexts = ["", " ", "1.2.3.4", "01.2.3.4", "1.2.3", "1.2.3.4.5", "256.0.0.1", "::", "::1", "1::", ":1", "1:", ":::", "1:::2", "1::2::3", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1:2:3:4:5:6:7::8", "1::3:4:5:6:7:8",
	"::ffff:1.2.3.4", "::FFFF:1.2.3.4", "::ffff:0102:0304", "0:0:0:0:0:ffff:1.2.3.4", "::ffff:0:1.2.3.4", "::ffff:808:127.0.0.1", "::1.2.3.4", "1.2.3.4::", "::1.2.3.4:5", "64:ff9b::192.0.2.33", "2001:DB8::A", "2001:db8:abcd:ef12:1:2:3:4", "fe80::1%eth0", "[::1]", "::1\n", "::@1\\", "12345::", "g::", "::1.2.3.04", "::1.2.3", "::256.1.1.1", "0000:0000:0000:0000:0000:0000:0000:0001", "00001::", "1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", "::ffff:1.2.3.4.5", "not-an-ip", "0.0.0.0", "255.255.255.255", "1.2.3.4 ", "+1.2.3.4", "1.2.3.-4"];
const rndIP = () => pick([() => many(4, () => pick([0, 1, 10, 100, 127, 169, 172, 192, 198, 203, 224, 254, 255, 16, 168, 88, 99, 18, 19, 51, 113, 2, rnd(256)])).join("."), () => {
	const g = many(8, () => pick(["0", "0", "0", "1", "ffff", "2001", "2002", "db8", "64", "ff9b", "7f00", "a9fe", "fe80", "fc00", "3fff", "5f00", rnd(65536).toString(16)]));
	const at = rnd(8);
	return pick([g.join(":"), `${g.slice(0, at).join(":")}::${g.slice(at + 1 + rnd(3)).join(":")}`]);
}])();
const ips = uniq([...ipTexts, ...many(600, rndIP)]);
const ipVectors = ips.map((ip) => [ip, isValidIP(ip) ? [undefined, 128, 48, 57, -1].map((ipv6Subnet) => normalizeIP(ip, { ipv6Subnet })) : null]);
const hostTexts = uniq([...ipTexts, ...many(500, rndIP), ...many(100, () => `[${rndIP()}]:80`), ...many(60, () => `${rndIP()}:80`), "localhost", "LOCALHOST.", "a.localhost:3", "localhost.evil.com", "xlocalhost", "metadata", "metadata.google.internal..", "Metadata.Goog:80", "instance-data", "instance-data.ec2.internal.", "example.com", "example.com:443", "[::1", "[::1]x", "[example.com]", "::1]", "%", "a%b", "...", ":", ":80", "[]", "[", "]", " x ", "127.0.0.1%x", "2002:7f00:1::", "2002:808:808::", "64:ff9b::808:808", "64:ff9b:0:0:0:0:1:1", "3fff:fff::", "3fff:1000::", "2001:2::", "2001:2:1::", "2001:20::1", "100::1", "fec0::1", "febf::1", "ff::1", "::7f00:1"]);
const hostVectors = hostTexts.map((h) => {
	const c = classifyHost(h);
	return [h, c.kind, c.literal, c.canonical];
});
const proxySets = [[], ["10.0.0.0/8"], ["192.0.2.1"], ["fc00::/7", "10.0.0.0/8"], ["0.0.0.0/0"], ["::/0"], ["::ffff:10.1.0.0/16", "1.2.3.4"]];
const chainParts = ["1.2.3.4", "198.51.100.10", "10.0.0.5", "10.1.9.9", "192.0.2.1", "fc00::1", "2001:db8::1", "::ffff:10.0.0.9", "::ffff:a00:9", "junk", "", " 8.8.8.8 ", "\t9.9.9.9", "1.2.3.4:80"];
const chainVectors = uniq(many(500, () => [many(1 + rnd(4), () => pick(chainParts)).join(pick([",", ", "])), pick(proxySets)])).map(([value, trustedProxies]) => [value, trustedProxies, getIPFromHeader(value, { trustedProxies, ipv6Subnet: 128 })]);
const cidrs = ["10.0.0.5", "10.0.0.0/8", "::1", "fc00::/7", "0.0.0.0/0", "10.0.0./8", "10.0.0.0/8x", "10.0.0.0/33", "10.0.0.0/3.5", "10.0.0.0/", "not-an-ip", "", "/8", "10.0.0.0/08", "10.0.0.0/+8", "10.0.0.0/-1", "::/128", "::/129", "::ffff:1.2.3.4/32", "::ffff:1.2.3.4/104", "10.0.0.0/8/8", "10.0.0.0/99999999999999999999", " 10.0.0.1", "::1%eth0", "[::1]/8", "10.0.0.0/٣"];
const cidrVectors = cidrs.map((c) => [c, findInvalidTrustedProxies([c]).length === 0]);

// --- patterns ---
// Patterns that end with /** are in glob_test.go.
const globs = ["", "*", "**", "?", "/", "/a", "/a/", "/a/*", "/**/b", "**/b", "a/**/b", "a//b", "/a/*/c", "/a*/b?", "a\\*b", "a\\", "a\\\\b", "[a]", "a.b", "a+b", "(a|b)", "a**", "**a", "a**b/c", "/**/", "**/**", "/a/**/**/b", "é?", "^a$", "{a,b}", "a-b"];
const samples = ["", "/", "a", "b", "ab", "axb", "a*b", "a\\b", "a/b", "a//b", "a\\/b", "/a", "/a/", "/a//", "/a/b", "/a/b/", "/a/b/c", "/a/x/c", "/ab/bc", "/x/b", "/x/y/b", "a/x/b", "a/x/y/b", "[a]", "axb.c", "a.b", "a+b", "(a|b)", "aab", "éa", "a\nb", "^a$", "{a,b}", "a-b", "a**", "\\", "//", "a\\"];
const globVectors = [];
for (const g of globs) {
	const m = wildcardMatch(g);
	globVectors.push([g, samples.filter((s) => m(s))]);
}
const patterns = ["https://trusted.com", "https://trusted.com/", "HTTPS://trusted.com", "http://localhost:3000", "https://a.com:443", "trusted.com", "*.example.com", "*", "**", "?.example.com", "https://*.example.com", "https://*", "http*://*.example.com", "https://**.example.com", "*.example.com:8080", "https://*.example.com:*", "10.*", "192.168.*.*", "192.168.*.*:*", "http://192.168.*.*:*", "http://192.168.*", "1?.0.0.1", "*.*.*.*", "[::1]", "http://[::*]", "exp://", "exp://*", "exp://192.168.*.*:*/*", "exp://192.168.*:*/**", "exp://10.0.0.*:*/*", "myapp://", "myapp:/", "myapp:", "myapp://callback", "myapp://callback/", "myapp://host/cb", "myapp://h?st/cb", "myapp://host/c?b", "myapp://host/*", "myapp://*/cb", "MyApp://Host/CB", "myapp:/cb", "myapp://host/a/../cb", "myapp://host/%63b", "myapp://host/cb?x", "myapp://host#f", "file://", "ws://a.com", "*://a.com", "", "http", "://", "my?pp://host", "myapp://user@host", "blob:https://trusted.com"];
const targets = ["https://trusted.com", "https://trusted.com/p?q#f", "https://TRUSTED.com:443", "https://trusted.com.evil.com", "http://trusted.com", "https:\\\\trusted.com", "https:trusted.com", "https://trusted.com@evil.com", "https://evil.com\\@trusted.com", "https://evil.com#trusted.com", "https://trusted.com:8443", "http://localhost:3000/x", "https://a.com", "https://api.example.com", "https://a.b.example.com/x", "http://api.example.com", "https://api.example.com:8080", "https://example.com", "https://evil.com/.example.com", "https://evil.com?.example.com", "malicious.com?.example.com", "x.example.com", "ftp://api.example.com", "https://apiXexample.com", "https://192.168.1.2", "http://192.168.1.20:8080", "http://192.168.attacker.com:8080", "http://192.168.999.999:80", "https://10.0.0.5", "https://10.attacker.com", "https://0x0a.5", "http://[::1]", "http://[::1]:80/x", "exp://10.0.0.29:8081/--/", "exp://192.168.1.100:8081/--/", "exp://192.168.attacker.com:80/--/", "exp://192.168.1.256:8081/", "exp://192.168.010.1:8081/--/", "exp://203.0.113.0:8081/--/", "exp://localhost", "myapp://callback", "myapp://callback/", "MYAPP://CALLBACK/x", "myapp://callback.attacker.tld", "myapp://callback?token=x", "myapp://callback#f", "myapp://callback@evil", "myapp://host/cb", "myapp://host/cb/x", "myapp://host/cbx", "myapp://host/cb/../evil", "myapp://host/cb/%2e%2e/evil", "myapp://host/cb%2f..%2fevil", "myapp://host/x/../cb", "myapp://host/%zz/../cb", "myapp://host/cab", "myapp://host/c/b", "myapp://host/c", "myapp://h/cb", "myapp://host@other/cb", "myapp://user@host/cb", "myapp:/", "myapp://", "myapp:/cb", "myapp:cb", "myapp:///cb", "myapp:", "myapp://host/cb\n", "myapp://host\u0085/cb", "myapp://%68ost/cb", "otherapp://callback", "javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "ws://a.com", "blob:https://trusted.com/x", "", "not a url", "null", " https://trusted.com ", "/", "/dashboard", "/a?b=c@d", "/a+b", "/~x", "/café#p", "/s?next=/a?b", "/c?n=%2Fd", "/#%2f%2fevil.com", "//evil.com", "///evil.com", "/\\evil.com", "/%2f/evil.com", "/%2F/x", "/%5c/x", "/a/%5C/x", "/\u0000x", "/\u007fx", "/\u0085x", "/\tx", "/..%2F..", "/a\\b", "/a?x=\\", "/%zz", "/a//b"];
const originVectors = patterns.map((p) => [p, targets.filter((t) => matchesOriginPattern(t, p)), targets.filter((t) => matchesOriginPattern(t, p, { allowRelativePaths: true }) && t.startsWith("/"))]);
const hostPatterns = ["myapp.com", "MyApp.COM", "localhost:3000", "*.vercel.app", "preview-*.myapp.com", "api?.myapp.com", "https://myapp.com", "http://*.x/y", "*", "", "ftp://a", "**.a.com"];
const hostSamples = ["myapp.com", "MYAPP.com", "localhost:3000", "localhost", "vercel.app", "a.vercel.app", "a.b.vercel.app", "preview-1.myapp.com", "preview-.myapp.com", "api1.myapp.com", "api12.myapp.com", "https://myapp.com", "myapp.com/api", "evil.com", "", "q.x", "ftp:", "b.a.com"];
const hostPatternVectors = hostPatterns.map((p) => [p, hostSamples.filter((h) => urls.matchesHostPattern(h, p))]);

// --- URL building ---
const attempt = (f) => {
	try {
		return f();
	} catch {
		return null;
	}
};
const appendVectors = [];
for (const t of ["/login#step2", "/", "/login", "/login?", "/login?#s", "/login?a=1", "/login?a=1&", "/login?a=1&#x", "/s?q=hello%20world&next=~#r", "/callback?next=\\foo#\\bar", "/a??b", "/a b/ü?ü", "/a/../b", "https://example.com", "https://example.com/login?lang=ko#s", "HTTPS://Example.com:443/a?x='", "myapp://callback#s", "myapp:cb", "//evil.com", "/\\evil.com", "relative", "", "?x", "/\t/evil.com", "https://", "mailto:a@b"])
	for (const p of [[["error", "access denied"]], [["a", "1"], ["b", "ü&=+/?#'~*-._"], ["", ""], ["a", "😀"]], []]) appendVectors.push([t, p, attempt(() => appendQueryParams(t, new URLSearchParams(p)))]);
const queryVectors = ["", "?", "a", "a=", "=b", "=", "&&", "a=1&a=2", "a=1;b=2", "a+b=c+d", "a=%2B%20%zz%4", "a=%ff%C3%BC", "a=b=c", "?a=1?b", "??a=1", "%61=%62", "a=%", "é=ü", "a=%00", "a=\u0000", "a[]=1&a[]=2", "a=%E2%82", "\ufeffa=1", "%EF%BB%BFa=1"].map((q) => {
	const p = new URLSearchParams(q);
	return [q, [...p], p.toString()];
});
const routeVectors = [];
for (const u of ["http://localhost:3000/api/auth/sign-in", "http://h/api/auth", "http://h/api/auth/", "http://h/api/auth//", "http://h/api/auth/a//", "http://h/api/authevil/x", "http://h/sign-in/", "http://h", "http://h//", "not a url", "http://h/api/auth/../auth/x", "http://h/api/auth/%2e/x?y#z", "http://h/API/auth/x"])
	for (const b of ["/api/auth", "/api/auth/", "/", "", "/api/auth/a"]) routeVectors.push([u, b, normalizePathname(u, b)]);
const withPathVectors = [];
for (const u of ["https://example.com", "https://example.com////", "https://example.com/custom", "https://example.com/custom/", "http://localhost:3000", "example.com", "ftp://example.com", "", "https://", "https://example.com?x=1", "https://EXAMPLE.com", "localhost:3000", "//example.com", "https:example.com"])
	for (const p of ["/auth", "auth", "/", ""]) withPathVectors.push([u, p, u === "" ? null : attempt(() => urls.getBaseURL(u, p, undefined, false))]);
const proxyHosts = ["example.com", "example.com:8080", "192.168.1.1", "192.168.1.1:3000", "[2001:db8::1]", "[::1]:80", "localhost", "LOCALHOST:1", "a_b.com", "-a.com", "a-.com", "a..b", ".a", "a.", "../../x", "<script>", "a b", "a,b", "a, b", "", "   ", "example.com:999999", "example.com:99999", "data:80", "mydata:80", "data", "file:1", "javascript:1", "a.data:1", "x".repeat(63) + ".com", "x".repeat(64) + ".com", "ü.com", "a@b", "a/b", "[::1", "[zz]", "999.999.999.999", "user:pass@h"];
const forwardedVectors = [];
for (const h of proxyHosts) for (const p of ["https", "http", "HTTPS", "javascript", ""]) {
	const headers = new Headers();
	if (attempt(() => (headers.set("x-forwarded-host", h), headers.set("x-forwarded-proto", p), true))) forwardedVectors.push([h, p, urls.getBaseURL(undefined, "/auth", new Request("http://localhost:3000/test", { headers }), false, true)]);
}

// --- redirect URIs and email ---
const messages = (schema, v) => {
	const r = schema.safeParse(v);
	return r.success ? [] : r.error.issues.map((i) => i.message);
};
const redirects = ["https://a.com/cb", "http://a.com/cb", "http://localhost:3000/cb", "http://127.0.0.1/cb", "http://127.5.5.5:1/cb", "http://[::1]:9/cb", "http://x.localhost/cb", "http://localhost.evil.com/cb", "http://0.0.0.0/cb", "http://0x7f.1/cb", "http://192.168.1.50/cb", "http://192.168.1.50/cb#x", "https://a.com/cb#", "https://a.com/cb#t", "https://a.com/cb%23", "javascript:alert(1)", "JaVaScRiPt:alert(1)#x", "java\nscript:alert(1)", "data:text/html,x", "vbscript:x", " javascript:x", "myapp://callback", "myapp:/callback", "myapp:callback", "com.example.app:/callback", "com.example.app:callback", "com.example.app:///callback", "com.example.app://host/callback", "com.example.app://host", "com.example.app:/", "com.example.:/cb", "com.-x.app:/cb", "cursor://anysphere.cursor-mcp/oauth/callback", "cursor://anysphere.cursor-mcp", "cursor://anysphere.cursor-mcp?x=1", "file://host/callback", "ws://host/callback", "blob://host/callback", "about://host/callback", "view-source://host/callback", "mailto:a@b", "ftp://h/x", "/dashboard", "", "nope", "https://", "//a.com"];
const redirectVectors = redirects.map((r) => {
	const u = URL.parse(r);
	return [r, messages(redirect.RedirectUriSyntaxSchema, r), messages(redirect.SafeUrlSchema, r), isSafeUrlScheme(r), !!u && redirect.isReverseDomainPrivateUseRedirectUri(u), !!u && redirect.isNativePrivateUseRedirectUri(u)];
});
const mails = ["user@example.com", "a@b.co", "a@b.c", "a@b", "@b.co", "a@", "a.b@c.de", ".a@c.de", "a.@c.de", "a..b@c.de", "a'b@c.de", "a'@c.de", "'@c.de", "a+b@c.de", "+@c.de", "-@c.de", "_@c.de", "a%b@c.de", "a!b@c.de", "a@-b.de", "a@b-.de", "a@b.-de", "a@b..de", "a@.de", "a@b.de.", "a@b.d3", "a@b.123", "a@1.de", "a@b_c.de", "ü@c.de", "a@ü.de", "a@xn--mnchen-3ya.de", " a@c.de", "a@c.de ", "a@c.de\n", "a\n@c.de", "A@C.DE", "a@b@c.de", "\"a b\"@c.de", "a@[1.2.3.4]", "a@1.2.3.4", "a@localhost", "a,b@c.de", "a/b@c.de", "a=b@c.de", "x".repeat(300) + "@c.de", "a@" + "b.".repeat(100) + "de", "a@c.de\u0000", "a@c.d\u212a", "a.'b@c.de", "a'.b@c.de", "a.b.c'd@c.de", "a@b.c-d", "a@b.toolongtldbutfine"];
for (let i = 0; i < 700; i++) mails.push(many(1 + rnd(5), () => pick(["a", "Z", "9", ".", "-", "_", "+", "'", "%", "é", " "])).join("") + pick(["@", "@", "@", "", "@@"]) + many(1 + rnd(6), () => pick(["a", "Z", "9", ".", ".", "-", "_", "'"])).join("") + pick([".de", ".com", ".", "", ".x", ".c0m"]));
const email = z.email();
const mailVectors = uniq(mails);

const lines = (name, list) => `${JSON.stringify(name)}:[\n${list.map((v) => JSON.stringify(v)).join(",\n")}\n]`;
process.stdout.write(`{${[
	lines("urls", urlVectors),
	lines("ips", ipVectors),
	lines("hosts", hostVectors),
	lines("chains", chainVectors),
	lines("cidrs", cidrVectors),
	lines("globs", globVectors),
	`"globSamples":${JSON.stringify(samples)}`,
	lines("origins", originVectors),
	`"originTargets":${JSON.stringify(targets)}`,
	lines("hostPatterns", hostPatternVectors),
	`"hostSamples":${JSON.stringify(hostSamples)}`,
	lines("append", appendVectors),
	lines("queries", queryVectors),
	lines("routes", routeVectors),
	lines("withPath", withPathVectors),
	lines("forwarded", forwardedVectors),
	lines("redirects", redirectVectors),
	`"emails":${JSON.stringify(mailVectors.filter((m) => email.safeParse(m).success))}`,
	`"notEmails":${JSON.stringify(mailVectors.filter((m) => !email.safeParse(m).success))}`,
].join(",\n")}}\n`);
