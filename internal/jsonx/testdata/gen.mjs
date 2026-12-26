// Regenerate with: node internal/jsonx/testdata/gen.mjs > internal/jsonx/testdata/vectors.json
// Each entry is [text, JSON.stringify(JSON.parse(text)) or null when it does not parse].
let seed = 7;
const rnd = (n) => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 8) % n;
const pick = (a) => a[rnd(a.length)];

const texts = [
	"null", "true", " [1 , 2 ]\n", "", " ", "{", "[1,]", "{,}", '{"a":1,}', "[1 2]", "nul", "nulls", "True", "'a'", "\ufeff1", "\u00a01", "1 1",
	"01", "-", "-01", "+1", ".5", "1.", "1.0", "1.50", "-0", "-0.0", "0e5", "1e5", "1E+5", "1e-5", "1e-7", "1e", "1e+", "1e21", "1e20", "1e400", "-1e400", "1e-400",
	"9007199254740993", "12345678901234567890", "0.1000000000000000055511151231257827", "123456789.123456789", "0x10", "NaN", "Infinity",
	'"\\ud800"', '"\\udc00x"', '"\\ud83d\\ude00"', '"\\uD83D\\u0041"', '"\\ud83d\\ud83d\\ude00"', '"\\ud83d\\n"', '"\\u00e9\\u2028\\u007f"', '"\\u0000\\u001f\\b\\f\\n\\r\\t\\/\\\\\\""',
	'"\u2028\u007f\u0080 😀é"', '"\t"', '"\n"', '"\\x41"', '"\\u12"', '"\\u12G4"', '"\\', '"abc', '"\\u{41}"', '"</script>&"', '"\\ud7ff\\ue000\\uffff"',
	'{"b":1,"a":2,"b":3}', '{"b":1,"10":1,"9":2,"a":0,"01":3,"-1":4,"1.5":5,"0":6}', '{"4294967295":1,"4294967294":2,"4294967296":3,"99999999999":4,"5":5}',
	'{"":1,"\\u0061":2,"a":3}', '{"__proto__":{"x":1},"constructor":2}', '{"a":{"x":1},"a":{"y":2}}', '{"\\ud800":1,"\\ud800":2}', '{a:1}', '{"a" 1}', '{"a":1 "b":2}',
	'{"session":{"id":"1","2":true},"expiresAt":1700000000123}', "[[[[]]]]", '{"a":[{"b":[]}]}', "[]]", "// c\n1", "[1,/**/2]",
	'{"' + Array.from({ length: 40 }, (_, i) => `k${i}":${i},"${40 - i}`).join('":0,"') + '":0}',
];

const str = () => {
	let s = "";
	for (let i = rnd(6); i > 0; i--) s += pick(["a", "Z", " ", "é", "😀", "\\n", "\\u0007", "\\ud800", "\\udfff", "\\ud83d\\ude00", '\\"', "\\/", "\u2029", "0", "\\u002F"]);
	return `"${s}"`;
};
const num = () => pick(["", "-"]) + pick(["0", String(rnd(1000)), String(rnd(1 << 24)) + String(rnd(1 << 24)) + String(rnd(1000))]) + pick(["", "", ".5", "." + rnd(1 << 24), ".000"]) + pick(["", "", "e3", "E-9", "e+25", "e-310"]);
const ws = () => pick(["", "", "", " ", "\n", "\t "]);
const val = (d) => {
	const k = rnd(d > 0 ? 8 : 5);
	if (k === 0) return pick(["null", "true", "false"]);
	if (k <= 2) return num();
	if (k <= 4) return str();
	const n = rnd(5);
	if (k === 5) return `[${Array.from({ length: n }, () => ws() + val(d - 1) + ws()).join(",")}]`;
	return `{${Array.from({ length: n }, () => ws() + (rnd(3) ? str() : `"${rnd(12)}"`) + ws() + ":" + val(d - 1)).join(",")}${ws()}}`;
};
for (let i = 0; i < 600; i++) texts.push(val(4));
for (let i = 0; i < 300; i++) {
	// damaged texts
	const t = val(3);
	const at = rnd(t.length + 1);
	texts.push(pick([t.slice(0, at), t.slice(0, at) + pick([",", "}", '"', "\\", "0", "-", " ", "]", ":", "."]) + t.slice(at), t.slice(0, at) + t.slice(at + 1)]));
}
const out = texts.map((t) => {
	try {
		return [t, JSON.stringify(JSON.parse(t))];
	} catch {
		return [t, null];
	}
}).filter(([t]) => t.isWellFormed());
process.stdout.write(`[\n${out.map((e) => JSON.stringify(e)).join(",\n")}\n]\n`);
