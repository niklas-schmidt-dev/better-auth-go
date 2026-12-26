// Regenerate with: node internal/js/testdata/gen.mjs > internal/js/testdata/vectors.json
let seed = 42;
const rnd = (n) => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 8) % n;
const text = (x) => String(x);

const f = new Float64Array(1);
const u = new BigUint64Array(f.buffer);
const numbers = [0, 1, -1, 0.1, 1e21, 1e20, 123456789012345680000, 1e-6, 1e-7, 1.5e300, 5e-324, 1.7976931348623157e308,
	9007199254740991, 9007199254740993, 4.35, 0.000001234, 1.234e-7, 100, 1e100, 12345678901234567890, 1e10];
for (let i = 0; i < 300; i++) {
	u[0] = (BigInt(rnd(1 << 24)) << 40n) ^ (BigInt(rnd(1 << 24)) << 20n) ^ BigInt(rnd(1 << 24));
	if (Number.isFinite(f[0])) numbers.push(f[0]);
}
const hex = (x) => ((f[0] = x), u[0].toString(16).padStart(16, "0"));

const strings = ["", " ", "1", "-1", "+1", "1.", ".5", ".", "1e3", "1e", "1e+", "e3", "0x10", "0X1f", "0b101", "0o17", "0x", "0xg", "-0x10",
	"1_000", "Infinity", "-Infinity", "+Infinity", "infinity", "inf", "nan", "NaN", " 12 ", "\u00a07\ufeff", "\u00857", "1 2", "010", "1e400", "-1e400",
	"1e-400", "0x1ffffffffffffffffffff", "12px", "-12.5px", "0b", "0b2", "0x1p4", "--1", "+-1", "5e-324", "123456789012345678901234567890", "0x-1", "0x_1", "\n\t3\v\f\r"];
const spaces = [];
for (let c = 0; c < 0x10000; c++) if (c < 0xd800 || c > 0xdfff) if (String.fromCharCode(c).trim() === "") spaces.push(c);
const cases = ["İstanbul", "ΑΣ", "ΑΣ ΣΑΣ.", "Straße", "ŉ", "ǅ", "ß", "ﬁ", "ÀÉÎ", "Ω", "K", "Σ", "aΣ", "aΣb", "𐐀", "ΐ", "I", "i"];
const bytes = ["ff", "e282", "e28241", "e282e282", "f09f98", "f0808041", "eda080", "c0af", "f5808080", "61c3", "c3a9ff41", "f4908080", "efbbbf61", "80", "8080", "e08080"];
const trees = [null, true, false, 0, 1.5, "", "a", "0", "7", [], ["5"], ["a", null, 1, ["b", [2]]], [null], {}, { a: 1 }, [{}], [true]];
const dates = [0, 1, 999, -1, 1700000000123, 253402300799999, 253402300800000, -62167219200001, -62167219200000, 8.64e15, -8.64e15];
process.stdout.write(JSON.stringify({
	numbers: numbers.map((x) => [hex(x), text(x)]),
	parse: strings.map((s) => [s, text(Number(s)), text(parseInt(s))]),
	spaces,
	cases: cases.map((s) => [s, s.toLowerCase(), s.toUpperCase(), s.length]),
	trees: trees.map((v) => ({ value: v, string: String(v), number: text(Number(v)), bool: Boolean(v) })),
	bytes: bytes.map((h) => [h, new TextDecoder("utf-8", { ignoreBOM: true }).decode(Buffer.from(h, "hex"))]),
	dates: dates.map((d) => [d, new Date(d).toISOString()]),
}) + "\n");
