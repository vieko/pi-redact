// pi-redact#20: a value hidden once is hidden again wherever it turns up, and
// the detector finds such values with an index of their first 8 characters.
// Each new value used to throw that index away, and the next scrub built it
// again from every value of the session: 20,000 one-line scrubs that each
// hide one new value took 30 to 48 s. A new value is now added to the index
// that is there, and its bit table doubles when it is too full.
//
// The timing test fails before the change. The others pass before it too
// and pin the result down: an index that grew one value at a time finds
// what an index built from all the values at once finds, and what a plain
// search finds; one text that hides more than 64 values (it builds an index
// of its own) scrubs as before; a new value is looked for from the next
// scrub on; a value under 8 characters is still not indexed; text that only
// starts like a known value stays visible; a key change still empties the
// index. Each detector is loaded fresh with a fixed key, so the placeholders
// are the same on every run. Every value is fake and is built here, most
// from a seeded generator: `kR4tyQ2pLm`, `Fern-Otter-101`.
import assert from "node:assert/strict";
import { test } from "node:test";

type Detector = typeof import("../src/detect.ts");
const KEY = new Uint8Array(32).map((_, i) => (i * 41 + 7) & 255);
/** A detector of its own, with an empty vault and the fixed key. */
async function fresh(name: string): Promise<Detector> {
	const d: Detector = await import(new URL(`../src/detect.ts?echo-index-${name}`, import.meta.url).href);
	d.setTagKey(KEY);
	return d;
}

const TAG = /^\[REDACTED-SECRET-[0-9a-f]{8}\]$/;
const HIDDEN_LINE = /^password: \[REDACTED-SECRET-[0-9a-f]{8}\]$/;
/** Two long texts must be equal; the first line that differs is shown, not all of both. */
function same(actual: string, expected: string, what = "the output"): void {
	if (actual === expected) return;
	const a = actual.split("\n");
	const e = expected.split("\n");
	const at = a.findIndex((line, i) => line !== e[i]);
	const i = at < 0 ? a.length : at;
	assert.fail(`${what} differs at line ${i}: ${JSON.stringify(a[i])}, expected ${JSON.stringify(e[i])}`);
}
/** The number of characters the index reads of each value (PREFIX in src/detect.ts). */
const PREFIX = 8;

// ------------------------------------------------------------ fake values

// mulberry32, seeded: the same words on every run.
let seed = 0x1dec0de5;
function rand(): number {
	seed = (seed + 0x6d2b79f5) >>> 0;
	let t = seed;
	t = Math.imul(t ^ (t >>> 15), t | 1);
	t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
	return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
const below = (n: number): number => Math.floor(rand() * n);
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGIT = "0123456789";
const ALNUM = LOWER + UPPER + DIGIT;
const pick = (abc: string, n: number): string => {
	let s = "";
	for (let i = 0; i < n; i++) s += abc[below(abc.length)];
	return s;
};
const words = new Set<string>();
/**
 * A random word of `n` characters that starts with a lower, an upper and a
 * digit, never made before. A word that names a key (`...Key...`, `...Pwd...`)
 * is a stand-in for a value, not a value, and is left out.
 */
const word = (n = 10): string => {
	for (;;) {
		const w = pick(LOWER, 1) + pick(UPPER, 1) + pick(DIGIT, 1) + pick(ALNUM, n - 3);
		if (words.has(w) || /key|pwd|token|secret|pass/i.test(w)) continue;
		words.add(w);
		return w;
	}
};

/**
 * Values that try the index: lengths around PREFIX, many values under one
 * prefix (with equal and with different lengths), values that are the start
 * of other values, and a value inside another one. All are 20 characters or
 * fewer, so a part of one left in the clear is not taken for a token.
 */
function mixedValues(plain: number): string[] {
	const values: string[] = [];
	for (let i = 0; i < plain; i++) values.push(word(PREFIX + below(9)));
	// Lengths around PREFIX. Seven characters are too few to index.
	for (let i = 0; i < 40; i++) values.push(word(PREFIX - 1), word(PREFIX), word(PREFIX + 1), word(PREFIX + 2));
	// One prefix, many values: the prefix itself, and tails of 1 to 12 characters.
	for (let f = 0; f < 12; f++) {
		const stem = word(PREFIX);
		if (f % 2 === 0) values.push(stem);
		for (let i = 0; i < 6 + f * 4; i++) values.push(stem + pick(ALNUM, 1 + below(12)));
	}
	// A value that is the start of the next one, four deep.
	for (let c = 0; c < 60; c++) {
		let v = word(PREFIX - 2 + below(5));
		for (let depth = 0; depth < 4; depth++) {
			values.push(v);
			v += pick(ALNUM, 1 + below(3));
		}
	}
	// A value inside another one, after a few characters.
	for (let i = 0; i < 40; i++) values.push(pick(ALNUM, 1 + below(4)) + values[below(plain)]!);
	// Shuffled, and each value once.
	const once = [...new Set(values)];
	for (let i = once.length - 1; i > 0; i--) {
		const j = below(i + 1);
		[once[i], once[j]] = [once[j]!, once[i]!];
	}
	return once;
}

/**
 * A text with every value in it: bare in prose, at the start and the end of
 * a line, after another value with nothing between (`adjacent`), after one
 * more character, and as near misses (the value without its last character,
 * its first 8 characters before other ones).
 */
function haystack(values: string[], adjacent = true): string {
	const lines: string[] = [];
	values.forEach((v, i) => {
		const other = values[(i * 7 + 3) % values.length]!;
		switch (i % 6) {
			case 0:
				lines.push(`step ${i}: saw ${v} in the log`);
				break;
			case 1:
				lines.push(`${v} and then ${other}`);
				break;
			case 2:
				lines.push(`retry ${i} with ${v}${adjacent ? "" : ", "}${other}`);
				break;
			case 3:
				lines.push(`x${v}, ${v.slice(0, -1)} and ${v.slice(1)}`);
				break;
			case 4:
				lines.push(`${v.slice(0, PREFIX)}-${i} is not ${v.slice(0, PREFIX)}${pick(LOWER, 3)}, but ${v} is`);
				break;
			default:
				lines.push(`${v}.${v} ${v}`);
		}
	});
	return lines.join("\n");
}

/**
 * The plain search: at each offset in turn the longest known value that
 * starts there is swapped for its placeholder, and the search goes on after
 * it. Values under PREFIX characters are not looked for.
 */
function searched(text: string, tagOf: Map<string, string>): string {
	const byStart = new Map<string, string[]>();
	for (const v of tagOf.keys()) {
		if (v.length < PREFIX) continue;
		const list = byStart.get(v.slice(0, PREFIX));
		if (list) list.push(v);
		else byStart.set(v.slice(0, PREFIX), [v]);
	}
	for (const list of byStart.values()) list.sort((a, b) => b.length - a.length);
	let out = "";
	for (let i = 0; i < text.length; ) {
		const found = byStart.get(text.slice(i, i + PREFIX))?.find((v) => text.startsWith(v, i));
		if (found) {
			out += tagOf.get(found);
			i += found.length;
		} else out += text[i++];
	}
	return out;
}

// 1. Timing. The limit is fixed and is not raised by REDACT_PERF_LIMIT_MS
// (that is for the 8 MB cases): the 20,000 scrubs take 0.3 to 0.6 s with
// the change and 30 to 48 s without it (two VMs). The loop stops at the
// limit, so without the change the test fails after 10 s, with 10,000 to
// 12,000 of the scrubs done.

test("20,000 one-line scrubs that each hide a new value stay fast, and each value is hidden again later", async (t) => {
	const d = await fresh("timing");
	const cfg = d.makeConfig({});
	const count = 20_000;
	const limit = 10_000;
	const values = Array.from({ length: count }, () => word(10));
	const lines = values.map((v) => `password: ${v}`);
	const outs: string[] = [];
	const t0 = performance.now();
	for (const line of lines) {
		outs.push(d.scrubSecrets(line, cfg));
		if (outs.length % 500 === 0 && performance.now() - t0 > limit) break;
	}
	const ms = Math.round(performance.now() - t0);
	t.diagnostic(`${outs.length} one-line scrubs: ${ms} ms`);
	assert.ok(outs.length === count && ms < limit, `${outs.length} of ${count} one-line scrubs took ${ms} ms, the limit is ${limit} ms`);

	const tags = outs.map((out, i) => {
		assert.match(out, HIDDEN_LINE, `line ${i}`);
		return out.slice("password: ".length);
	});
	assert.equal(new Set(tags).size, count, "two values share a placeholder");
	// A later text with every value bare in it: each line gets the placeholder of its value.
	const later = values.map((v, i) => `step ${i}: saw ${v} in the log`).join("\n");
	const out = d.scrubSecrets(later, cfg);
	same(out, tags.map((tag, i) => `step ${i}: saw ${tag} in the log`).join("\n"));
	same(d.restore(out), later, "the round trip");
	// And one value at a time, the first and the last ones hidden among them.
	for (const i of [0, 1, 511, 512, 513, 9_999, count - 2, count - 1]) {
		assert.equal(d.scrubSecrets(`saw ${values[i]} again`, cfg), `saw ${tags[i]} again`);
	}
});

// 2. Equality. The index of one detector takes its values one at a time, a
// scrub after each; the index of another is built from all of them at once.
// Both must scrub a text the same, and the same as the plain search. With
// more than 2,048 prefixes the bit table of the first doubles three times.

test("an index that grew one value at a time finds what an index built at once finds", async () => {
	const cfg = (await fresh("cfg")).makeConfig({});
	const values = mixedValues(2_200);
	const prefixes = new Set(values.filter((v) => v.length >= PREFIX).map((v) => v.slice(0, PREFIX))).size;
	assert.ok(prefixes > 2_048, `${prefixes} prefixes`);
	const text = haystack(values);
	const prose = "nothing to hide in this line";

	// All at once: no scrub until every value is known.
	const atOnce = await fresh("at-once");
	const tagOf = new Map(values.map((v) => [v, atOnce.keepSecret(v)]));
	const expected = atOnce.scrubSecrets(text, cfg);
	same(atOnce.restore(expected), text, "the round trip");
	same(expected, searched(text, tagOf));
	for (const v of values) {
		const bare = atOnce.scrubSecrets(`saw ${v} in the log`, cfg);
		assert.equal(bare, v.length < PREFIX ? `saw ${v} in the log` : `saw ${tagOf.get(v)} in the log`);
	}

	// One at a time: a scrub after each value, so each is added to the index that is there.
	const oneByOne = await fresh("one-by-one");
	for (const v of values) {
		assert.equal(oneByOne.keepSecret(v), tagOf.get(v));
		assert.equal(oneByOne.scrubSecrets(prose, cfg), prose);
	}
	same(oneByOne.scrubSecrets(text, cfg), expected);

	// In the other order.
	const backwards = await fresh("backwards");
	for (const v of [...values].reverse()) {
		backwards.keepSecret(v);
		backwards.scrubSecrets(prose, cfg);
	}
	same(backwards.scrubSecrets(text, cfg), expected);

	// A third at once, then a few between two scrubs. On the way a text
	// with every value in it is scrubbed: what it hides then is what the
	// search finds with the values known so far.
	const mixed = await fresh("mixed");
	const known = new Map<string, string>();
	const bare = values.map((v, i) => `step ${i}: saw ${v} in the log`).join("\n");
	const third = Math.floor(values.length / 3);
	for (let i = 0; i < values.length; ) {
		const step = i === 0 ? third : 1 + below(40);
		for (const v of values.slice(i, i + step)) known.set(v, mixed.keepSecret(v));
		i += step;
		if (i === third || below(8) === 0) same(mixed.scrubSecrets(bare, cfg), searched(bare, known), `the output with ${known.size} values`);
		else mixed.scrubSecrets(prose, cfg);
	}
	same(mixed.scrubSecrets(text, cfg), expected);
});

test("values hidden by scrubs, one line each, are found like values hidden by one scrub", async () => {
	const values = mixedValues(600).filter((v) => v.length >= 10);
	const lines = values.map((v) => `password: ${v}`);
	// No two values with nothing between: in one text they are one token.
	const text = haystack(values, false);

	const byLine = await fresh("by-line");
	const cfg = byLine.makeConfig({});
	const tagOf = new Map<string, string>();
	lines.forEach((line, i) => {
		const out = byLine.scrubSecrets(line, cfg);
		assert.match(out, HIDDEN_LINE, line);
		tagOf.set(values[i]!, out.slice("password: ".length));
	});
	const expected = byLine.scrubSecrets(text, cfg);
	same(expected, searched(text, tagOf));

	// One text holds the password lines and then the bare values: the values
	// minted in one scrub, more than 64, get an index of their own.
	const whole = await fresh("whole");
	const out = whole.scrubSecrets(`${lines.join("\n")}\n${text}`, cfg);
	same(out, `${lines.map((_, i) => `password: ${tagOf.get(values[i]!)}`).join("\n")}\n${expected}`);
	// And they are known in the next text.
	same(whole.scrubSecrets(text, cfg), expected);
});

// A new value waits for the next scrub, as it did when the index was built
// again then. It can turn up in the middle of the scan for known values: a
// known value that holds the text of a placeholder is stored with the
// placeholder put back, and that is a new value.

test("a value that turns up while a text is scanned is looked for from the next scrub on", async () => {
	const inner = "fT7mXw2pLq";
	// The placeholder of `inner`, from a detector with the same key.
	const tag = (await fresh("turns-up-tag")).keepSecret(inner);
	const d = await fresh("turns-up");
	const cfg = d.makeConfig({});
	// A value that quotes that placeholder, hidden before `inner` is.
	const quoting = `hQ3nZk8vBd:${tag}`;
	const quotingTag = d.keepSecret(quoting);
	assert.equal(d.scrubSecrets(`saw ${quoting} in the log`, cfg), `saw ${quotingTag} in the log`);
	assert.equal(d.keepSecret(inner), tag);
	// Now `quoting` restores to this, a value the detector has not seen:
	const whole = `hQ3nZk8vBd:${inner}`;
	const out = d.scrubSecrets(`saw ${quoting} in the log, then ${whole}`, cfg);
	assert.equal(d.restore(out), `saw ${whole} in the log, then ${whole}`);
	const wholeTag = out.slice("saw ".length, out.indexOf(" in the log"));
	assert.match(wholeTag, TAG);
	assert.notEqual(wholeTag, quotingTag);
	// In this scrub only `inner` is known at the second place; in the next one `whole` is.
	assert.equal(out, `saw ${wholeTag} in the log, then hQ3nZk8vBd:${tag}`);
	assert.equal(d.scrubSecrets(`again ${whole}`, cfg), `again ${wholeTag}`);
});

// 3. Kept.

test("a value under 8 characters is still not indexed", async () => {
	const d = await fresh("short");
	const cfg = d.makeConfig({});
	// Before there is an index, and after it: the first scrub builds it.
	const before = ["Fern-12", "kR4tyQ2"];
	const after = ["Moss-34", "pL0mQ2x", "Reed567"];
	const long = ["Sage-Otter-101", "Kelp-Stoat-102", "Vine-890"];
	const tags = new Map<string, string>();
	for (const v of before) tags.set(v, d.keepSecret(v));
	tags.set(long[0]!, d.keepSecret(long[0]!));
	assert.equal(d.scrubSecrets(`saw ${long[0]} in the log`, cfg), `saw ${tags.get(long[0]!)} in the log`);
	for (const v of [...after, ...long.slice(1)]) {
		tags.set(v, d.keepSecret(v));
		assert.match(tags.get(v)!, TAG);
		d.scrubSecrets("nothing to hide in this line", cfg);
	}
	for (const v of [...before, ...after]) {
		assert.equal(v.length, PREFIX - 1);
		for (const text of [`saw ${v} in the log`, v, `${v}${v}`, `the build ${v}-rc1 of ${v}.`]) assert.equal(d.scrubSecrets(text, cfg), text);
		// The placeholder still stands for it.
		assert.equal(d.restore(`use ${tags.get(v)}`), `use ${v}`);
	}
	// Eight characters and more are indexed.
	for (const v of long) assert.equal(d.scrubSecrets(`saw ${v} in the log`, cfg), `saw ${tags.get(v)} in the log`);
	const all = `${[...before, ...after].join(" ")} ${long.join(" ")}`;
	assert.equal(d.scrubSecrets(all, cfg), `${[...before, ...after].join(" ")} ${long.map((v) => tags.get(v)).join(" ")}`);
});

test("text that only starts like a known value, or holds none, stays visible", async () => {
	const d = await fresh("near");
	const cfg = d.makeConfig({});
	const values = Array.from({ length: 5_000 }, () => word(10 + below(6)));
	for (const v of values) {
		assert.match(d.scrubSecrets(`password: ${v}`, cfg), HIDDEN_LINE);
	}
	// The value without its last character, its first 8 characters before
	// other ones, its characters in two halves, and all but the first.
	const near = values.map((v, i) => `step ${i}: ${v.slice(0, -1)} ${v.slice(0, PREFIX)}-${i} ${v.slice(0, 5)} ${v.slice(5)} ${v.slice(1)}`).join("\n");
	same(d.scrubSecrets(near, cfg), near);
	// Code with no value in it: 330,000 offsets, of which a hundred or so
	// pass the bit table and are then not found.
	const code = Array.from(
		{ length: 6_000 },
		(_, i) => `const ${pick(LOWER, 6)}${i} = load(${pick(LOWER, 5)}.${pick(LOWER, 7)}, ${i}) // ${pick(LOWER, 4)} ${pick(LOWER, 9)} ${pick(LOWER, 3)}`,
	).join("\n");
	same(d.scrubSecrets(code, cfg), code);
});

test("a key change still empties the index, with the values that wait for it", async () => {
	const d = await fresh("rekey");
	const cfg = d.makeConfig({});
	const [first, waiting, second, third] = ["Fern-Otter-101", "Moss-Stoat-102", "Reed-Hyrax-103", "Sage-Tapir-104"] as const;
	const line = `saw ${first}, ${waiting}, ${second} and ${third} in the log`;
	const firstTag = d.keepSecret(first);
	d.scrubSecrets("nothing to hide in this line", cfg); // the index is built
	const waitingTag = d.keepSecret(waiting); // known, and added at the next scrub
	d.setTagKey(new Uint8Array(32).fill(9));
	assert.equal(d.scrubSecrets(line, cfg), line);
	const secondTag = d.keepSecret(second);
	assert.equal(d.scrubSecrets(line, cfg), line.replace(second, secondTag)); // the index is built again
	const thirdTag = d.keepSecret(third);
	assert.equal(d.scrubSecrets(line, cfg), line.replace(second, secondTag).replace(third, thirdTag));
	assert.equal(new Set([firstTag, waitingTag, secondTag, thirdTag]).size, 4);
	// Back under the first key the vault is new too.
	d.setTagKey(KEY);
	assert.equal(d.scrubSecrets(line, cfg), line);
	assert.equal(d.keepSecret(waiting), waitingTag);
	assert.equal(d.scrubSecrets(line, cfg), line.replace(waiting, waitingTag));
});

// 4. Timing on one long line. No pattern was added; the trigger of the index
// is the first 8 characters of a known value. A 50,000-character line that
// repeats them is looked up at each repeat and found at none. Under a
// prefix that 60 values of 60 lengths share, each repeat costs one lookup
// per length. The limit is fixed, as above; each line takes 5 to 40 ms.

test("a long line that repeats the first characters of known values stays fast", async () => {
	const d = await fresh("long-line");
	const cfg = d.makeConfig({});
	const size = 50_000;
	const limit = 1_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	// 3,000 values hidden one scrub at a time, then 60 that share a prefix.
	const values = Array.from({ length: 3_000 }, () => word(10 + below(6)));
	const stem = word(PREFIX);
	const family = Array.from({ length: 60 }, (_, i) => `${stem}-${pick(DIGIT, 1)}${pick(LOWER, i)}`);
	for (const v of values) {
		assert.match(d.scrubSecrets(`password: ${v}`, cfg), HIDDEN_LINE, v);
	}
	for (const v of family) {
		const tag = d.keepSecret(v);
		assert.equal(d.scrubSecrets(`saw ${v} in the log`, cfg), `saw ${tag} in the log`);
	}
	const one = values[1_234]!;
	const units = [one.slice(0, PREFIX), `${one.slice(0, PREFIX)} `, one.slice(0, -1), `${one.slice(0, -1)} `, stem, `${stem} `, `${stem}-`, `${stem}-x `];
	for (const unit of units) {
		const text = fill(unit);
		let best = Number.POSITIVE_INFINITY;
		let out = "";
		for (let run = 0; run < 3 && best >= limit; run++) {
			const t0 = performance.now();
			out = d.scrubSecrets(text, cfg);
			best = Math.min(best, Math.round(performance.now() - t0));
		}
		assert.ok(best < limit, `${JSON.stringify(unit)} repeated to ${text.length} characters took ${best} ms`);
		assert.ok(out === text, `${JSON.stringify(unit)} repeated is not a value`);
	}
	// The whole value repeated is found at each repeat.
	const text = fill(`${one} `);
	const t0 = performance.now();
	const out = d.scrubSecrets(text, cfg);
	const ms = Math.round(performance.now() - t0);
	assert.ok(ms < limit, `a known value repeated to ${text.length} characters took ${ms} ms`);
	assert.ok(out === text.split(one).join(d.keepSecret(one)), "a known value repeated is hidden at each repeat");
	assert.equal(out.match(/\[REDACTED-SECRET-[0-9a-f]{8}\]/g)?.length, Math.floor(size / (one.length + 1)));
});
