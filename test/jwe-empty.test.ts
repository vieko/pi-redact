// pi-redact#20: a JWE compact token with an empty part. A JWE has five
// parts, `<header>.<key>.<iv>.<ciphertext>.<tag>`, and two of them may be
// empty: the key (`alg: dir`) and the ciphertext (an empty plaintext). With
// an empty ciphertext, `<header>.<key>.<iv>..<tag>` or `<header>..<iv>..<tag>`,
// the auth tag stayed on screen (and the IV too, with both parts empty).
// Each form is one placeholder now. Every token here is built from fake
// parts: a real header, and random base64url strings of the real lengths.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { collect, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const ONE_TAG = /^\[REDACTED-SECRET-[0-9a-f]{8}\]$/;

/** `n` random base64url characters. */
const rnd = (n: number): string => randomBytes(n).toString("base64url").slice(0, n);
const b64url = (json: string): string => Buffer.from(json).toString("base64url");

const A256KW = b64url('{"alg":"A256KW","enc":"A256GCM"}');
const DIRECT = b64url('{"alg":"dir","enc":"A256GCM"}');
const HS256 = b64url('{"alg":"HS256","typ":"JWT"}');
/** Sizes of the four parts after the header, in characters. 0 is an empty part. */
type Sizes = { key: number; iv: number; text: number; tag: number };
const GCM: Sizes = { key: 54, iv: 16, text: 0, tag: 22 };

/** `<header>.<key>.<iv>..<tag>`: a key part and an empty ciphertext. */
function jwe(header = A256KW, sizes: Partial<Sizes> = {}): { token: string; parts: string[] } {
	const s = { ...GCM, ...sizes };
	const parts = [header, rnd(s.key), rnd(s.iv), rnd(s.text), rnd(s.tag)];
	return { token: parts.join("."), parts };
}
/** `<header>..<iv>..<tag>`: direct encryption, so the key part is empty too. */
const direct = (header = DIRECT, sizes: Partial<Sizes> = {}) => jwe(header, { key: 0, ...sizes });
const jwt = (): string => [HS256, b64url(`{"sub":"user-20","iat":1795000020,"jti":"${rnd(8)}"}`), rnd(43)].join(".");

/** Scrubs `value` inside `text` and checks that it became one placeholder that restores to it. */
function hiddenWhole(text: string, value: string): void {
	assert.ok(text.includes(value));
	const { value: out, tags } = collect(() => scrubSecrets(text, cfg));
	const [before, after] = text.split(value) as [string, string];
	assert.ok(out.startsWith(before) && out.endsWith(after), `the text around the value is kept: ${out}`);
	assert.match(out.slice(before.length, out.length - after.length), ONE_TAG, "the value is one placeholder");
	assert.equal(tags.size, 1);
	assert.equal(restore(out), text, "the placeholder restores to the whole value");
}

/** `text` holds no secret: it must come back as it went in. */
const kept = (text: string) => assert.equal(scrubSecrets(text, cfg), text);

// ------------------------------------------------------------------ hidden

test("a JWE with a key part and an empty ciphertext is hidden whole, auth tag included", () => {
	const { token, parts } = jwe();
	assert.match(token, /^eyJ[\w-]+\.[\w-]{54}\.[\w-]{16}\.\.[\w-]{22}$/);
	const out = scrubSecrets(`token: ${token}`, cfg);
	for (const part of parts.filter(Boolean)) assert.ok(!out.includes(part), `a part of the JWE is visible: ${out}`);
	hiddenWhole(`token: ${token}`, token);
});

test("a JWE with an empty key part and an empty ciphertext is hidden whole, IV and auth tag included", () => {
	const { token, parts } = direct();
	assert.match(token, /^eyJ[\w-]+\.\.[\w-]{16}\.\.[\w-]{22}$/);
	const out = scrubSecrets(`token: ${token}`, cfg);
	for (const part of parts.filter(Boolean)) assert.ok(!out.includes(part), `a part of the JWE is visible: ${out}`);
	hiddenWhole(`token: ${token}`, token);
});

test("each form is one placeholder alone, in prose, in JSON and in a header", () => {
	for (const wrap of [
		(t: string) => t,
		(t: string) => `got ${t} back.`,
		(t: string) => `{"text":"${t}"}`,
		// In escaped JSON the `n` of a `\n` sits right before the token.
		(t: string) => `{"stdout":"ok\\n${t}\\n"}`,
		(t: string) => `Authorization: Bearer ${t}`,
		(t: string) => `curl -H "x-test: sid=${t}; path=/" https://example.com`,
		(t: string) => `open https://example.com/callback?id_token=${t}&state=ok`,
	]) {
		for (const make of [jwe, direct]) {
			const { token } = make();
			hiddenWhole(wrap(token), token);
		}
	}
});

test("other key wraps, encryptions and header layouts are hidden whole too", () => {
	// RSA-OAEP with a 2048-bit key: 256 bytes of encrypted key.
	const rsa = jwe(b64url('{"alg":"RSA-OAEP","enc":"A256GCM"}'), { key: 342 }).token;
	hiddenWhole(`token: ${rsa}`, rsa);
	// A256CBC-HS512: a 16-byte IV, a 32-byte tag and a wrapped 64-byte key.
	const cbc = b64url('{"alg":"A256KW","enc":"A256CBC-HS512"}');
	const wrapped = jwe(cbc, { key: 96, iv: 22, tag: 43 }).token;
	hiddenWhole(`got ${wrapped} back`, wrapped);
	const cbcDirect = direct(b64url('{"alg":"dir","enc":"A256CBC-HS512"}'), { iv: 22, tag: 43 }).token;
	hiddenWhole(`got ${cbcDirect} back`, cbcDirect);
	// `enc` first, more fields, and a header written with spaces.
	for (const header of ['{"enc":"A256GCM","alg":"RSA-OAEP-256","kid":"key-20"}', '{"typ":"JWT","cty":"JWT","alg":"A256KW","enc":"A256GCM"}', '{"alg": "A256KW", "enc": "A256GCM"}']) {
		for (const make of [jwe, direct]) {
			const { token } = make(b64url(header));
			hiddenWhole(`token: ${token}`, token);
		}
	}
});

test("a later JWE with the same header is still one value", () => {
	// Every token of one issuer has the same header. Once it is a known
	// value, it must not be hidden on its own and cut the next token apart.
	scrubSecrets(`token=${A256KW}`, cfg);
	scrubSecrets(`token=${DIRECT}`, cfg);
	for (let i = 0; i < 3; i++) {
		for (const make of [jwe, direct]) {
			const { token } = make();
			hiddenWhole(`Cookie jar holds ${token} for the app`, token);
		}
	}
});

test("a name after the token is not part of it", () => {
	for (const make of [jwe, direct]) {
		const { token } = make();
		hiddenWhole(`saved as ${token}.txt`, token);
	}
});

test("two tokens on one line are two placeholders", () => {
	const { value: out, tags } = collect(() => scrubSecrets(`first ${jwe().token} then ${direct().token} done`, cfg));
	assert.match(out, /^first \[REDACTED-SECRET-[0-9a-f]{8}\] then \[REDACTED-SECRET-[0-9a-f]{8}\] done$/);
	assert.equal(tags.size, 2);
});

// -------------------------------------------------------------------- kept

test("a JWT is still one value of three parts", () => {
	const token = jwt();
	assert.equal(token.split(".").length, 3);
	hiddenWhole(`Authorization: Bearer ${token}`, token);
	const next = jwt();
	hiddenWhole(`got ${next} back.`, next);
});

test("a JWT beside each form is still hidden as its own value", () => {
	for (const make of [jwe, direct]) {
		const { value: out, tags } = collect(() => scrubSecrets(`first ${jwt()} then ${make().token} done`, cfg));
		assert.match(out, /^first \[REDACTED-SECRET-[0-9a-f]{8}\] then \[REDACTED-SECRET-[0-9a-f]{8}\] done$/);
		assert.equal(tags.size, 2);
	}
});

test("a JWE with a ciphertext is still one value, with a key part or without", () => {
	const five = jwe(A256KW, { text: 128 }).token;
	assert.equal(five.split(".").filter(Boolean).length, 5);
	hiddenWhole(`token: ${five}`, five);
	const four = direct(DIRECT, { text: 128 }).token;
	assert.equal(four.split(".").filter(Boolean).length, 4);
	hiddenWhole(`token: ${four}`, four);
});

test("a header with no `enc` is not a JWE: what follows the two dots is kept", () => {
	// A JWT with `..<name>` after it: the JWT is one value, the name stays.
	const token = jwt();
	hiddenWhole(`range ${token}..release-2026-01`, token);
	// A JWT header in the place of a JWE header. It is hidden as it was
	// before, alone or with the two parts after it, and no more than that.
	for (const header of [HS256, b64url('{"alg":"dir"}'), b64url('{"alg":"A256KW","typ":"JWT","kid":"encoder-20"}')]) {
		const tail = `..${rnd(22)}`;
		const withKey = scrubSecrets(`got ${header}.${rnd(54)}.${rnd(16)}${tail} back.`, cfg);
		assert.match(withKey, /^got \[REDACTED-SECRET-[0-9a-f]{8}\]\.\.[\w-]{22} back\.$/);
		assert.ok(withKey.endsWith(`${tail} back.`), `the part after the two dots is kept: ${withKey}`);
		const middle = `..${rnd(16)}..${rnd(22)}`;
		const noKey = scrubSecrets(`got ${header}${middle} back.`, cfg);
		assert.ok(noKey.endsWith(`${middle} back.`), `the parts after the header are kept: ${noKey}`);
	}
});

test("a dotted name with an empty part and no JWE header is kept", () => {
	kept("the path a..b.c..d is not a token");
	kept("upgrade v1..2 and then v1.2..v1.4");
	kept("git log v1.2.3..v1.3.0 -- src/detect.ts");
	kept("git diff main..feature-branch..release-2026");
	kept("items[0..3].name and rows[10..20]..last");
	kept("wait... loading.... done..ok..then");
	// Names that start with the letters of a header.
	kept("git diff eyJsonParser..feature01..main-branch");
	kept("eyJ..b..c and a..eyJ..c are not tokens");
});

// ------------------------------------------------------------------ timing

test("a long line that repeats `eyJ`, two dots or a JWE header stays fast", () => {
	const limit = Number(process.env.REDACT_PERF_LIMIT_MS ?? 5_000);
	const size = 50_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	const key = rnd(54);
	const iv = rnd(16);
	for (const unit of [
		"eyJ",
		"eyJ.",
		"eyJ..",
		"eyJ ..",
		"..",
		"eyJhbGciOi.",
		"eyJhbGciOi..",
		"eyJhbGciOi..eyJhbGciOi.",
		`${A256KW}.`,
		`${A256KW}..`,
		`${A256KW} ..`,
		`${A256KW}.${key}.`,
		`${A256KW}.${key}.${iv}.`,
		`${A256KW}.${key}.${iv}..`,
		`${DIRECT}..${iv}.`,
		`${DIRECT}..${iv}..`,
		`${HS256}..${iv}..${rnd(22)} `,
		`a..${A256KW}`,
		`${jwe().token} `,
		`${direct().token} `,
		`${jwe().token}.`,
		`${direct().token}..`,
	]) {
		const text = fill(unit);
		const t0 = performance.now();
		scrubSecrets(text, cfg);
		const ms = Math.round(performance.now() - t0);
		assert.ok(ms < limit, `${JSON.stringify(unit.slice(0, 60))} repeated to 50k characters took ${ms} ms`);
	}
});
