// pi-redact#20: a git revision range whose first name starts with `eyJ`.
// `a..b` has the layout of a JWE with an empty key part,
// `<header>..<iv>.<ciphertext>.<tag>`, when `a` starts with `eyJ` and `b` is
// a dotted name: `git log eyJsonParser..release-2026.1.candidate` was hidden
// as one value. The names of a range are branch or tag names, not token
// parts. The rule: two dots after an `eyJ` word start a token only when the
// word is a JWE header, base64url of JSON that names an `enc`. Every token
// here is built from fake parts, as in test/jwe-empty.test.ts: a real
// header, and random base64url strings of the real lengths.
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
const GCM: Sizes = { key: 54, iv: 16, text: 128, tag: 22 };

/** `<header>.<key>.<iv>.<ciphertext>.<tag>`: a JWE with five parts. */
function jwe(header = A256KW, sizes: Partial<Sizes> = {}): { token: string; parts: string[] } {
	const s = { ...GCM, ...sizes };
	const parts = [header, rnd(s.key), rnd(s.iv), rnd(s.text), rnd(s.tag)];
	return { token: parts.join("."), parts };
}
/** `<header>..<iv>.<ciphertext>.<tag>`: direct encryption, so the key part is empty. */
const direct = (header = DIRECT, sizes: Partial<Sizes> = {}) => jwe(header, { key: 0, ...sizes });
/** `<header>.<key>.<iv>..<tag>` and `<header>..<iv>..<tag>`: an empty ciphertext (#29). */
const noText = (header = A256KW) => jwe(header, { text: 0 });
const directNoText = (header = DIRECT) => jwe(header, { key: 0, text: 0 });
/** `eyJ<header>.eyJ<payload>.<sig>` */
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

// -------------------------------------------------------------------- kept

test("a range from an `eyJ` name to a dotted name is kept", () => {
	// Each of these was one placeholder, or had one in it, before the fix.
	kept("git log eyJsonParser..release-2026.1.candidate");
	kept("git diff eyJsonParser..feature01.fix.candidate -- src/detect.ts");
	kept("git log --oneline eyJabcdefgh..main-branch.old.backup01");
	kept("git rev-list --count eyJfoo-branch..hotfix-2026.12.release-notes | cat");
	kept("git diff eyJfoo_old-name..tags-2026.v2.release_01 --stat");
	kept("git cherry-pick eyJsonParser..feature01.fix.candidate");
	// A `/` ends the last name the old match took; the rest of the name stayed.
	kept("git log eyJsonParser..release-2026.1.candidate/rc1");
	kept("git log eyJsonParser..release-2026.1.candidate~2 -- README.md");
});

test("the same range is kept in prose, in quotes, in JSON and in escaped JSON", () => {
	const range = "eyJsonParser..release-2026.1.candidate";
	kept(`the range ${range} is empty.`);
	kept(`run \`git log ${range}\` first`);
	kept(`git log "${range}"`);
	kept(`{"command":"git log ${range}"}`);
	kept(`{"stdout":"ok\\n${range}\\n"}`);
	kept(`$ git log ${range}\nfatal: ambiguous argument '${range}': unknown revision`);
});

test("a range with a short `eyJ` name, three dots or a `/` name is kept, as before", () => {
	kept("git log eyJ..main-branch");
	kept("git diff eyJfoo...release/2.0");
	kept("git log eyJsonParser..main-branch");
	kept("git log eyJsonParser...release-2026.1.candidate");
	kept("git diff eyJsonParser..release/2.0");
	kept("git diff eyJsonParser..origin/release-2026.1.candidate");
	kept("git log eyJsonParser..v1.2.3 and git log eyJsonParser..HEAD~3");
	kept("git log main-branch..eyJsonParser");
	kept("git log release-2026.1.candidate..eyJsonParser");
});

test("near misses: an `eyJ` word before two dots that is not a JWE header", () => {
	kept("the slice eyJsonParser..feature01.fix.candidate of the list");
	kept("rows[eyJsonOffset..lastIndex1.x.byteLength] is a range");
	kept("see eyJsonParser..(continued).more.text-here later");
	kept("eyJsonParser..feature01.fix.candidate and eyJsonWriter..feature02.fix.candidate");
});

// ------------------------------------------------------------ still hidden

test("a JWT is still one value of three parts", () => {
	const token = jwt();
	assert.match(token, /^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]{43}$/);
	hiddenWhole(`Authorization: Bearer ${token}`, token);
	const next = jwt();
	hiddenWhole(`got ${next} back.`, next);
});

test("a JWE with five parts is still one value", () => {
	const { token, parts } = jwe();
	assert.equal(parts.filter(Boolean).length, 5);
	const out = scrubSecrets(`token: ${token}`, cfg);
	for (const part of parts) assert.ok(!out.includes(part), `a part of the JWE is visible: ${out}`);
	hiddenWhole(`token: ${token}`, token);
});

test("a JWE with an empty key part is still one value, IV and auth tag included", () => {
	const { token, parts } = direct();
	assert.match(token, /^eyJ[\w-]+\.\.[\w-]{16}\.[\w-]{128}\.[\w-]{22}$/);
	const out = scrubSecrets(`token: ${token}`, cfg);
	for (const part of parts.filter(Boolean)) assert.ok(!out.includes(part), `a part of the JWE is visible: ${out}`);
	hiddenWhole(`token: ${token}`, token);
});

test("a JWE with an empty key part is one placeholder alone, in prose, in JSON and in a header", () => {
	for (const wrap of [
		(t: string) => t,
		(t: string) => `got ${t} back.`,
		(t: string) => `{"text":"${t}"}`,
		// In escaped JSON the `n` of a `\n` sits right before the token.
		(t: string) => `{"stdout":"ok\\n${t}\\n"}`,
		(t: string) => `Authorization: Bearer ${t}`,
		(t: string) => `curl -H "x-test: sid=${t}; path=/" https://example.com`,
		(t: string) => `open https://example.com/callback?id_token=${t}&state=ok`,
		(t: string) => `saved as ${t}.txt`,
	]) {
		const { token } = direct();
		hiddenWhole(wrap(token), token);
	}
});

test("other encryptions, sizes and header layouts with an empty key part are still one value", () => {
	// A256CBC-HS512: a 16-byte IV and a 32-byte tag.
	const cbc = direct(b64url('{"alg":"dir","enc":"A256CBC-HS512"}'), { iv: 22, tag: 43 }).token;
	hiddenWhole(`got ${cbc} back`, cbc);
	// A short and a long ciphertext.
	for (const text of [1, 22, 4096]) {
		const { token } = direct(DIRECT, { text });
		hiddenWhole(`token: ${token}`, token);
	}
	// `enc` first, more fields, and a header written with spaces.
	for (const header of ['{"enc":"A256GCM","alg":"dir","kid":"key-20"}', '{"typ":"JWT","cty":"JWT","alg":"dir","enc":"A256GCM"}', '{"alg": "dir", "enc": "A256GCM"}', '{"alg":"dir","zip":"DEF","enc" : "A128GCM"}']) {
		const { token } = direct(b64url(header));
		hiddenWhole(`token: ${token}`, token);
	}
});

test("the forms with an empty ciphertext are still one value", () => {
	const withKey = noText();
	assert.match(withKey.token, /^eyJ[\w-]+\.[\w-]{54}\.[\w-]{16}\.\.[\w-]{22}$/);
	hiddenWhole(`token: ${withKey.token}`, withKey.token);
	const bare = directNoText();
	assert.match(bare.token, /^eyJ[\w-]+\.\.[\w-]{16}\.\.[\w-]{22}$/);
	const out = scrubSecrets(`token: ${bare.token}`, cfg);
	for (const part of bare.parts.filter(Boolean)) assert.ok(!out.includes(part), `a part of the JWE is visible: ${out}`);
	hiddenWhole(`token: ${bare.token}`, bare.token);
});

test("a later JWE with the same header is still one value", () => {
	// Every token of one issuer has the same header. Once it is a known
	// value, it must not be hidden on its own and cut the next token apart.
	scrubSecrets(`token=${DIRECT}`, cfg);
	for (let i = 0; i < 3; i++) {
		const { token } = direct();
		hiddenWhole(`Cookie jar holds ${token} for the app`, token);
	}
});

test("a token beside a range is hidden, and the range is kept", () => {
	const range = "eyJsonParser..release-2026.1.candidate";
	for (const token of [jwt(), jwe().token, direct().token, noText().token, directNoText().token]) {
		hiddenWhole(`git log ${range} # token ${token}`, token);
		hiddenWhole(`token ${token} then git log ${range}`, token);
	}
});

test("a token after the two dots of an `eyJ` name is hidden, and the name is kept", () => {
	// Before the fix the name was hidden with a JWT, and a JWE with a key
	// part was cut in two with its auth tag left on screen.
	for (const token of [jwt(), jwe().token, direct().token, noText().token]) hiddenWhole(`git log eyJsonParser..${token}`, token);
});

test("a JWT before the two dots is hidden, and the name after them is kept", () => {
	const token = jwt();
	hiddenWhole(`range ${token}..release-2026.1.candidate`, token);
	const next = jwt();
	hiddenWhole(`range ${next}...release/2.0`, next);
});

test("two tokens on one line are two placeholders", () => {
	const { value: out, tags } = collect(() => scrubSecrets(`first ${direct().token} then ${direct().token} done`, cfg));
	assert.match(out, /^first \[REDACTED-SECRET-[0-9a-f]{8}\] then \[REDACTED-SECRET-[0-9a-f]{8}\] done$/);
	assert.equal(tags.size, 2);
});

// ------------------------------------------------------------------ timing

test("a long line that repeats `eyJ`, a range or a JWE header stays fast", () => {
	const limit = Number(process.env.REDACT_PERF_LIMIT_MS ?? 5_000);
	const size = 50_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	const iv = rnd(16);
	const text = rnd(128);
	for (const unit of [
		"eyJ",
		"eyJ..",
		"eyJ ..",
		"eyJsonParser..",
		"eyJsonParser..feature01.",
		"eyJsonParser..feature01.fix.",
		"eyJsonParser..feature01.fix.candidate ",
		"eyJsonParser..feature01.fix.candidate.",
		"eyJsonParser..feature01.fix.candidate..",
		"eyJsonParser..feature01.fix.candidate/",
		"git log eyJsonParser..release-2026.1.candidate\n",
		// A name at the size limit of a header: each one is decoded once.
		`eyJ${"a".repeat(4090)}..feature01.fix.candidate `,
		`${HS256}..${iv}.${text}.${rnd(22)} `,
		`${DIRECT}..`,
		`${DIRECT}..${iv}.`,
		`${DIRECT}..${iv}.${text}.`,
		`a..${DIRECT}`,
		`${direct().token} `,
		`${direct().token}.`,
		`${direct().token}..`,
	]) {
		const line = fill(unit);
		const t0 = performance.now();
		scrubSecrets(line, cfg);
		const ms = Math.round(performance.now() - t0);
		assert.ok(ms < limit, `${JSON.stringify(unit.slice(0, 60))} repeated to 50k characters took ${ms} ms`);
	}
});
