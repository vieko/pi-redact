// pi-redact#20: a JWE compact token with a key part (`alg: A256KW`, RSA-OAEP):
// `<header>.<encrypted key>.<iv>.<ciphertext>.<tag>`, five parts, none empty.
// Its first three parts were hidden as a JWT, the ciphertext as a value of
// its own, and the auth tag stayed on screen. The token is one placeholder
// now. Every token here is built from fake parts: a real header, and random
// base64url strings of the real lengths for the other four.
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
const RSA_OAEP = b64url('{"alg":"RSA-OAEP","enc":"A256GCM"}');
/** Sizes of the four parts after the header, in characters. */
type Sizes = { key: number; iv: number; text: number; tag: number };
const GCM: Sizes = { key: 54, iv: 16, text: 128, tag: 22 };

function jwe(header = A256KW, sizes: Partial<Sizes> = {}): { token: string; parts: string[] } {
	const s = { ...GCM, ...sizes };
	const parts = [header, rnd(s.key), rnd(s.iv), rnd(s.text), rnd(s.tag)];
	return { token: parts.join("."), parts };
}
const jwt = (): string => [b64url('{"alg":"HS256","typ":"JWT"}'), b64url(`{"sub":"user-20","iat":1795000020,"jti":"${rnd(8)}"}`), rnd(43)].join(".");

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

test("a JWE with a key part is hidden whole, auth tag included", () => {
	const { token, parts } = jwe();
	assert.match(token, /^eyJ[\w-]+\.[\w-]{54}\.[\w-]{16}\.[\w-]{128}\.[\w-]{22}$/);
	const out = scrubSecrets(`token: ${token}`, cfg);
	for (const part of parts) assert.ok(!out.includes(part), `a part of the JWE is visible: ${out}`);
	hiddenWhole(`token: ${token}`, token);
});

test("the token is one placeholder alone, in prose, in JSON and in a header", () => {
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
		const { token } = jwe();
		hiddenWhole(wrap(token), token);
	}
});

test("other key wraps, encryptions and header layouts are hidden whole too", () => {
	// RSA-OAEP with a 2048-bit key: 256 bytes of encrypted key.
	const rsa = jwe(RSA_OAEP, { key: 342 }).token;
	hiddenWhole(`token: ${rsa}`, rsa);
	// A256CBC-HS512: a 16-byte IV, a 32-byte tag and a wrapped 64-byte key.
	const cbc = jwe(b64url('{"alg":"A256KW","enc":"A256CBC-HS512"}'), { key: 96, iv: 22, tag: 43 }).token;
	hiddenWhole(`got ${cbc} back`, cbc);
	// `enc` first, more fields, and a header written with spaces.
	for (const header of ['{"enc":"A256GCM","alg":"RSA-OAEP-256","kid":"key-20"}', '{"typ":"JWT","cty":"JWT","alg":"A256KW","enc":"A256GCM"}', '{"alg": "A256KW", "enc": "A256GCM"}']) {
		const { token } = jwe(b64url(header));
		hiddenWhole(`token: ${token}`, token);
	}
	// A short ciphertext (a few bytes of plaintext) and a long one.
	for (const text of [6, 4000]) {
		const { token } = jwe(A256KW, { text });
		hiddenWhole(`token: ${token}`, token);
	}
});

test("a later JWE with the same header is still one value", () => {
	// Every token of one issuer has the same header. Once it is a known
	// value, it must not be hidden on its own and cut the next token apart.
	scrubSecrets(`token=${A256KW}`, cfg);
	for (let i = 0; i < 3; i++) {
		const { token } = jwe();
		hiddenWhole(`Cookie jar holds ${token} for the app`, token);
	}
});

test("a JWE cut inside its ciphertext is one value", () => {
	const { token, parts } = jwe();
	const cut = token.slice(0, token.length - parts[4]!.length - 40);
	assert.equal(cut.split(".").length, 4);
	hiddenWhole(`token: ${cut}… (truncated`, cut);
});

test("a name after the token is not part of it", () => {
	const { token } = jwe();
	hiddenWhole(`saved as ${token}.txt`, token);
});

// -------------------------------------------------------------------- kept

test("a JWT is still one value of three parts", () => {
	const token = jwt();
	assert.equal(token.split(".").length, 3);
	hiddenWhole(`Authorization: Bearer ${token}`, token);
	const next = jwt();
	hiddenWhole(`got ${next} back.`, next);
});

test("a JWT with two more dotted parts after it is not a JWE: the parts are kept", () => {
	const token = jwt();
	hiddenWhole(`saved as ${token}.backup01.tar_gz_old`, token);
	const next = jwt();
	hiddenWhole(`host ${next}.tokens.example.com.`, next);
});

test("a JWT beside a JWE is still hidden as its own value", () => {
	const { value: out, tags } = collect(() => scrubSecrets(`first ${jwt()} then ${jwe().token} done`, cfg));
	assert.match(out, /^first \[REDACTED-SECRET-[0-9a-f]{8}\] then \[REDACTED-SECRET-[0-9a-f]{8}\] done$/);
	assert.equal(tags.size, 2);
});

test("a dotted name with five parts that is not a JWE is kept", () => {
	// Java and other package names.
	kept("import org.apache.commons.lang3.StringUtils;");
	kept("at com.example.billing.invoice.InvoiceService.render(InvoiceService.java:42)");
	kept("Caused by: java.util.concurrent.locks.ReentrantLock$NonfairSync");
	kept("from google.cloud.storage.blob.acl import BlobACL");
	// Hostnames.
	kept("ping a.b.c.d.e");
	kept("the record db1.internal.eu-west-1.compute.example resolves");
	kept("host api.staging.internal.example.com is up");
	// Version strings.
	kept("installed 1.2.3.4.5 over 1.2.3.4.4");
	kept("chrome 131.0.6778.86.1 and build 2024.11.05.1.rc2");
	// Names that start with the letters of a header.
	kept("the eyJsonParser.core.util.text.Reader class");
	kept("eyJ.b.c.d.e and a.eyJ.c.d.e are not tokens");
});

// ------------------------------------------------------------------ timing

test("a long line that repeats `eyJ` or a JWE header stays fast", () => {
	const limit = Number(process.env.REDACT_PERF_LIMIT_MS ?? 5_000);
	const size = 50_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	const key = rnd(54);
	for (const unit of ["eyJ", "eyJ.", "eyJ ", "eyJhbGciOi.", `${A256KW}`, `${A256KW}.`, `${A256KW}..`, `${A256KW} `, `${A256KW}.${key}.`, `${A256KW}.${key}.${rnd(16)}.x.`, `a.${A256KW}`, `${jwe().token} `]) {
		const text = fill(unit);
		const t0 = performance.now();
		scrubSecrets(text, cfg);
		const ms = Math.round(performance.now() - t0);
		assert.ok(ms < limit, `${JSON.stringify(unit.slice(0, 60))} repeated to 50k characters took ${ms} ms`);
	}
});
