// pi-redact#20: secrets that stand alone, with no key name before them. A
// Slack session token, an AWS session token, a JWE with an empty key part
// and a 1Password Secret Key were left in the clear, in whole or in part.
// Every value here is built at run time from a fixed pattern, in the shape
// of the real thing and the key of nothing.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { collect, findVendorKeys, restore, scrubSecrets, walk } from "../src/detect.ts";

const cfg = buildConfig({});
const ONE_TAG = /^\[REDACTED-SECRET-[0-9a-f]{8}\]$/;

/** `n` characters of `abc`, a fixed pattern that `salt` shifts, so two values never match. */
const pattern = (abc: string, n: number, salt: number): string => Array.from({ length: n }, (_, i) => abc[(i * 7 + salt * 13 + ((i * i) >> 3)) % abc.length]).join("");
const digits = (n: number, salt: number) => pattern("0123456789", n, salt);
const hex = (n: number, salt: number) => pattern("0123456789abcdef", n, salt);
const upper = (n: number, salt: number) => pattern("ABCDEFGHJKLMNPQRSTVWXYZ23456789", n, salt);
/** `n` bytes that are not text: a fixed pattern over all 256 values. */
const bytes = (n: number, salt: number): Buffer => Buffer.from(Array.from({ length: n }, (_, i) => (i * 73 + salt * 41 + ((i * i) >> 2)) % 256));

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

/** The history scan (`scripts/scrub-sessions.ts`) only rewrites what `findVendorKeys` returns. */
const vendorKeys = (text: string): string[] => findVendorKeys(text).map((k) => k.value);

// ------------------------------------------------- 1. Slack session tokens

const slackSession = (salt: number): string => `${"xox"}c-${digits(12, salt)}-${digits(13, salt + 1)}-${digits(13, salt + 2)}-${hex(64, salt)}`;
/** The `d` cookie: `xoxd-` and base64, as the browser stores it (URL-encoded) or decoded. */
const slackCookie = (salt: number, encoded: boolean): string => {
	const body = Buffer.concat([bytes(45, salt), Buffer.from([0xfb, 0xef, 0xbf]), bytes(46, salt + 1)]).toString("base64");
	for (const c of "+/=") assert.ok(body.includes(c), `the body holds ${c}`);
	return `${"xox"}d-${encoded ? encodeURIComponent(body) : body}`;
};

test("a Slack session token (xoxc-) with no key name is hidden", () => {
	const token = slackSession(1);
	assert.match(token, /^xoxc-[0-9]{12}-[0-9]{13}-[0-9]{13}-[0-9a-f]{64}$/);
	hiddenWhole(`I copied ${token} from the browser`, token);
	hiddenWhole(slackSession(2), slackSession(2));
	hiddenWhole(`{"text":"${slackSession(3)}"}`, slackSession(3));
});

test("a Slack session cookie (xoxd-) with no key name is hidden whole, URL-encoded or not", () => {
	const encoded = slackCookie(1, true);
	assert.match(encoded, /^xoxd-[A-Za-z0-9%]+%3D$/);
	hiddenWhole(`then ${encoded} goes in the request`, encoded);
	hiddenWhole(`curl -H "x-test: d=${slackCookie(2, true)}; d-s=1700000000" https://example.com`, slackCookie(2, true));
	const decoded = slackCookie(3, false);
	hiddenWhole(`decoded it is ${decoded} and that is all`, decoded);
});

test("the history scan finds Slack session tokens, also one glued to a word", () => {
	const token = slackSession(4);
	const cookie = slackCookie(4, true);
	assert.deepEqual(vendorKeys(`I copied ${token} from the browser`), [token]);
	assert.deepEqual(vendorKeys(`cookie ${cookie} here`), [cookie]);
	assert.deepEqual(vendorKeys(`token=set${token}`), [token]);
});

test("the Slack prefixes alone, and words that hold them, are kept", () => {
	for (const text of ["Slack has xoxc- and xoxd- tokens.", "the boxoxc-firstpart-secondpart-thirdpart package", "see the foxoxd-abcdefghijklmnopqrstuvwxyz branch"]) {
		assert.equal(scrubSecrets(text, cfg), text);
		assert.deepEqual(vendorKeys(text), []);
	}
});

// --------------------------------------------------- 2. AWS session tokens

// A session token is base64 of a binary record that starts with a fixed
// header, so every token starts with the same characters.
const AWS_HEADERS: Record<string, Buffer> = {
	FwoGZXIvYXdzE: Buffer.concat([Buffer.from([0x17, 0x0a, 0x06]), Buffer.from("er/aws"), Buffer.from([0x10])]),
	FQoGZXIvYXdzE: Buffer.concat([Buffer.from([0x15, 0x0a, 0x06]), Buffer.from("er/aws"), Buffer.from([0x10])]),
	IQoJb3JpZ2luX2VjE: Buffer.concat([Buffer.from([0x21, 0x0a, 0x09]), Buffer.from("origin_ec"), Buffer.from([0x10])]),
};
function awsSessionToken(start: string, length: number, salt: number): string {
	const header = AWS_HEADERS[start]!;
	const token = Buffer.concat([header, bytes(length, salt)]).toString("base64").slice(0, length);
	assert.ok(token.startsWith(start) && token.length === length && /[+/]/.test(token));
	return token;
}

test("a bare AWS session token is hidden whole: after a word, alone, in JSON", () => {
	const token = awsSessionToken("FwoGZXIvYXdzE", 280, 1);
	hiddenWhole(`token ${token}`, token);
	hiddenWhole(awsSessionToken("FwoGZXIvYXdzE", 280, 2), awsSessionToken("FwoGZXIvYXdzE", 280, 2));
	hiddenWhole(`{"stdout":"${awsSessionToken("FwoGZXIvYXdzE", 280, 3)}\\n"}`, awsSessionToken("FwoGZXIvYXdzE", 280, 3));
	// Padding at the end belongs to the token.
	const padded = `${awsSessionToken("FwoGZXIvYXdzE", 282, 4)}==`;
	hiddenWhole(`token ${padded} end`, padded);
});

test("the other AWS session token headers and lengths are hidden whole too", () => {
	const older = awsSessionToken("FQoGZXIvYXdzE", 356, 5);
	hiddenWhole(`token ${older}`, older);
	const sso = awsSessionToken("IQoJb3JpZ2luX2VjE", 1108, 6);
	hiddenWhole(`the session token is\n${sso}\nand it expires in an hour`, sso);
	// Shorter than the 256 characters that parkMedia takes for a blob.
	const short = awsSessionToken("FwoGZXIvYXdzE", 180, 7);
	hiddenWhole(`token ${short}`, short);
});

test("the history scan finds a bare AWS session token", () => {
	for (const start of Object.keys(AWS_HEADERS)) {
		const token = awsSessionToken(start, 280, 8);
		assert.deepEqual(vendorKeys(`token ${token}`), [token]);
	}
});

test("base64 that is not an AWS session token is kept: bare, with the header inside it, under a media key", () => {
	const blob = bytes(210, 9).toString("base64");
	assert.equal(blob.length, 280);
	assert.equal(scrubSecrets(`token ${blob}`, cfg), `token ${blob}`);
	// The header in the middle of a base64 run does not start a token.
	const token = awsSessionToken("FwoGZXIvYXdzE", 280, 10);
	for (const inside of [`${blob}${token}`, `${blob}+${token}`, `${blob}/${token}`]) {
		assert.equal(scrubSecrets(`output ${inside}`, cfg), `output ${inside}`);
		assert.deepEqual(vendorKeys(`output ${inside}`), []);
	}
	// The header alone is not a token.
	assert.equal(scrubSecrets("tokens start with FwoGZXIvYXdzE or IQoJb3JpZ2luX2VjE", cfg), "tokens start with FwoGZXIvYXdzE or IQoJb3JpZ2luX2VjE");
	// Media: an image under a media key, base64 under the other media keys, a data URI.
	const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), bytes(4000, 11)]).toString("base64");
	const media = { content: [{ type: "image", data: png }], file: { base64: bytes(3000, 12).toString("base64") }, resource: { blob: bytes(3000, 13).toString("base64") } };
	assert.deepEqual(walk(media, (s) => scrubSecrets(s, cfg)), media);
	const uri = `<img src="data:image/png;base64,${png}">`;
	assert.equal(scrubSecrets(uri, cfg), uri);
});

// ------------------------------------------- 3. JWE with an empty key part

const b64url = (v: object | Buffer): string => (Buffer.isBuffer(v) ? v : Buffer.from(JSON.stringify(v))).toString("base64url");
/** `<header>..<iv>.<ciphertext>.<tag>`: direct encryption, so the key part is empty. */
function jwe(enc: string, ivBytes: number, tagBytes: number, salt: number): { token: string; parts: string[] } {
	const parts = [b64url({ alg: "dir", enc }), "", b64url(bytes(ivBytes, salt)), b64url(bytes(96, salt + 1)), b64url(bytes(tagBytes, salt + 2))];
	return { token: parts.join("."), parts };
}

test("a JWE with an empty key part is hidden whole, IV and auth tag included", () => {
	const { token, parts } = jwe("A256GCM", 12, 16, 1);
	assert.match(token, /^eyJ[\w-]+\.\.[\w-]{16}\.[\w-]+\.[\w-]{22}$/);
	const out = scrubSecrets(`token: ${token}`, cfg);
	for (const part of parts.filter(Boolean)) assert.ok(!out.includes(part), "a part of the JWE is visible");
	hiddenWhole(`token: ${token}`, token);
	hiddenWhole(`got ${jwe("A256GCM", 12, 16, 4).token} back.`, jwe("A256GCM", 12, 16, 4).token);
	hiddenWhole(`{"text":"${jwe("A256CBC-HS512", 16, 32, 7).token}"}`, jwe("A256CBC-HS512", 16, 32, 7).token);
	// In escaped JSON the `n` of a `\n` sits right before the token.
	hiddenWhole(`{"stdout":"ok\\n${jwe("A256GCM", 12, 16, 24).token}\\n"}`, jwe("A256GCM", 12, 16, 24).token);
});

test("a later JWE with the same header is still one value", () => {
	// Every token of one issuer has the same header. Once it is a known
	// value, it must not be hidden on its own and cut the next token apart.
	const header = b64url({ alg: "dir", enc: "A256GCM" });
	scrubSecrets(`token=${header}`, cfg);
	for (const salt of [10, 13, 16]) {
		const { token } = jwe("A256GCM", 12, 16, salt);
		assert.ok(token.startsWith(`${header}..`));
		hiddenWhole(`Cookie jar holds ${token} for the app`, token);
	}
});

test("a JWT beside a JWE is still hidden as its own value", () => {
	const jwt = [b64url({ alg: "HS256", typ: "JWT" }), b64url({ sub: "user-20", iat: 1795000020 }), b64url(bytes(32, 20))].join(".");
	const { token } = jwe("A256GCM", 12, 16, 21);
	const { value: out, tags } = collect(() => scrubSecrets(`first ${jwt} then ${token} done`, cfg));
	assert.match(out, /^first \[REDACTED-SECRET-[0-9a-f]{8}\] then \[REDACTED-SECRET-[0-9a-f]{8}\] done$/);
	assert.equal(tags.size, 2);
});

test("two dots after an eyJ word are not a JWE", () => {
	for (const text of ["git log eyJsonParser..main -- src/a.b.c", "the range eyJsonParser..v1.2.3 is empty"]) assert.equal(scrubSecrets(text, cfg), text);
});

// ------------------------------------------------ 4. 1Password Secret Key

const secretKey = (salt: number): string => ["A3", upper(6, salt), upper(6, salt + 1), upper(5, salt + 2), upper(5, salt + 3), upper(5, salt + 4), upper(5, salt + 5)].join("-");

test("a 1Password Secret Key with no key name is hidden", () => {
	const key = secretKey(1);
	assert.match(key, /^A3-[A-Z0-9]{6}-[A-Z0-9]{6}(?:-[A-Z0-9]{5}){4}$/);
	hiddenWhole(`use ${key} to sign in`, key);
	hiddenWhole(secretKey(2), secretKey(2));
	hiddenWhole(`"${secretKey(3)}",`, secretKey(3));
	assert.deepEqual(vendorKeys(`use ${secretKey(4)} to sign in`), [secretKey(4)]);
});

test("an A3- code in another shape is kept", () => {
	const key = secretKey(5);
	for (const text of [
		"paper size A3-LANDSC-PORTRT",
		// Too short, too long, and a group of the wrong size.
		`part ${key.slice(0, -6)} is in stock`,
		`part ${key}-${upper(5, 6)} is in stock`,
		`part ${key}X is in stock`,
		`part ${key.slice(0, 9)}${upper(1, 7)}${key.slice(9)} is in stock`,
	]) {
		assert.equal(scrubSecrets(text, cfg), text);
		assert.deepEqual(vendorKeys(text), []);
	}
});
