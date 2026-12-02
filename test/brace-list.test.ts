// pi-redact#20: a password-like key later in a brace map. `{password: x}` has
// been hidden since #40, but `{user: u, password: x}` kept x on screen: a
// plain name before the brace that closes a list was read as code, and a
// blank before the brace ended the match. In a brace map the value is now
// judged as the first key's value is (CODE_NAME): a name in code and the
// brace of a destructuring are kept, a plain word or a word with a digit is
// hidden. A `;` list in braces is a type and keeps the old rule.
//
// The values are fake and low in entropy, so no other rule hides them:
// `word()` walks a list of plain words, `short()` builds a new word and
// number at each call.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { hiddenByKey, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const WORDS = ["sunflower", "marigold", "lavender", "primrose", "foxglove", "bluebell", "snowdrop", "hollyhock"];
const FLOWERS = ["tulip", "daisy", "aster", "lilac", "poppy", "pansy", "peony"];
let made = 0;
const word = (): string => WORDS[made++ % WORDS.length]!;
const short = (): string => {
	const n = made++;
	return `${FLOWERS[n % FLOWERS.length]}${30 + n}`;
};
const TAG = /\[REDACTED-SECRET-[0-9a-f]{8}\]/g;

function scrub(text: string): string {
	const out = scrubSecrets(text, cfg);
	assert.equal(restore(out), text, "the round trip changed the text");
	for (const tag of out.match(TAG) ?? []) assert.ok(hiddenByKey(tag), "not counted as a password-key value");
	return out.replace(TAG, "<T>");
}
const kept = (text: string) => assert.equal(scrubSecrets(text, cfg), text);

test("a password later in a brace map is hidden", () => {
	assert.equal(scrub(`{user: u, password: ${word()}}`), "{user: u, password: <T>}");
	assert.equal(scrub(`{ user: u, password: ${short()} }`), "{ user: u, password: <T> }");
	assert.equal(scrub(`{user: u, password: ${short()}, port: 1}`), "{user: u, password: <T>, port: 1}");
	assert.equal(scrub(`{user: u,password: ${short()}}`), "{user: u,password: <T>}");
	assert.equal(scrub(`{user: u, db_password: ${short()}}`), "{user: u, db_password: <T>}");
	assert.equal(scrub(`{user: u, secret: ${short()}}`), "{user: u, secret: <T>}");
	assert.equal(scrub(`{ user: 'u', password: ${word()} }`), "{ user: 'u', password: <T> }");
	assert.equal(scrub(`db: {user: u, password: ${short()}}`), "db: {user: u, password: <T>}");
});

test("a password later in a brace map is hidden before a comment", () => {
	assert.equal(scrub(`{user: u, password: ${short()}}  // old`), "{user: u, password: <T>}  // old");
	assert.equal(scrub(`{user: u, password: ${word()}} # prod`), "{user: u, password: <T>} # prod");
});

test("a name in code later in a brace map is kept", () => {
	kept("const body = { user: name, password: pass }");
	kept("const body = {user: name, password: pass}");
	kept("{ user, password: resolvedKey }");
	kept("{ user, password: hashed_password }");
	kept("{ user: u, password: API_KEY }");
	kept("{ user: u, password: process.env.PW }");
	kept("{a: 1, password: this.pw}");
	kept("{ user: u, password: input?.pw }");
	kept("{ user: string, password: string }");
	kept("{ user: u, password: hash }");
});

test("a destructuring, a call or an index in the braces, and a type, are kept", () => {
	kept(`const { user, password: ${word()} } = body`);
	kept(`let { a, secret: ${word()} } = store`);
	kept(`{ a: f(x, password: ${word()}) }`);
	kept(`{ a: [x, password: ${word()}] }`);
	kept("type Login = { user: string; password: Hash; role: Role }");
	kept("type Login = {user: string; password: Hash; role: Role}");
	kept(`\${a}, password: ${word()}}`);
});

test("a key later in a list outside braces keeps the old rule", () => {
	kept(`user: deploy, password: ${word()})`);
	kept("login(user, password: pass)");
	assert.equal(scrub(`user: deploy, password: ${short()}`), "user: deploy, password: <T>");
});

// Timing: the blanks before the closing bracket are bounded, so a line of
// list items, blanks or brackets costs a fixed amount per `,`. The limit is
// fixed, as in the other 50,000-character line cases.
test("a long line of list items and blanks stays fast", () => {
	const size = 50_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	for (const unit of ["{a: 1, password: x ", ", password: abc", ", password: abc" + " ".repeat(60), ", password: a)} ", "{, password: "]) {
		const t0 = performance.now();
		scrubSecrets(fill(unit), cfg);
		assert.ok(performance.now() - t0 < 1_000, `${JSON.stringify(unit)} took too long`);
	}
});
