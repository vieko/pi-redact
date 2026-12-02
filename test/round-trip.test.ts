// pi-redact#20: a scrubbed text must restore to its input. Two cases broke
// that, and every test here fails before the change.
//
// 1. The blanks that end a line. Five patterns matched them after the value
//    and did not write them back: `password: x` and two blanks came back with
//    no blanks, whether the value was hidden or kept. The forms: `password: x`
//    (STRONG_LINE), `DB_PASS=<digits>` (ENV_PASS), an app password
//    (APP_PASSWORD), the line under `password: |` (BLOCK_PASSWORD), and a
//    Kubernetes env `value:` (YAML_NAME_VALUE).
//
// 2. A value that an earlier scrub hid. It is a placeholder by the time the
//    patterns read the text, and `, password: <placeholder>` in a list had the
//    `]` of the placeholder read as a bracket that closes the list. The
//    placeholder without its `]` was hidden as a new value, and the text came
//    back with the first placeholder in it. So the text restored the first
//    time a scrub met the value and not the second time. The order of the
//    scrubs is fixed in each test; the last test has the text of the two files
//    of an npm package where this was found.
//
// The values are fake. In part 1 they are plain words, numbers and stand-ins:
// no other rule hides them, and a plain word is not looked for in later
// texts. In part 2 `known()` builds a new value at each call (`tulip48210xk`):
// a word, a number and two letters, which is hidden again wherever it turns
// up later, as a generated password is.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const FLOWERS = ["tulip", "daisy", "aster", "lilac", "poppy", "pansy", "peony"];
let made = 0;
/** The next fake password that a later scrub knows: `tulip48210xk`, `daisy48211xk`, ... */
const known = (): string => {
	const n = made++;
	return `${FLOWERS[n % FLOWERS.length]}${48210 + n}xk`;
};

const TAG = /\[REDACTED-SECRET-[0-9a-f]{8}\]/g;

/**
 * Scrubs `text` and returns it with each placeholder written as `<T>`. The
 * result must restore to the input.
 */
function scrub(text: string): string {
	const out = scrubSecrets(text, cfg);
	assert.equal(restore(out), text, "the round trip changed the text");
	return out.replace(TAG, "<T>");
}

/** `text` holds no secret: it must come back as it went in, and restore to itself. */
const kept = (text: string) => assert.equal(scrub(text), text);

// 1. The blanks that end a line.

test("a Kubernetes env `value:` that is kept keeps the blanks that end its line", () => {
	kept("- name: ROLE\n  value: MASTER  ");
	kept("- name: ROLE\n  value: MASTER\t\n- name: REGION\n  value: north  \n");
	kept('    - name: ROLE\n      value: "MASTER"  \n    - name: TIER\n      value: gold\n');
	kept("- name: ROLE\r\n  value: MASTER  \r\n- name: TIER\r\n  value: gold\r\n");
});

test("a Kubernetes env `value:` that is hidden keeps the blanks that end its line", () => {
	assert.equal(scrub("- name: DB_PASSWORD\n  value: sunflower  "), "- name: DB_PASSWORD\n  value: <T>  ");
	assert.equal(scrub("- name: DB_PASSWORD\n  value: marigold \t\n- name: ROLE\n  value: MASTER\n"), "- name: DB_PASSWORD\n  value: <T> \t\n- name: ROLE\n  value: MASTER\n");
	assert.equal(scrub('    - name: ADMIN_PASSWORD\n      value: "lavender"  \n'), '    - name: ADMIN_PASSWORD\n      value: "<T>"  \n');
	assert.equal(scrub("- name: DB_PASSWORD\r\n  value: primrose  \r\n"), "- name: DB_PASSWORD\r\n  value: <T>  \r\n");
});

test("`password: x` keeps the blanks that end its line, hidden or kept", () => {
	assert.equal(scrub("password: sunflower  "), "password: <T>  ");
	assert.equal(scrub("  - db_password: marigold\t\n  - user: deploy\n"), "  - db_password: <T>\t\n  - user: deploy\n");
	assert.equal(scrub("export API_SECRET=lavender \nnext line"), "export API_SECRET=<T> \nnext line");
	assert.equal(scrub("password: primrose  \r\nuser: deploy\r\n"), "password: <T>  \r\nuser: deploy\r\n");
	// A stand-in and a status are kept, and their blanks with them.
	kept("password: required  \nuser: deploy");
	kept("db_pass: skipped \t\nuser: deploy");
});

test("`DB_PASS=<digits>` keeps the blanks that end its line", () => {
	assert.equal(scrub("DB_PASS=40417  "), "DB_PASS=<T>  ");
	assert.equal(scrub("export SMTP_PASS=20931 \t\nexport SMTP_USER=deploy\n"), "export SMTP_PASS=<T> \t\nexport SMTP_USER=deploy\n");
});

test("an app password keeps the blanks that end its line", () => {
	assert.equal(scrub("smtp_password: tulp dais astr lilc  "), "smtp_password: <T>  ");
	assert.equal(scrub("MAIL_PASSWORD=popy pnsy peny rose\t\nMAIL_USER=deploy\n"), "MAIL_PASSWORD=<T>\t\nMAIL_USER=deploy\n");
});

test("the line under `password: |` keeps the blanks that end it, hidden or kept", () => {
	assert.equal(scrub("password: |\n  sunflower  \nuser: deploy\n"), "password: |\n  <T>  \nuser: deploy\n");
	assert.equal(scrub("db_password: >-\r\n    marigold \t\r\nuser: deploy\r\n"), "db_password: >-\r\n    <T> \t\r\nuser: deploy\r\n");
	kept("password: |\n  $DB_PASSWORD  \nuser: deploy\n");
});

// 2. A value that an earlier scrub hid.

test("a value hidden by an earlier scrub restores in a `, password: x` list", () => {
	const v = known();
	assert.equal(scrub(`password: ${v}`), "password: <T>");
	assert.equal(scrub(`user: deploy, password: ${v}`), "user: deploy, password: <T>");
	assert.equal(scrub(`host: db1; user: deploy; password: ${v}\nnext line`), "host: db1; user: deploy; password: <T>\nnext line");
});

test("the same `, password: x` line restores each time it is scrubbed", () => {
	const text = `user: deploy, password: ${known()}`;
	const first = scrubSecrets(text, cfg);
	const second = scrubSecrets(text, cfg);
	assert.equal(restore(first), text);
	assert.equal(restore(second), text, "the round trip changed the text of the second scrub");
	assert.equal(second, first);
});

test("a known value restores before a `,`, a `;` and a closing bracket", () => {
	const v = known();
	assert.equal(scrub(`db_password: ${v}`), "db_password: <T>");
	assert.equal(scrub(`user: deploy, password: ${v}, host: db1`), "user: deploy, password: <T>, host: db1");
	assert.equal(scrub(`user: deploy; db_password: ${v}; host: db1`), "user: deploy; db_password: <T>; host: db1");
	assert.equal(scrub(`(user: deploy, password: ${v})`), "(user: deploy, password: <T>)");
	assert.equal(scrub(`{user: deploy, secret: ${v}}`), "{user: deploy, secret: <T>}");
	assert.equal(scrub(`[user: deploy, password: ${v}]`), "[user: deploy, password: <T>]");
	assert.equal(scrub(`login ok, db_password: ${v}  \r\nnext line`), "login ok, db_password: <T>  \r\nnext line");
});

test("a list value that ends in a known value is hidden as one value", () => {
	const v = known();
	assert.equal(scrub(`password: ${v}`), "password: <T>");
	assert.equal(scrub(`user: deploy, password: x-${v}`), "user: deploy, password: <T>");
	assert.equal(scrub(`(user: deploy, password: x-${v})`), "(user: deploy, password: <T>)");
});

test("minified code met in two files restores in both", () => {
	// The shape of two files of @earendil-works/pi-coding-agent 1.6.0, scrubbed
	// in this order by one process: bedrock-converse-stream.js, then
	// chunk-EVSO24NP.js. The second did not restore.
	const code = "apiKey:apiKey||options?.apiKey";
	const first = `return streamBedrock(model,context,{signal:options?.signal,${code},fetch:options?.fetch})`;
	const second = `const base={telemetry:options?.telemetry,${code},fetch:options?.fetch,transport:options?.transport};`;
	scrub(first);
	scrub(second);
	scrub(first);
});
