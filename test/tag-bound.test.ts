// pi-redact#20: a value cut inside a placeholder. Most password patterns take
// at most 200 characters. When an earlier scrub hid a value, the text holds
// its placeholder, and a long value before it (`--password <190 chars><T>`)
// made the bound fall inside the placeholder. The value was minted with half
// a placeholder in it, and the text restored to the placeholder text, not to
// the input. pairOut now gives the cut part back to the text, so the
// placeholder stays whole. The cases fail on main at the cut lengths.
//
// The values are fake: `known()` builds a new word, number and two letters at
// each call, hidden once as `password: x` so that later texts hold its
// placeholder. The run before it is `a`s, which no rule hides on its own.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { cutTagLength, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const FLOWERS = ["tulip", "daisy", "aster", "lilac", "poppy", "pansy", "peony"];
let made = 0;
/** A placeholder for a new fake password that a scrub hid. */
const placeholder = (): { value: string; tag: string } => {
	const n = made++;
	const value = `${FLOWERS[n % FLOWERS.length]}${58210 + n}xk`;
	const out = scrubSecrets(`password: ${value}`, cfg);
	const tag = out.slice("password: ".length);
	assert.match(tag, /^\[REDACTED-SECRET-[0-9a-f]{8}\]$/);
	return { value, tag };
};

/** Each form with `V` for the value; the forms whose bound cut a placeholder on main, and their neighbours. */
const FORMS = [
	"x password=V more",
	"sshpass -p V ssh host",
	"openssl enc -pass pass:V -in f",
	"login --password V more",
	"echo 'password=V' > f",
	"curl -u bob:V https://host",
	"mysql -pV db",
	"smbclient -U bob%V //host/share",
	"net user alice V /add",
	"htpasswd -b f bob V",
	"password: V",
	"user: deploy, password: V",
];

test("a value cut inside a placeholder restores to its input, for every cut", () => {
	for (const form of FORMS) {
		const { value, tag } = placeholder();
		for (let n = 160; n <= 205; n++) {
			for (const after of ["", "x", " more"]) {
				const text = form.replace("V", "a".repeat(n) + tag + after);
				const out = scrubSecrets(text, cfg);
				assert.equal(restore(out), restore(text), `${form} at ${n}`);
				assert.ok(!out.includes(value), `${form} at ${n}: the value is visible`);
			}
		}
	}
});

test("the start of a placeholder at the end of a value is found, and nothing else", () => {
	const { tag } = placeholder();
	for (let i = 1; i < tag.length; i++) assert.equal(cutTagLength(`abc${tag.slice(0, i)}`), i);
	assert.equal(cutTagLength(`abc${tag}`), 0);
	assert.equal(cutTagLength("abc"), 0);
	assert.equal(cutTagLength("abc[x"), 0);
	assert.equal(cutTagLength("abc[REDACTED-SECRET-12g"), 0);
	assert.equal(cutTagLength("[REDACTED-EMAIL-1"), 17);
});
