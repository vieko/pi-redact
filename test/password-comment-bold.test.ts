// pi-redact#20: two more places for a password-like key: before a comment
// (`password: x # prod`) and as a Markdown bold label (`**password:** x`).
// Each case takes a fresh fake password in the shape `Blue-Heron-77`, built
// here, so a value hidden by an earlier case cannot make a later one pass.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { hiddenByKey, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const COLORS = ["Blue", "Teal", "Grey", "Rose", "Jade", "Plum", "Gold"];
const BIRDS = ["Heron", "Finch", "Robin", "Egret", "Crane", "Stork", "Wren", "Swift", "Raven", "Quail", "Snipe"];
let made = 0;
/** The next fake password: `Blue-Heron-10`, `Teal-Finch-11`, ... (77 values). */
const pw = (): string => {
	const n = made++;
	return [COLORS[n % COLORS.length], BIRDS[n % BIRDS.length], 10 + n].join("-");
};

const TAG = /\[REDACTED-SECRET-[0-9a-f]{8}\]/g;

/**
 * Scrubs `text` and returns it with each placeholder written as `<T>`. The
 * placeholders must restore to the input, and each must be counted as a value
 * hidden for its key.
 */
function scrub(text: string): string {
	const out = scrubSecrets(text, cfg);
	assert.equal(restore(out), text, "the round trip changed the text");
	for (const tag of out.match(TAG) ?? []) assert.ok(hiddenByKey(tag), "not counted as a password-key value");
	return out.replace(TAG, "<T>");
}

/** `text` holds no secret: it must come back as it went in. */
const kept = (text: string) => assert.equal(scrubSecrets(text, cfg), text);

// 1. A comment after the value.

test("a password before a `#` comment is hidden and the comment is kept", () => {
	assert.equal(scrub(`password: ${pw()} # prod`), "password: <T> # prod");
	assert.equal(scrub(`  db_password: ${pw()} # prod\nnext line`), "  db_password: <T> # prod\nnext line");
	assert.equal(scrub(`- password: ${pw()} # prod`), "- password: <T> # prod");
	assert.equal(scrub(`password: ${pw()}\t# prod\r\nnext line`), "password: <T>\t# prod\r\nnext line");
	assert.equal(scrub(`password: ${pw()} #prod`), "password: <T> #prod");
	assert.equal(scrub(`Passphrase: ${pw()}   # see the runbook: step 3`), "Passphrase: <T>   # see the runbook: step 3");
});

test("a password before a `//` comment is hidden and the comment is kept", () => {
	assert.equal(scrub(`password: ${pw()}  // old`), "password: <T>  // old");
	assert.equal(scrub(`  secret: ${pw()} // rotate me\nnext line`), "  secret: <T> // rotate me\nnext line");
});

test("an assignment with `=` before a comment is hidden", () => {
	assert.equal(scrub(`DB_PASS=${pw()} # rotated`), "DB_PASS=<T> # rotated");
	assert.equal(scrub(`DB_SECRET=${pw()} # rotated`), "DB_SECRET=<T> # rotated");
	assert.equal(scrub(`export API_SECRET=${pw()} # rotated`), "export API_SECRET=<T> # rotated");
	assert.equal(scrub(`password = ${pw()} # rotated`), "password = <T> # rotated");
});

test("after `=` a value of letters or digits only is hidden, as it is without the comment", () => {
	/** A fresh fake password of letters only: `Blue-Heron`. */
	const letters = (): string => pw().replace(/-[0-9]+$/, "");
	/** A fresh fake password of digits only. */
	const digits = (): string => String(40_000 + made++);
	assert.equal(scrub(`DB_SECRET=${letters()}`), "DB_SECRET=<T>");
	assert.equal(scrub(`DB_SECRET=${letters()} # rotated`), "DB_SECRET=<T> # rotated");
	assert.equal(scrub(`DB_PASS=${digits()}`), "DB_PASS=<T>");
	assert.equal(scrub(`DB_PASS=${digits()} # rotated`), "DB_PASS=<T> # rotated");
});

test("`DB_PASSWORD=x # rotated` is hidden as before", () => {
	assert.equal(scrub(`DB_PASSWORD=${pw()} # rotated`), "DB_PASSWORD=<T> # rotated");
});

test("each line of a block with comments is hidden", () => {
	const text = `db:\n  user: deploy # the deploy user\n  password: ${pw()} # prod\n  secret: ${pw()} // old\n  host: db1`;
	assert.equal(scrub(text), "db:\n  user: deploy # the deploy user\n  password: <T> # prod\n  secret: <T> // old\n  host: db1");
});

test("a `#` inside the value is part of it, with a comment after it or not", () => {
	assert.equal(scrub("password: abc#123"), "password: <T>");
	assert.equal(scrub(`password: ${pw()}#${pw()}`), "password: <T>");
	assert.equal(scrub(`password: ${pw()}#${pw()} # prod`), "password: <T> # prod");
	assert.equal(scrub(`password: ${pw()}//${pw()} // old`), "password: <T> // old");
});

test("a prose value before a comment is kept", () => {
	kept("password: required # min 12 chars");
	kept("Password: case-sensitive # at least 12 characters");
	kept("password: (optional) # leave empty for none");
	kept("password: n/a # not used here");
	kept("password: mismatch // the text of the error");
	kept("password: **required** # min 12 chars");
	kept("password: see #123");
});

test("a variable, a placeholder or a call before a comment is kept", () => {
	kept("password: $PW # from the env");
	kept("password: <pw> # fill this in");
	kept("password: ${secret} # from the env");
	kept("password: ******** # hidden");
	kept("password = getpass() # ask the user");
	kept("    password = base64.b16encode(random_bytes[8:])  # Must be valid UTF-8");
	kept("  webhookSecret: process.env.OPENAI_WEBHOOK_SECRET, // env var used by default");
	kept("  password: string // the password of the user");
	kept("password: hash(pw, salt) // salted");
});

test("another key or a count before a comment is kept", () => {
	kept(`username: ${pw()} # prod`);
	kept(`host: ${pw()} // old`);
	kept("pass: 12 # tests");
	kept("pass: 120 # tests");
	kept("pass=120 # tests");
	kept("pass: ok # all green");
});

// 2. The key as a Markdown bold label.

test("a password after a bold label is hidden", () => {
	assert.equal(scrub(`**password:** ${pw()}`), "**password:** <T>");
	assert.equal(scrub(`**Password**: ${pw()}`), "**Password**: <T>");
	assert.equal(scrub(`- **db password:** ${pw()}`), "- **db password:** <T>");
	assert.equal(scrub(`1. **Admin Password:** ${pw()}  \nnext line`), "1. **Admin Password:** <T>  \nnext line");
	assert.equal(scrub(`> **DB_PASSWORD:** ${pw()}\r\nnext line`), "> **DB_PASSWORD:** <T>\r\nnext line");
	assert.equal(scrub(`**the staging db passphrase** : ${pw()}`), "**the staging db passphrase** : <T>");
	assert.equal(scrub(`**db_pass:** ${pw()}`), "**db_pass:** <T>");
});

test("a bold label written with `__` is hidden too", () => {
	assert.equal(scrub(`__password:__ ${pw()}`), "__password:__ <T>");
	assert.equal(scrub(`__Password__: ${pw()}`), "__Password__: <T>");
});

test("a bold label later on the line is hidden", () => {
	assert.equal(scrub(`Log in as **user:** deploy, **password:** ${pw()}`), "Log in as **user:** deploy, **password:** <T>");
	assert.equal(scrub(`The new **password:** ${pw()}`), "The new **password:** <T>");
});

test("each item of a bold list is hidden", () => {
	const text = `- **host:** db1\n- **user:** deploy\n- **password:** ${pw()}\n- **secret**: ${pw()}\n- **port:** 5432`;
	assert.equal(scrub(text), "- **host:** db1\n- **user:** deploy\n- **password:** <T>\n- **secret**: <T>\n- **port:** 5432");
});

test("a code span after a bold label keeps its backticks", () => {
	const value = pw();
	const out = scrubSecrets(`**password:** \`${value}\``, cfg);
	assert.equal(out.replace(TAG, "<T>"), "**password:** `<T>`");
	assert.equal(restore(out.slice("**password:** `".length, -1)), value);
	assert.ok(hiddenByKey(out.slice("**password:** `".length, -1)));
});

test("a bold label before a comment is hidden", () => {
	assert.equal(scrub(`**password:** ${pw()} # prod`), "**password:** <T> # prod");
	assert.equal(scrub(`**Password**: ${pw()}  // old`), "**Password**: <T>  // old");
});

test("prose after a bold label is kept", () => {
	kept("**Password:** see the vault");
	kept("**password:**");
	kept("**password:** ");
	kept("**password:**\nnext line");
	kept("**Password:** required");
	kept("**Password:** (optional)");
	kept("**Password**: n/a");
	kept("**Password:** `mismatch`");
	kept("**Password:** _redacted_");
	kept("**Password:** *unset*");
	kept("**Password:** https://example.com/account/reset");
	kept(`**Password:** ${pw()} is the old one`);
	kept("- **API key**: Set `GOOGLE_CLOUD_API_KEY` or pass `apiKey` in the call options.");
});

test("a variable or a placeholder after a bold label is kept", () => {
	kept("**password:** $PW");
	kept("**password:** <pw>");
	kept("**password:** ${secret}");
	kept("**Password**: ********");
	kept("**password:** `$PW`");
	kept("**password:** `<pw>`");
});

test("a bold label that is not a password key is kept", () => {
	kept(`**Username:** ${pw()}`);
	kept(`- **db host:** ${pw()}`);
	kept(`**password** ${pw()}`);
	kept(`**password hint:** ${pw()}`);
	kept(`**publishable api_key:** ${pw()}`);
	kept("**first pass:** 3.2s");
	kept("**Second pass**: 14ms");
	kept("def connect(self, **secret: Any)");
	kept("total = base ** password: int");
});

// Timing. COMMENT_PASSWORD starts once per line. BOLD_PASSWORD starts once
// per run of `*` or `_`, and every repeat before its value is bounded. A
// pattern that starts again at each trigger word takes seconds on a line of
// this length, and a linear one a few ms, so the limit is fixed and not
// raised by REDACT_PERF_LIMIT_MS (that is for the 8 MB cases).

test("a long line that repeats the trigger words stays fast", () => {
	const size = 50_000;
	const limit = 1_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	const units = [
		"password",
		"password: ",
		"password=",
		"password: x # ",
		"password: Blue-Heron-77 # ",
		"password: Blue-Heron-77 // ",
		"Blue-Heron-77 # ",
		" # ",
		" // ",
		"#",
		"/",
		"**",
		"*",
		"__",
		"_",
		"**password",
		"**password:",
		"**password:** ",
		"**password**: ",
		"__password:__ ",
		"**password:** Blue-Heron-77 ",
		"**password:** Blue-Heron-77 # ",
		"**the db password:** x ",
		"**a b c ",
		"**a ",
		"a ",
		"a_",
		" ",
		"\t",
	];
	for (const unit of units) {
		for (const text of [fill(unit), `- ${fill(unit)}`, `**${fill(unit)}`, `password: ${fill(unit)}`, `**password:** ${fill(unit)}`]) {
			let best = Number.POSITIVE_INFINITY;
			for (let run = 0; run < 3 && best >= limit; run++) {
				const t0 = performance.now();
				scrubSecrets(text, cfg);
				best = Math.min(best, Math.round(performance.now() - t0));
			}
			assert.ok(best < limit, `${JSON.stringify(unit)} repeated to ${text.length} characters took ${best} ms`);
		}
	}
});
