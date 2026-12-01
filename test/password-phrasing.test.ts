// pi-redact#20: three more places for a password-like key: the start of a
// line with more text after the value, after a word, and right after a quote.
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

// 1. The key at the start of a line, with more text after the value.

test("a password at the start of a line with more items after it is hidden", () => {
	assert.equal(scrub(`password: ${pw()}, user: deploy`), "password: <T>, user: deploy");
	assert.equal(scrub(`password: ${pw()}; user: deploy; host: db1`), "password: <T>; user: deploy; host: db1");
	assert.equal(scrub(`  db_password: ${pw()}, host: db1\nnext line`), "  db_password: <T>, host: db1\nnext line");
	assert.equal(scrub(`- password: ${pw()}, user: deploy`), "- password: <T>, user: deploy");
	assert.equal(scrub(`password: ${pw()}, user: deploy\r\nnext line`), "password: <T>, user: deploy\r\nnext line");
});

test("a later password-like key on the same line is hidden too", () => {
	assert.equal(scrub(`password: ${pw()}, secret: ${pw()}`), "password: <T>, secret: <T>");
});

test("the password alone on a line is hidden as before", () => {
	assert.equal(scrub(`password: ${pw()}`), "password: <T>");
});

test("code with `password:` at the start of a list is kept", () => {
	kept("{ password: pass, user: name }");
	kept("(password: string, user: string) => {");
	kept("password: pass, user: name");
	kept("  password: string, user: string");
	kept("password: user.password, name: user.name");
	kept("password: hash(pw, salt), user: name");
	kept("password: parts[1], user: parts[0]");
});

test("a placeholder, a variable or a status before the `,` is kept", () => {
	kept("password: $PW, user: deploy");
	kept("password: <pw>, user: deploy");
	kept("password: ${secret}, user: deploy");
	kept("password: ****, user: deploy");
	kept("Password: required, at least 12 characters");
	kept("Password: case-sensitive, at least 12 characters");
	kept("pass: 12, fail: 0");
});

// 2. The key after a word.

test("a password after a word is hidden", () => {
	assert.equal(scrub(`the db password: ${pw()}`), "the db password: <T>");
	assert.equal(scrub(`the staging db_password: ${pw()}`), "the staging db_password: <T>");
	assert.equal(scrub(`12:01:07 INFO admin password: ${pw()}\nnext line`), "12:01:07 INFO admin password: <T>\nnext line");
	assert.equal(scrub(`the db password: ${pw()}\r\nnext line`), "the db password: <T>\r\nnext line");
	assert.equal(scrub(`Your new passphrase:   ${pw()}  `), "Your new passphrase:   <T>  ");
});

test("prose with `password:` after a word is kept", () => {
	kept("the password: see the vault");
	kept("reset your password: open Settings");
	kept("invalid password: mismatch");
	kept("the db password: (optional)");
	kept("the db password: n/a");
	kept("wrong password: denied.");
	kept("the usual error is invalid password: `mismatch`,");
	kept("the db password: **required**");
	kept("reset your password: https://example.com/account/reset");
	kept("Enter your password: ");
	kept(`the db password: ${pw()} is in the vault`);
});

test("a placeholder or a variable after a word is kept", () => {
	kept("the db password: $PW");
	kept("the db password: <pw>");
	kept("the db password: ${secret}");
	kept("the db password: ********");
});

test("code with `password:` after a word is kept", () => {
	kept("let password: string");
	kept("let password: Uint8Array");
	kept("private readonly password: Vec<u8>");
	kept("lambda password: check(password)");
});

test("a short name after a word is prose, unless it has a prefix", () => {
	kept("first pass: 3.2s");
	kept("second pass: 14ms");
	assert.equal(scrub(`the db_pass: ${pw()}`), "the db_pass: <T>");
});

// 3. The key right after a quote.

test("a quoted password in a quoted assignment is hidden", () => {
	assert.equal(scrub(`echo 'password="${pw()}"'`), `echo 'password="<T>"'`);
	assert.equal(scrub(`echo "password='${pw()}'"`), `echo "password='<T>'"`);
	assert.equal(scrub(`echo 'DB_PASSWORD="${pw()}"' >> .env`), `echo 'DB_PASSWORD="<T>"' >> .env`);
	assert.equal(scrub(`ssh db1 "export PGPASSWORD='${pw()}'; psql"`), `ssh db1 "export PGPASSWORD='<T>'; psql"`);
	assert.equal(scrub(`echo 'password: "${pw()}"' > app.yml`), `echo 'password: "<T>"' > app.yml`);
});

test("the same with the inner quotes escaped is hidden", () => {
	assert.equal(scrub(`const line = "password=\\"${pw()}\\""`), 'const line = "password=\\"<T>\\""');
	const line = JSON.stringify({ command: `echo 'password="${pw()}"'` });
	assert.equal(scrub(line), `{"command":"echo 'password=\\"<T>\\"'"}`);
});

test("a string that ends after the key is kept", () => {
	kept(`const line = 'password="' + pw + '"'`);
	kept('const line = "password=\\"" + pw + "\\""');
	kept('print("password: " + pw + " user: " + user)');
	kept(`grep 'password="' config.ini | grep -v "example"`);
	kept(`const line = "password=" + "${pw()}"`);
});

test("a placeholder, a variable or another key after a quote is kept", () => {
	kept(`echo 'password="$PW"'`);
	kept(`echo "password='<pw>'"`);
	kept("echo 'password=\"${secret}\"'");
	kept(`echo 'username="${pw()}"'`);
});

// Timing. Each new pattern has one starting point per run: the start of a
// line, the last character of a word before blanks, a quote. A pattern that
// starts again at each trigger word takes 2 to 4 s on a line of this length,
// and a linear one about 20 ms, so the limit is fixed and not raised by
// REDACT_PERF_LIMIT_MS (that is for the 8 MB cases).

test("a long line that repeats the trigger words stays fast", () => {
	const size = 50_000;
	const limit = 1_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	const units = [
		"password",
		"password: ",
		"password.",
		"password: x, ",
		"password: Blue-Heron-77, ",
		"the password: ",
		"the db password: Blue-Heron-77 ",
		"'password=\"",
		"\"password='",
		"'password=\"x",
		"'password=\"\\",
		"a ",
		" ",
		"'",
	];
	for (const unit of units) {
		for (const text of [fill(unit), `the ${fill(unit)}`, `'${fill(unit)}`]) {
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
