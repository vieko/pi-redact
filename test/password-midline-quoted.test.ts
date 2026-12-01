// pi-redact#20: two more shapes of a password under a password-like key: a
// key later on a line with a comment after the value
// (`- name: db  password: x  // old`), and a Markdown bold key with the value
// in quotes (`**Password:** "x"`).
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
/** The next fake password: `Blue-Heron-10`, `Teal-Finch-11`, ... The number makes each one new. */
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

// 1. A key later on the line, with a comment after the value.

test("a password after a word and before a `#` comment is hidden", () => {
	assert.equal(scrub(`db: host=pg1 password: ${pw()} # rotated`), "db: host=pg1 password: <T> # rotated");
	assert.equal(scrub(`the db password: ${pw()} # prod`), "the db password: <T> # prod");
	assert.equal(scrub(`  staging db_password: ${pw()} # prod\nnext line`), "  staging db_password: <T> # prod\nnext line");
	assert.equal(scrub(`the passphrase: ${pw()}\t# prod\r\nnext line`), "the passphrase: <T>\t# prod\r\nnext line");
	assert.equal(scrub(`the secret: ${pw()} #prod`), "the secret: <T> #prod");
	assert.equal(scrub(`node   password : ${pw()}   # see the runbook: step 3`), "node   password : <T>   # see the runbook: step 3");
});

test("a password after a word and before a `//` comment is hidden", () => {
	assert.equal(scrub(`  - name: db  password: ${pw()}  // old`), "  - name: db  password: <T>  // old");
	assert.equal(scrub(`the api_key: ${pw()} // rotate me\nnext line`), "the api_key: <T> // rotate me\nnext line");
});

test("a password after a `,` or `;` and before a comment is hidden", () => {
	assert.equal(scrub(`user: deploy, password: ${pw()} # prod`), "user: deploy, password: <T> # prod");
	assert.equal(scrub(`host: db1; user: deploy; password: ${pw()}  // old`), "host: db1; user: deploy; password: <T>  // old");
	assert.equal(scrub(`login ok,db_password: ${pw()} # prod\r\nnext line`), "login ok,db_password: <T> # prod\r\nnext line");
});

test("a bracket that closes the list stays outside the placeholder", () => {
	assert.equal(scrub(`{user: deploy, password: ${pw()}} # prod`), "{user: deploy, password: <T>} # prod");
	assert.equal(scrub(`(user: deploy, password: ${pw()}) // old`), "(user: deploy, password: <T>) // old");
});

test("a short key is hidden after a `,`, and after a word when it has a prefix", () => {
	assert.equal(scrub(`user: deploy, pass: ${pw()} # prod`), "user: deploy, pass: <T> # prod");
	assert.equal(scrub(`the db_pass: ${pw()} # prod`), "the db_pass: <T> # prod");
});

test("each key of a line with two comments is hidden", () => {
	assert.equal(scrub(`old password: ${pw()} # prod, new secret: ${pw()} // staging`), "old password: <T> # prod, new secret: <T> // staging");
});

test("each line of a block is hidden", () => {
	const text = `- name: db  user: deploy  # the deploy user\n- name: db  password: ${pw()}  # prod\n- name: mq  secret: ${pw()}  // old\n- name: db  host: db1`;
	assert.equal(scrub(text), "- name: db  user: deploy  # the deploy user\n- name: db  password: <T>  # prod\n- name: mq  secret: <T>  // old\n- name: db  host: db1");
});

test("a `#` inside the value is part of it, with a comment after it or not", () => {
	assert.equal(scrub("password: abc#123"), "password: <T>");
	assert.equal(scrub(`the password: ${pw()}#${pw()} # prod`), "the password: <T> # prod");
	assert.equal(scrub(`the password: ${pw()}//${pw()} // old`), "the password: <T> // old");
	assert.equal(scrub(`user: deploy, password: ${pw()}#${pw()} # prod`), "user: deploy, password: <T> # prod");
});

// Not a fix: `password=` was taken anywhere on a line before this change
// (KV_PASSWORD), with a comment after it or not. These pass on both sides.
test("`password=x # rotated` later on a line is hidden as before", () => {
	assert.equal(scrub(`db: host=pg1 password=${pw()} # rotated`), "db: host=pg1 password=<T> # rotated");
	assert.equal(scrub(`db: host=pg1 db_password=${pw()}  // old`), "db: host=pg1 db_password=<T>  // old");
});

test("the forms without a comment are hidden as before", () => {
	assert.equal(scrub(`the db password: ${pw()}`), "the db password: <T>");
	assert.equal(scrub(`user: deploy, password: ${pw()}`), "user: deploy, password: <T>");
	assert.equal(scrub(`password: ${pw()} # prod`), "password: <T> # prod");
});

test("a prose value later on a line and before a comment is kept", () => {
	kept("the password: required # min 12 chars");
	kept("The Password: case-sensitive # at least 12 characters");
	kept("the password: (optional) # leave empty for none");
	kept("the password: n/a # not used here");
	kept("invalid password: mismatch // the text of the error");
	kept("user: deploy, password: required # min 12 chars");
	kept("the password: see #123");
	kept("Type the password: then press enter # twice");
	kept("the password: https://example.com/account/reset # the reset page");
	kept(`the password: ${pw()} is the old one # prod`);
});

test("a variable or a placeholder later on a line and before a comment is kept", () => {
	kept("the password: $DB_PASS # from the env");
	kept("the password: <password> # fill this in");
	kept("the password: ${{ secrets.X }} # from the store");
	kept("the secret: ${{ secrets.DB_PASSWORD }} # from the store");
	kept("the password: ${DB_PASS} # from the env");
	kept("the password: ******** # hidden");
	kept("user: deploy, password: $DB_PASS # from the env");
	kept("user: deploy, password: <password> # fill this in");
	kept("user: deploy, password: ${{ secrets.X }} # from the store");
	kept("db: host=pg1 password=$DB_PASS # rotated");
	kept("db: host=pg1 password=<password> # rotated");
	kept("db: host=pg1 password=${{ secrets.X }} # rotated");
});

test("a comment that names a password with no value is kept", () => {
	kept("# password: see vault");
	kept("// password: see vault");
	kept("x = 1 # password: see vault");
	kept("x = 1 # the password: see vault");
	kept("retries: 3 # the password: required");
	kept("retries: 3 // the db password: (rotated)");
});

test("code later on a line and before a comment is kept", () => {
	kept("let password: Uint8Array // the bytes");
	kept("  private password: Buffer2 // set by the form");
	kept("function f(user: string, password: Buffer2) // legacy");
	kept("function f(user: string, password: string) // legacy");
	kept("def f(user: str, password: Optional[str]):  # noqa");
	kept("def f(user: str, password: bytes):  # noqa");
	kept("{user: name, password: pass} // the body");
	kept("{user: name, password: getPass()} // the body");
	kept("const body = { user: name, password: pass } // the body");
	kept("login user, password: params[:password] # the form");
	kept('User.authenticate_by(email: "jdoe@example.com", password: nil) # => nil');
});

test("another key, a short key after a word or a count before a comment is kept", () => {
	kept(`the username: ${pw()} # prod`);
	kept(`db: host=pg1 host: ${pw()} // old`);
	kept(`the password hint: ${pw()} # prod`);
	kept(`the pass: ${pw()} # prod`);
	kept("first pass: 3.2s # warm");
	kept("second pass: 14ms // cold");
	kept("user: deploy, pass: 120 # tests");
	kept("user: deploy, pass: ok # all green");
});

// 2. A Markdown bold key with the value in quotes.

test("a quoted password after a bold label is hidden and the quotes are kept", () => {
	assert.equal(scrub(`**Password:** "${pw()}"`), '**Password:** "<T>"');
	assert.equal(scrub(`**db password:** '${pw()}'`), "**db password:** '<T>'");
	assert.equal(scrub(`**Password**: "${pw()}"`), '**Password**: "<T>"');
	assert.equal(scrub(`- **db password:** "${pw()}"`), '- **db password:** "<T>"');
	assert.equal(scrub(`1. **Admin Password:** '${pw()}'  \nnext line`), "1. **Admin Password:** '<T>'  \nnext line");
	assert.equal(scrub(`> **DB_PASSWORD:** "${pw()}"\r\nnext line`), '> **DB_PASSWORD:** "<T>"\r\nnext line');
	assert.equal(scrub(`**db_pass:** "${pw()}"`), '**db_pass:** "<T>"');
});

test("a quoted password after a bold label written with `__` is hidden too", () => {
	assert.equal(scrub(`__password:__ "${pw()}"`), '__password:__ "<T>"');
	assert.equal(scrub(`__Password__: '${pw()}'`), "__Password__: '<T>'");
});

test("the placeholder holds the word between the quotes and nothing else", () => {
	const value = pw();
	const head = '**Password:** "';
	const out = scrubSecrets(`${head}${value}"`, cfg);
	assert.equal(out.replace(TAG, "<T>"), `${head}<T>"`);
	assert.equal(restore(out.slice(head.length, -1)), value);
	assert.ok(hiddenByKey(out.slice(head.length, -1)));
});

test("a quoted password after a bold label is hidden with text after the quote", () => {
	assert.equal(scrub(`**Password:** "${pw()}" # prod`), '**Password:** "<T>" # prod');
	assert.equal(scrub(`**Password:** "${pw()}" (staging)`), '**Password:** "<T>" (staging)');
	assert.equal(scrub(`**Password:** "${pw()}".`), '**Password:** "<T>".');
	assert.equal(scrub(`Log in as **user:** "deploy", **password:** "${pw()}", then wait`), 'Log in as **user:** "deploy", **password:** "<T>", then wait');
});

test("the other kind of quote inside the quotes is part of the value", () => {
	assert.equal(scrub(`**Password:** "${pw()}'${pw()}"`), '**Password:** "<T>"');
	assert.equal(scrub(`**Password:** '${pw()}"${pw()}'`), "**Password:** '<T>'");
});

test("each item of a bold list with quoted values is hidden", () => {
	const text = `- **host:** "db1"\n- **user:** "deploy"\n- **password:** "${pw()}"\n- **secret**: '${pw()}'\n- **port:** "5432"`;
	assert.equal(scrub(text), '- **host:** "db1"\n- **user:** "deploy"\n- **password:** "<T>"\n- **secret**: \'<T>\'\n- **port:** "5432"');
});

test("the bare and code-span values after a bold label are hidden as before", () => {
	assert.equal(scrub(`**password:** ${pw()}`), "**password:** <T>");
	assert.equal(scrub(`**Password**: ${pw()}  // old`), "**Password**: <T>  // old");
	assert.equal(scrubSecrets(`**password:** \`${pw()}\``, cfg).replace(TAG, "<T>"), "**password:** `<T>`");
});

test("quoted prose after a bold label is kept", () => {
	kept('**Password:** "see the vault"');
	kept("**Password:** 'see the vault'");
	kept(`**Password:** "${pw()} is the old one"`);
	kept('**Password:** "required"');
	kept('**Password:** "(optional)"');
	kept('**Password**: "n/a"');
	kept("**Password:** \"don't\"");
	kept('**Password:** "_redacted_"');
	kept('**Password:** "*unset*"');
	kept('**Password:** "https://example.com/account/reset"');
	kept('**Error:** invalid **password:** "mismatch"');
});

test("a quoted variable or placeholder after a bold label is kept", () => {
	kept('**password:** "$DB_PASS"');
	kept("**password:** '$DB_PASS'");
	kept('**password:** "<password>"');
	kept('**password:** "${{ secrets.X }}"');
	kept('**password:** "${DB_PASS}"');
	kept('**password:** "{{db_password}}"');
	kept('**Password**: "********"');
});

test("an empty, short or unclosed quote after a bold label is kept", () => {
	kept('**Password:** ""');
	kept('**Password:** "ab"');
	kept('**Password:** "');
	kept(`**Password:** "${pw()}`);
	kept(`**Password:** "${pw()}'`);
	kept(`**Password:** 'Tis ${pw()}`);
});

test("a quoted value after a bold label that is not a password key is kept", () => {
	kept(`**Username:** "${pw()}"`);
	kept(`- **db host:** '${pw()}'`);
	kept(`**password** "${pw()}"`);
	kept(`**password hint:** "${pw()}"`);
	kept(`**publishable api_key:** "${pw()}"`);
	kept('**first pass:** "3.2s"');
	kept(`*password:* "${pw()}"`);
	kept('kwargs = dict(**secret: "x")');
});

// Timing. The mid-line form starts once per run of key characters (the
// character before the key is a blank, a `,` or a `;`) and BOLD_PASSWORD once
// per run of `*` or `_`; every repeat before a value is bounded. A pattern that
// starts again at each trigger word takes seconds on a line of this length,
// and a linear one a few ms, so the limit is fixed and not raised by
// REDACT_PERF_LIMIT_MS (that is for the 8 MB cases).

test("a long line that repeats the trigger words stays fast", () => {
	const size = 50_000;
	const limit = 1_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	const units = [
		"password",
		"password ",
		"password: ",
		"a password",
		"a password: ",
		"a password: x # ",
		"a password: Blue-Heron-77 # ",
		"a password: Blue-Heron-77 // ",
		"a password: Blue-Heron-77 ",
		"a db_pass: Blue-Heron-77 # ",
		", password: Blue-Heron-77 # ",
		",password:Blue-Heron-77 #",
		"; password: Blue-Heron-77) // ",
		", password",
		",password",
		"password,",
		"password;",
		"password.",
		"password-",
		"pass_",
		"a pass: ",
		"a ",
		"a  ",
		", ",
		",",
		";",
		":",
		": ",
		" # ",
		" // ",
		" ",
		"\t",
		'**Password:** "',
		"**Password:** '",
		'**Password:** "Blue-Heron-77" ',
		"**db password:** 'Blue-Heron-77' ",
		'__Password__: "Blue-Heron-77" ',
		'**Password:** "see the vault" ',
		'**Password:** "Blue-Heron-77',
		'"Blue-Heron-77" ',
		'"',
		"'",
		'"\'',
		'" ',
		'**"',
	];
	const heads = ["", "a ", "x, ", "a password: ", "x, password: ", '**Password:** "', "**Password:** '"];
	for (const unit of units) {
		for (const head of heads) {
			const text = head + fill(unit);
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
