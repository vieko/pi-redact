// pi-redact#20: `key=value` under a password-like key later on a line, with a
// comment after the value: `run with db_pass=x # staging`,
// `host=pg1 secret=x // old`, `user=deploy, db_pass=x # prod`.
// The values are weak on purpose: a word (`sunflower`), a word and a number
// (`hunter2`), two words with a `-`. A random-looking value is hidden by the
// token scan whatever the key, so it would not show that the key is read.
// Each case takes a fresh fake value, built here, so a value hidden by an
// earlier case cannot make a later one pass.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { hiddenByKey, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const FIRST = ["moon", "star", "corn", "wall", "wild", "bell", "snow", "wind", "rain", "sand", "pine"];
const SECOND = ["blossom", "petal", "garden", "meadow", "orchard", "thistle", "clover", "bramble", "juniper", "heather", "willow", "laurel", "lichen"];
const NAMES = ["ranger", "falcon", "badger", "harbor", "copper", "marble", "willow"];
let made = 0;
/** The next two words: `moon` and `blossom`, `star` and `petal`, ... 143 pairs, each one new. */
const pair = (): [string, string] => {
	const n = made++;
	return [FIRST[n % FIRST.length]!, SECOND[n % SECOND.length]!];
};
/** A fake password of letters only, nine or more, like `sunflower`: `moonblossom`, `starpetal`, ... */
const word = (): string => pair().join("");
/** A fake password of two words with a `-`: `corn-garden`, ... It is not a plain name, so it is no variable in code. */
const dashed = (): string => pair().join("-");
let numbered = 0;
/** A fake password of a word and a number, like `hunter2`: `ranger10`, `falcon11`, ... The number makes each one new. */
const weak = (): string => {
	const n = numbered++;
	return `${NAMES[n % NAMES.length]}${10 + n}`;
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

// 1. Hidden: the key after a word, the value before a comment.

test("the two lines of the issue are hidden", () => {
	assert.equal(scrub("run with db_pass=sunflower # staging"), "run with db_pass=<T> # staging");
	assert.equal(scrub("run with secret=hunter2 # staging"), "run with secret=<T> # staging");
});

test("a word under `secret=` or `*_secret=` after a word is hidden", () => {
	for (const key of ["secret", "SECRET", "app_secret", "client_secret", "CLIENT_SECRET", "oauth.client-secret"]) {
		assert.equal(scrub(`run with ${key}=${word()} # staging`), `run with ${key}=<T> # staging`);
		assert.equal(scrub(`run with ${key}=${weak()} # staging`), `run with ${key}=<T> # staging`);
	}
});

test("a word under `*_pass=`, `*_pwd=` or `*_passcode=` after a word is hidden", () => {
	for (const key of ["db_pass", "app_pass", "DB_PASS", "smtp-pass", "db.pass", "db_pwd", "db_pw", "door_passcode"]) {
		assert.equal(scrub(`run with ${key}=${word()} # staging`), `run with ${key}=<T> # staging`);
		assert.equal(scrub(`run with ${key}=${weak()} # staging`), `run with ${key}=<T> # staging`);
	}
});

test("a word under the other password-like keys after a word is hidden", () => {
	for (const key of ["passphrase", "api_key", "apikey", "X_API_KEY", "access_key", "secret_key", "aws_secret_access_key", "private_key", "auth_token", "dbpassword"]) {
		assert.equal(scrub(`run with ${key}=${word()} # staging`), `run with ${key}=<T> # staging`);
		assert.equal(scrub(`run with ${key}=${weak()} # staging`), `run with ${key}=<T> # staging`);
	}
});

test("a value before a `//` comment, a tab or `#prod` is hidden", () => {
	assert.equal(scrub(`host=pg1 db_pass=${word()} // old`), "host=pg1 db_pass=<T> // old");
	assert.equal(scrub(`  - name: db  secret=${weak()}  // old`), "  - name: db  secret=<T>  // old");
	assert.equal(scrub(`host=pg1 db_pass=${word()}\t# prod\r\nnext line`), "host=pg1 db_pass=<T>\t# prod\r\nnext line");
	assert.equal(scrub(`host=pg1 secret=${word()} #prod\nnext line`), "host=pg1 secret=<T> #prod\nnext line");
	assert.equal(scrub(`node   db_pass=${weak()}   # see the runbook: step 3`), "node   db_pass=<T>   # see the runbook: step 3");
});

test("a value in a command is hidden", () => {
	assert.equal(scrub(`$ export secret=${word()} # prod`), "$ export secret=<T> # prod");
	assert.equal(scrub(`make deploy db_pass=${word()} # staging`), "make deploy db_pass=<T> # staging");
	assert.equal(scrub(`ansible-playbook site.yml -e db_pass=${weak()} # staging`), "ansible-playbook site.yml -e db_pass=<T> # staging");
	assert.equal(scrub(`docker run app -e DB_PASS=${word()} # staging`), "docker run app -e DB_PASS=<T> # staging");
	assert.equal(scrub(`./deploy.sh --env=prod --db-pass=${word()} # staging`), "./deploy.sh --env=prod --db-pass=<T> # staging");
	assert.equal(scrub(`java -Ddb.secret=${weak()} # staging`), "java -Ddb.secret=<T> # staging");
	assert.equal(scrub(`  local db_pass=${word()} # the default`), "  local db_pass=<T> # the default");
	assert.equal(scrub(`readonly secret=${word()} # staging`), "readonly secret=<T> # staging");
});

test("digits under an upper-case `_PASS` key are a password, as at the start of a line", () => {
	assert.equal(scrub("run with DB_PASS=48151623 # staging"), "run with DB_PASS=<T> # staging");
	assert.equal(scrub("USER=deploy, SMTP_PASS=16234248 # staging"), "USER=deploy, SMTP_PASS=<T> # staging");
});

test("a value after a `,` or `;` and before a comment is hidden", () => {
	assert.equal(scrub(`user=deploy, db_pass=${word()} # prod`), "user=deploy, db_pass=<T> # prod");
	assert.equal(scrub(`user=deploy,secret=${weak()} # prod\r\nnext line`), "user=deploy,secret=<T> # prod\r\nnext line");
	assert.equal(scrub(`host=db1; user=deploy; db_pass=${word()}  // old`), "host=db1; user=deploy; db_pass=<T>  // old");
	assert.equal(scrub(`host=db1;user=deploy;app_secret=${word()} # prod`), "host=db1;user=deploy;app_secret=<T> # prod");
});

test("a short key with no prefix is hidden after a `,` or `;`", () => {
	assert.equal(scrub(`user=deploy, pass=${word()} # prod`), "user=deploy, pass=<T> # prod");
	assert.equal(scrub(`user=deploy; pwd=${weak()} # prod`), "user=deploy; pwd=<T> # prod");
});

test("a bracket that closes the list stays outside the placeholder", () => {
	assert.equal(scrub(`{user=deploy, secret=${dashed()}} # prod`), "{user=deploy, secret=<T>} # prod");
	assert.equal(scrub(`(user=deploy, db_pass=${dashed()}) // old`), "(user=deploy, db_pass=<T>) // old");
});

test("each key of a line with two comments is hidden", () => {
	assert.equal(scrub(`old secret=${word()} # prod, new secret=${word()} // staging`), "old secret=<T> # prod, new secret=<T> // staging");
});

test("each line of a block is hidden", () => {
	const text = `run with user=deploy # the deploy user\nrun with db_pass=${word()} # prod\nrun with mq_secret=${weak()} // old\nrun with host=db1 # the primary`;
	assert.equal(scrub(text), "run with user=deploy # the deploy user\nrun with db_pass=<T> # prod\nrun with mq_secret=<T> // old\nrun with host=db1 # the primary");
});

test("a `#` or `//` inside the value is part of it", () => {
	assert.equal(scrub(`run with db_pass=${word()}#${word()} # prod`), "run with db_pass=<T> # prod");
	assert.equal(scrub(`run with secret=${word()}//${word()} // old`), "run with secret=<T> // old");
	assert.equal(scrub(`user=deploy, db_pass=${word()}#${word()} # prod`), "user=deploy, db_pass=<T> # prod");
});

test("a generated password with a bracket in it is hidden after a word", () => {
	assert.equal(scrub("run with db_pass=p(ss)w0rd-41 # staging"), "run with db_pass=<T> # staging");
	assert.equal(scrub("run with secret=[tr0ub4dor]&3 # staging"), "run with secret=<T> # staging");
});

// Not a fix: these were hidden before this change. `password=` and `passwd=`
// are taken anywhere on a line (KV_PASSWORD), the start of a line by
// COMMENT_PASSWORD, a quoted value by STRONG_QUOTED. They pass on both sides.
test("`password=` and `passwd=` later on a line are hidden as before", () => {
	assert.equal(scrub(`run with db_password=${word()} # staging`), "run with db_password=<T> # staging");
	assert.equal(scrub(`host=pg1 passwd=${weak()}  // old`), "host=pg1 passwd=<T>  // old");
	assert.equal(scrub(`user=deploy, password=${word()} # prod`), "user=deploy, password=<T> # prod");
});

test("the start of a line and a quoted value are hidden as before", () => {
	assert.equal(scrub(`export secret=${word()} # prod`), "export secret=<T> # prod");
	assert.equal(scrub(`db_pass=${word()} # prod`), "db_pass=<T> # prod");
	assert.equal(scrub(`run with db_pass="${word()}" # staging`), 'run with db_pass="<T>" # staging');
	assert.equal(scrub(`run with secret='${weak()}' // old`), "run with secret='<T>' // old");
});

// 2. Kept.

test("prose that names a key with no value after the `=` is kept", () => {
	kept("the db_pass= line # see docs");
	kept("the secret= line # see docs");
	kept("set db_pass= in the env file # see docs");
	kept("the app_secret= and db_pass= lines # see docs");
	kept("look for secret= # the line is in .env");
	kept("grep for client_secret= // in the config");
});

test("a value with more words before the comment is kept", () => {
	kept(`when db_pass=${word()} is set # see docs`);
	kept(`the secret=${word()} form is the old one # see docs`);
	kept("the db_pass=<password> form # see docs");
});

test("a blank beside the `=` is kept", () => {
	kept("the db_pass = line # see docs");
	kept("let secret = other // the old one");
	kept("const secret = getSecret() // from the vault");
	kept("x = 1; secret = other // the old one");
});

test("a variable or a placeholder is kept", () => {
	kept("run with db_pass=$DB_PASS # from the env");
	kept("run with secret=${SECRET} # from the env");
	kept("run with secret=${{ secrets.X }} # from the store");
	kept("run with secret=$(get_secret) # from the vault");
	kept("run with db_pass=<password> # fill this in");
	kept("run with secret=******** # hidden");
	kept("run with secret=xxx # fill this in");
	kept("run with secret=your-secret # fill this in");
	kept("run with secret=None # not used here");
	kept("user=deploy, db_pass=$DB_PASS # from the env");
	kept("user=deploy, secret=<secret> # fill this in");
	kept("  local secret=$1 # the first argument");
	kept("  local db_pass=${1:-} # may be empty");
});

test("a key that is not a password key is kept", () => {
	kept(`run with username=${word()} # staging`);
	kept(`run with host=${word()} # staging`);
	kept(`run with db_name=${word()} # staging`);
	kept(`run with bypass=${word()} # staging`);
	kept(`run with compass=${word()} # staging`);
	kept(`run with secrets=${word()} # staging`);
	kept(`run with secretary=${word()} # staging`);
	kept(`run with primary_key=${word()} # staging`);
	kept(`run with publishable_api_key=${word()} # staging`);
	kept(`user=deploy, role=${word()} # staging`);
});

test("a count or a status under a short key is kept", () => {
	kept("total=12 fail=2 pass=10 # summary");
	kept("ran 12 tests pass=10/12 # flaky");
	kept("epoch 3 pass=0.93 # validation");
	kept("fail=0, pass=12 # tests");
	kept("fail=0, pass=ok # all green");
	kept("build 77 db_pass=1 # the first pass over the db");
	kept("stage 2 db_pass=done # the pass over the db");
});

test("code after a `,` and before a comment is kept", () => {
	kept("x = f(a, secret=value)  # noqa");
	kept("def f(self, secret=None):  # noqa");
	kept("def f(self, secret=DEFAULT_SECRET):  # noqa");
	kept("def f(self, *, secret=None, user=None):  # noqa");
	kept("connect(host, db_pass=cfg.db_pass)  # noqa");
	kept("connect(host, secret=get_secret())  # noqa");
	kept('connect(host, secret=os.environ["S"])  # noqa');
	kept("connect(host, secret=SECRET),  # noqa");
	kept("connect(host, secret=s)  # noqa");
	kept("connect(host, secret=pw)  # noqa");
	kept("connect(host, db_pass=pw),  # noqa");
	kept("wrap(connect(host, secret=s3))  # noqa");
	kept("def initialize(user, secret=nil) # legacy");
	kept("function f(user, secret=fallback) // legacy");
	kept("Column(Integer, primary_key=True)  # noqa: A001");
});

test("a Ruby setter is kept", () => {
	kept("def secret=(value) # :nodoc:");
	kept("  def self.api_key=(key) # :nodoc:");
	kept("      def secret_key_base=(value) # :nodoc:");
	kept("def db_pass=(new_pass) # :nodoc:");
});

// Timing. The form starts once per run of key characters (the character
// before the key is a blank, a `,` or a `;`), and the look ahead for the `=`
// and every repeat before the value are bounded. A pattern that starts again
// at each key character takes seconds on a line of this length, and a linear
// one a few ms, so the limit is fixed and not raised by REDACT_PERF_LIMIT_MS
// (that is for the 8 MB cases). The pattern is not run on a text with no `=`
// or no comment mark, so each line ends with both.

test("a long line that repeats the key, the `=` or the whole shape stays fast", () => {
	const size = 50_000;
	const limit = 1_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	const units = [
		"db_pass",
		"db_pass=",
		"db_pass ",
		"a db_pass",
		"a db_pass=",
		"a db_pass= ",
		"a db_pass=x # ",
		"a db_pass=sunflower # ",
		"a db_pass=sunflower // ",
		"a db_pass=sunflower ",
		"a db_pass=sunflower#",
		"a secret=sunflower # ",
		"a secret=hunter2\t//",
		"a DB_PASS=12345678 # ",
		", db_pass=sunflower # ",
		",secret=sunflower #",
		"; secret=sun-flower) // ",
		", secret=None): # ",
		"a secret=(value) # ",
		"a pass=sunflower # ",
		", pass=sunflower # ",
		"secret",
		"secret=",
		"secret=secret=",
		"=secret",
		"a secret",
		", secret",
		",secret",
		"secret,",
		"secret;",
		"secret.",
		"secret-",
		"_pass",
		"pass_",
		"a.b-c_",
		`${"x".repeat(120)} `,
		`${"x".repeat(90)}= `,
		`${"db_pass.".repeat(11)}= `,
		`${"secret-".repeat(11)}=sunflower # `,
		"a=",
		"a =",
		"=",
		"==",
		"= ",
		"a ",
		"a  ",
		", ",
		",",
		";",
		" # ",
		" // ",
		" ",
		"\t",
	];
	const heads = ["", "a ", "x, ", "a db_pass=", "x, secret=", "a secret=sunflower"];
	for (const unit of units) {
		for (const head of heads) {
			const text = `${head}${fill(unit)} = # //`;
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
