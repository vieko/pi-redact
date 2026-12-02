// pi-redact#20: a password in quotes after `net user <name>`, `htpasswd -b
// <file> <user>` or `rabbitmqctl add_user <user>` lost its opening quote:
// `net user alice "x" /add` came back as `net user alice <placeholder>" /add`.
// The quote was not inside the hidden value, it was dropped from the text, so
// the text did not restore to the input.
// The values are fake. Most are plain words, as weak passwords are: a
// random-looking value is hidden by other rules too, and would not show which
// rule took it. Each case takes a word of its own from a fixed list, so a
// value hidden by an earlier case cannot make a later one pass.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { hiddenByKey, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const WORDS = (
	"sunflower marigold lavender bluebell foxglove primrose snowdrop hawthorn heather jasmine juniper larkspur " +
	"magnolia orchid peony periwinkle rosemary saffron thistle tulip verbena violet wisteria yarrow zinnia " +
	"buttercup camellia clover daffodil dahlia gardenia hibiscus hyacinth lilac lotus mimosa myrtle oleander " +
	"pansy petunia poppy bramble bracken sorrel tansy teasel vetch campion burdock chicory comfrey fennel"
).split(" ");
let made = 0;
/** The next fake password that is a plain word: `sunflower`, `marigold`, ... */
const word = (): string => {
	const w = WORDS[made++];
	assert.ok(w, "the word list is used up");
	return w;
};
/** The next fake password with a digit and a capital in it: `sunflower7Q`, ... */
const mixed = (): string => `${word()}7Q`;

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

/** The placeholder in `head + value + tail` holds `value` and nothing else. */
function holdsOnly(head: string, tail: string) {
	const value = word();
	const out = scrubSecrets(head + value + tail, cfg);
	assert.equal(out.replace(TAG, "<T>"), `${head}<T>${tail}`);
	const tag = out.slice(head.length, out.length - tail.length);
	assert.equal(restore(tag), value);
	assert.ok(hiddenByKey(tag));
}

// 1. net user

test("net user: a password in double quotes is hidden and both quotes are kept", () => {
	assert.equal(scrub(`net user alice "${word()}" /add`), 'net user alice "<T>" /add');
	assert.equal(scrub(`net user alice "${word()}"`), 'net user alice "<T>"');
	assert.equal(scrub(`NET USER bob "${word()}" /domain`), 'NET USER bob "<T>" /domain');
	assert.equal(scrub(`net user alice "${mixed()}" /add /domain`), 'net user alice "<T>" /add /domain');
	assert.equal(scrub(`whoami\r\nnet user alice "${word()}" /add\r\nnext line`), 'whoami\r\nnet user alice "<T>" /add\r\nnext line');
});

test("net user: a password in single quotes is hidden and both quotes are kept", () => {
	assert.equal(scrub(`net user alice '${word()}' /add`), "net user alice '<T>' /add");
	assert.equal(scrub(`net user alice '${mixed()}'`), "net user alice '<T>'");
});

test("net user: a quoted password after a quoted name is hidden and all four quotes are kept", () => {
	assert.equal(scrub(`net user "Some Name" "${word()}" /add`), 'net user "Some Name" "<T>" /add');
});

test("net user: a quoted password is hidden wherever the command stands", () => {
	assert.equal(scrub(`cd C:\\Users && net user alice "${word()}" /add`), 'cd C:\\Users && net user alice "<T>" /add');
	assert.equal(scrub(`C:\\> net user alice "${word()}"`), 'C:\\> net user alice "<T>"');
	assert.equal(scrub(`Then run net user alice "${word()}" to reset it.`), 'Then run net user alice "<T>" to reset it.');
});

test("net user: the placeholder holds the word between the quotes and nothing else", () => {
	holdsOnly('net user alice "', '" /add');
	holdsOnly("net user alice '", "'");
});

// On main the opening quote was dropped here too, with nothing hidden.
test("net user: a quoted variable or placeholder is left as it was written", () => {
	kept('net user alice "$NEW_PASSWORD" /add');
	kept("net user alice '$NEW_PASSWORD' /add");
	kept('net user alice "<password>" /add');
	kept('net user alice "${NEW_PASSWORD}"');
});

// 2. htpasswd -b

test("htpasswd: a password in quotes is hidden and both quotes are kept", () => {
	assert.equal(scrub(`htpasswd -b .htpasswd ray "${word()}"`), 'htpasswd -b .htpasswd ray "<T>"');
	assert.equal(scrub(`htpasswd -cb /etc/nginx/.htpasswd ray '${word()}'`), "htpasswd -cb /etc/nginx/.htpasswd ray '<T>'");
	assert.equal(scrub(`htpasswd -b -B .htpasswd ray "${mixed()}" && nginx -s reload`), 'htpasswd -b -B .htpasswd ray "<T>" && nginx -s reload');
	assert.equal(scrub(`cd /etc/nginx\nhtpasswd -bB .htpasswd ray "${word()}"\nnext line`), 'cd /etc/nginx\nhtpasswd -bB .htpasswd ray "<T>"\nnext line');
});

test("htpasswd: the placeholder holds the word between the quotes and nothing else", () => {
	holdsOnly('htpasswd -b .htpasswd ray "', '"');
	holdsOnly("htpasswd -b .htpasswd ray '", "' # the deploy user");
});

// On main the opening quote was dropped here too, with nothing hidden.
test("htpasswd: a quoted variable or placeholder is left as it was written", () => {
	kept('htpasswd -b .htpasswd ray "$HT_PASSWORD"');
	kept("htpasswd -b .htpasswd ray '$HT_PASSWORD'");
	kept('htpasswd -b .htpasswd ray "<password>"');
	kept('htpasswd -b .htpasswd ray "${HT_PASSWORD}"');
});

// 3. rabbitmqctl add_user, change_password

test("rabbitmqctl: a password in quotes is hidden and both quotes are kept", () => {
	assert.equal(scrub(`rabbitmqctl add_user app "${word()}"`), 'rabbitmqctl add_user app "<T>"');
	assert.equal(scrub(`rabbitmqctl change_password app '${word()}'`), "rabbitmqctl change_password app '<T>'");
	assert.equal(scrub(`rabbitmqctl add_user app "${mixed()}" && rabbitmqctl set_user_tags app administrator`), 'rabbitmqctl add_user app "<T>" && rabbitmqctl set_user_tags app administrator');
	assert.equal(scrub(`sudo rabbitmqctl add_user app "${word()}"\nnext line`), 'sudo rabbitmqctl add_user app "<T>"\nnext line');
});

test("rabbitmqctl: the placeholder holds the word between the quotes and nothing else", () => {
	holdsOnly('rabbitmqctl add_user app "', '"');
	holdsOnly("rabbitmqctl change_password app '", "' # rotated");
});

// On main the opening quote was dropped here too, with nothing hidden.
test("rabbitmqctl: a quoted variable or placeholder is left as it was written", () => {
	kept('rabbitmqctl add_user app "$RABBIT_PASSWORD"');
	kept("rabbitmqctl change_password app '$RABBIT_PASSWORD'");
	kept('rabbitmqctl add_user app "<password>"');
	kept('rabbitmqctl add_user app "${RABBIT_PASSWORD}"');
});

// The rest pass on main too: what is hidden and kept without quotes.

test("a password with no quotes is hidden as before", () => {
	assert.equal(scrub(`net user alice ${word()} /add`), "net user alice <T> /add");
	assert.equal(scrub("net user alice hunter2"), "net user alice <T>");
	assert.equal(scrub(`NET USER bob ${word()} /domain`), "NET USER bob <T> /domain");
	assert.equal(scrub(`net user "Some Name" ${word()} /add`), 'net user "Some Name" <T> /add');
	assert.equal(scrub(`htpasswd -b .htpasswd ray ${word()}`), "htpasswd -b .htpasswd ray <T>");
	assert.equal(scrub(`rabbitmqctl add_user app ${word()}`), "rabbitmqctl add_user app <T>");
	assert.equal(scrub(`rabbitmqctl change_password app ${mixed()}`), "rabbitmqctl change_password app <T>");
});

// A plain word is a password here wherever the command stands: a sentence
// around it, or a capital `N`, does not make it prose.
test("net user: a plain-word password is hidden in a sentence and after `Net`", () => {
	assert.equal(scrub(`then run net user alice ${word()} to reset`), "then run net user alice <T> to reset");
	assert.equal(scrub(`Net user alice ${word()}`), "Net user alice <T>");
	assert.equal(scrub(`psexec \\\\dc01 net user alice ${word()}`), "psexec \\\\dc01 net user alice <T>");
});

// Known, and kept by choice (#20): the second word after `net user` is read
// as a password in prose too, so `was` is hidden here. A rule that told this
// sentence from a command also showed real passwords (`then run net user
// alice <plain word> to reset`, `Net user alice <plain word>`), and in this
// tool a leak is worse than a word hidden by mistake.
test("known: `Net user growth was strong` has `was` hidden", () => {
	assert.equal(scrub("Net user growth was strong"), "Net user growth <T> strong");
});

test("a command with no password is kept", () => {
	kept("net user");
	kept("net user alice");
	kept("net user alice /add");
	kept("net user alice /delete");
	kept("net user alice * /add");
	kept("net user alice $NEW_PASSWORD /add");
	kept("net user alice <password> /add");
	kept("htpasswd -c .htpasswd ray");
	kept("htpasswd -b .htpasswd ray $HT_PASSWORD");
	kept("htpasswd -D .htpasswd ray");
	kept("rabbitmqctl list_users");
	kept("rabbitmqctl delete_user app");
	kept("rabbitmqctl add_user app $RABBIT_PASSWORD");
	kept("rabbitmqctl set_permissions -p / app '.*' '.*' '.*'");
});

test('prose about a ".NET user" is kept as before', () => {
	kept("A .NET user can run dotnet test locally.");
	kept("Every .net user needs the SDK installed first.");
});

// Timing. The three patterns changed only in where group 1 ends. Each starts
// once per command name; a name or a file runs to the next blank and the value
// has a bound. A pattern that starts again at each command name takes seconds
// on a line of this length, and a linear one a few ms, so the limit is fixed
// and not raised by REDACT_PERF_LIMIT_MS (that is for the 8 MB cases).

test("a long line that repeats a command stays fast", () => {
	const size = 50_000;
	const limit = 1_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	const units = [
		"net user ",
		"net user",
		"net ",
		"net\t",
		"net user a ",
		"net user a b ",
		"net user alice thistledown /add ",
		'net user alice "thistledown" /add ',
		"net user alice 'thistledown' ",
		'net user alice "thistledown',
		'net user alice "',
		'net user "Some Name" "thistledown" /add ',
		'net user "',
		'net user "a',
		"htpasswd ",
		"htpasswd -b ",
		"htpasswd -b -B ",
		"htpasswd -b a ",
		"htpasswd -b a b ",
		"htpasswd -b .htpasswd ray thistledown ",
		'htpasswd -b .htpasswd ray "thistledown" ',
		"htpasswd -b .htpasswd ray 'thistledown' ",
		'htpasswd -b .htpasswd ray "thistledown',
		'htpasswd -b .htpasswd ray "',
		"rabbitmqctl ",
		"rabbitmqctl add_user ",
		"rabbitmqctl add_user a ",
		"rabbitmqctl add_user app thistledown ",
		'rabbitmqctl add_user app "thistledown" ',
		"rabbitmqctl change_password app 'thistledown' ",
		'rabbitmqctl add_user app "thistledown',
		'rabbitmqctl add_user app "',
		"-b ",
		"a",
		"a ",
		'"',
		"'",
		'" ',
		'"a" ',
		" ",
		"\t",
	];
	const heads = ["", "net user ", "net user a ", 'net user a "', "htpasswd -b ", "htpasswd -b a b ", 'htpasswd -b a b "', "rabbitmqctl add_user ", 'rabbitmqctl add_user a "'];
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
