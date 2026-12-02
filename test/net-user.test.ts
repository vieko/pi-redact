// pi-redact#20: two cases of the `net user <name> <password>` command.
// 1. A password in quotes lost its opening quote: `net user alice "x" /add`
//    came back as `net user alice <placeholder>" /add`, and did not restore.
// 2. A word of prose was hidden as a password: `Net user growth was strong`
//    had `was` hidden.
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

// 1. The quotes around a password.

test("a password in double quotes is hidden and both quotes are kept", () => {
	assert.equal(scrub(`net user alice "${word()}" /add`), 'net user alice "<T>" /add');
	assert.equal(scrub(`net user alice "${word()}"`), 'net user alice "<T>"');
	assert.equal(scrub(`NET USER bob "${word()}" /domain`), 'NET USER bob "<T>" /domain');
	assert.equal(scrub(`net user alice "${mixed()}" /add /domain`), 'net user alice "<T>" /add /domain');
	assert.equal(scrub(`whoami\r\nnet user alice "${word()}" /add\r\nnext line`), 'whoami\r\nnet user alice "<T>" /add\r\nnext line');
});

test("a password in single quotes is hidden and both quotes are kept", () => {
	assert.equal(scrub(`net user alice '${word()}' /add`), "net user alice '<T>' /add");
	assert.equal(scrub(`net user alice '${mixed()}'`), "net user alice '<T>'");
});

test("a quoted password after a quoted name is hidden and all four quotes are kept", () => {
	assert.equal(scrub(`net user "Some Name" "${word()}" /add`), 'net user "Some Name" "<T>" /add');
});

test("a quoted password is hidden wherever the command stands", () => {
	assert.equal(scrub(`cd C:\\Users && net user alice "${word()}" /add`), 'cd C:\\Users && net user alice "<T>" /add');
	assert.equal(scrub(`C:\\> net user alice "${word()}"`), 'C:\\> net user alice "<T>"');
	assert.equal(scrub(`Then run net user alice "${word()}" to reset it.`), 'Then run net user alice "<T>" to reset it.');
	assert.equal(scrub(`Net user alice "${word()}" /add`), 'Net user alice "<T>" /add');
});

test("the placeholder holds the word between the quotes and nothing else", () => {
	const value = word();
	const head = 'net user alice "';
	const out = scrubSecrets(`${head}${value}" /add`, cfg);
	assert.equal(out.replace(TAG, "<T>"), `${head}<T>" /add`);
	const tag = out.slice(head.length, -'" /add'.length);
	assert.equal(restore(tag), value);
	assert.ok(hiddenByKey(tag));
});

// On main the opening quote was dropped here too, with nothing hidden.
test("a quoted variable or placeholder is left as it was written", () => {
	kept('net user alice "$NEW_PASSWORD" /add');
	kept("net user alice '$NEW_PASSWORD' /add");
	kept('net user alice "<password>" /add');
	kept('net user alice "${NEW_PASSWORD}"');
});

// 2. Prose after `net user`.

test("a sentence that starts with `Net user` is kept", () => {
	kept("Net user growth was strong");
	kept("Net user growth was strong this quarter, and churn fell.");
	kept("Net user growth slowed");
	kept("Net user growth slowed.");
	kept("Net User Growth Slowed Again");
	kept("Net user additions were flat\nNet user losses were small");
	kept("## Net user growth slowed");
});

test("ordinary words after a lowercase `net user` are kept", () => {
	kept("net user growth was strong");
	kept("net user growth across Europe was strong");
	kept("The net user count rose again");
	kept("The net user count rose.");
	kept("We report net user growth quarterly (see the table).");
	kept("Churn went up, so net user growth slowed");
	kept("- net user growth slowed");
	kept("Summary: net user growth slowed");
	kept("NET USER GROWTH WAS STRONG");
});

test("a path after a word of prose is not an option", () => {
	kept("The net user data lives under /var/lib/app");
	kept("The net user files moved to /home/alice/archive");
	kept("The net user export goes into C:\\exports");
});

// The rest pass on main too: the command is read as before.

test("a plain word before an option is hidden, in any case and place", () => {
	assert.equal(scrub(`net user alice ${word()} /add`), "net user alice <T> /add");
	assert.equal(scrub(`NET USER bob ${word()} /domain`), "NET USER bob <T> /domain");
	assert.equal(scrub(`NET USER alice ${word()} /ADD`), "NET USER alice <T> /ADD");
	assert.equal(scrub(`Net user alice ${word()} /add`), "Net user alice <T> /add");
	assert.equal(scrub(`net user alice ${word()} /active:yes`), "net user alice <T> /active:yes");
	assert.equal(scrub(`net user alice ${word()}\t/add /domain`), "net user alice <T>\t/add /domain");
	assert.equal(scrub(`net user "Some Name" ${word()} /add`), 'net user "Some Name" <T> /add');
	assert.equal(scrub(`Then run net user alice ${word()} /add on the host.`), "Then run net user alice <T> /add on the host.");
	assert.equal(scrub(`- run: net user alice ${word()} /add`), "- run: net user alice <T> /add");
});

test("a plain word that ends a command at the start of a line is hidden", () => {
	assert.equal(scrub(`net user alice ${word()}`), "net user alice <T>");
	assert.equal(scrub(`NET USER alice ${word()}`), "NET USER alice <T>");
	assert.equal(scrub(`  net user alice ${word()}  `), "  net user alice <T>  ");
	assert.equal(scrub(`whoami\nnet user alice ${word()}\nnext line`), "whoami\nnet user alice <T>\nnext line");
	assert.equal(scrub(`whoami\r\n\tnet user alice ${word()}\r\nnext line`), "whoami\r\n\tnet user alice <T>\r\nnext line");
});

test("a plain word that ends a command after a prompt or a separator is hidden", () => {
	assert.equal(scrub(`C:\\> net user alice ${word()}`), "C:\\> net user alice <T>");
	assert.equal(scrub(`PS C:\\Users\\admin> net user alice ${word()}`), "PS C:\\Users\\admin> net user alice <T>");
	assert.equal(scrub(`$ net user alice ${word()}`), "$ net user alice <T>");
	assert.equal(scrub(`cd C:\\Users && net user alice ${word()}`), "cd C:\\Users && net user alice <T>");
	assert.equal(scrub(`echo start; net user alice ${word()}`), "echo start; net user alice <T>");
	assert.equal(scrub(`ver | net user alice ${word()}`), "ver | net user alice <T>");
	assert.equal(scrub(`(net user alice ${word()} )`), "(net user alice <T> )");
});

test("a plain word before a separator or a redirect is hidden", () => {
	assert.equal(scrub(`net user alice ${word()} && echo done`), "net user alice <T> && echo done");
	assert.equal(scrub(`net user alice ${word()} | findstr ok`), "net user alice <T> | findstr ok");
	assert.equal(scrub(`net user alice ${word()} ; whoami`), "net user alice <T> ; whoami");
	assert.equal(scrub(`net user alice ${word()} > out.txt`), "net user alice <T> > out.txt");
	assert.equal(scrub(`net user alice ${word()} 2>&1`), "net user alice <T> 2>&1");
});

test("a plain word that ends a command in quotes is hidden", () => {
	assert.equal(scrub(`cmd /c "net user alice ${word()}"`), 'cmd /c "net user alice <T>"');
	assert.equal(scrub(`{"command":"net user alice ${word()}","cwd":"C:"}`), '{"command":"net user alice <T>","cwd":"C:"}');
	assert.equal(scrub(`run('net user alice ${word()}')`), "run('net user alice <T>')");
});

test("a word with a digit, a symbol or a capital inside is hidden wherever it stands", () => {
	assert.equal(scrub("net user alice hunter2"), "net user alice <T>");
	assert.equal(scrub(`Net user alice ${mixed()}`), "Net user alice <T>");
	assert.equal(scrub(`Then run net user alice ${mixed()} to reset it.`), "Then run net user alice <T> to reset it.");
	assert.equal(scrub(`psexec \\\\dc01 net user alice ${mixed()}`), "psexec \\\\dc01 net user alice <T>");
	assert.equal(scrub(`- run: net user alice ${word()}-${word()}`), "- run: net user alice <T>");
	assert.equal(scrub(`I ran net user alice ${word()}Again and it worked`), "I ran net user alice <T> and it worked");
});

test("a command with no password is kept", () => {
	kept("net user");
	kept("net user alice");
	kept("net user alice /add");
	kept("net user alice /delete");
	kept("net user alice /active:no");
	kept("net user alice * /add");
	kept("net user alice $NEW_PASSWORD /add");
	kept("net user alice <password> /add");
});

test('prose about a ".NET user" is kept as before', () => {
	kept("A .NET user can run dotnet test locally.");
	kept("Every .net user needs the SDK installed first.");
	kept("The dotnet user secrets file holds the settings.");
});

// Timing. NET_USER starts once per `net user`; the name runs to the next
// blank and the value has a bound. What follows the value is read by two
// sticky patterns, once each, over text the search has not passed yet, and
// what stands before `net` is read back over blanks only. A pattern that
// starts again at each `net user` takes seconds on a line of this length, and
// a linear one a few ms, so the limit is fixed and not raised by
// REDACT_PERF_LIMIT_MS (that is for the 8 MB cases).

test("a long line that repeats the command stays fast", () => {
	const size = 50_000;
	const limit = 1_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	const units = [
		"net user ",
		"net user",
		"net ",
		"net  ",
		"net\t",
		"user ",
		"Net user ",
		".NET user ",
		"net user a ",
		"net user a b ",
		"net user a b",
		"net user alice thistledown ",
		"net user alice thistledown /add ",
		"net user alice thistledown /",
		"net user alice thistledown /add/",
		"net user alice thistledown & ",
		"net user alice thistledown; ",
		'net user alice "thistledown" /add ',
		'net user alice "thistledown" ',
		"net user alice 'thistledown' ",
		'net user alice "thistledown',
		'net user "Some Name" thistledown /add ',
		'net user "',
		'net user "a',
		"net user alice Thistle-Down-77 ",
		"Net user growth was strong ",
		"net user growth was strong ",
		"the net user count rose again, and ",
		"net user alice * /add ",
		"net user alice /add ",
		" /add",
		"/add ",
		"/",
		"a",
		"a ",
		'"',
		"'",
		'" ',
		" ",
		"\t",
		" \t",
		"  net user a b  ",
		"\t\tnet user a b\t\t",
	];
	const heads = ["", "net user ", "net user a ", "net user a b", "net user a b ", "net user a b /", 'net user "', 'net user a "'];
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
