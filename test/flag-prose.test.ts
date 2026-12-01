// pi-redact#20: a word of prose after a password flag is not its value. In
// `use -srcstorepass and -deststorepass`, `set --password only when` and `the
// -storepass or -keypass flag` the words `and`, `only` and `flag` were hidden.
// A closed list of function words and flag nouns is now kept; any other value
// after the flag is hidden as before. The fake passwords are in the shape
// `Blue-Heron-20`, built by pw(), so a value hidden by an earlier case cannot
// make a later one pass.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { hiddenByKey, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const HUES = ["Blue", "Teal", "Rose", "Jade", "Plum", "Gold", "Grey"];
const BIRDS = ["Heron", "Finch", "Wren", "Robin", "Egret", "Crane", "Stork", "Swift", "Raven", "Quail", "Snipe"];
let made = 0;
/** The next fake password: `Blue-Heron-20`, `Teal-Finch-21`, ... (77 values). */
const pw = (): string => {
	const n = made++;
	return [HUES[n % HUES.length], BIRDS[n % BIRDS.length], 20 + n].join("-");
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

// 1. Kept: prose after a flag.

test("a conjunction between two password flags is kept", () => {
	kept("use -srcstorepass and -deststorepass");
	kept("The --password and --token flags are both read.");
	kept("keytool reads -srckeypass and -destkeypass only for -importkeystore");
	kept("Give --api-key but never --client-secret on the command line.");
});

test("a function word after a password flag is kept", () => {
	kept("set --password only when");
	kept("Use --password with care.");
	kept("Pass --passphrase for a key that has one.");
	kept("gpg reads --passphrase from the command line");
	kept("--auth-token must be set");
	kept("--access-token should come from the environment");
	kept("Do not use --password here, it ends up in the shell history.");
	kept("Without --token the request is anonymous; with --token not.");
});

test("a noun for the flag itself is kept", () => {
	kept("the -storepass or -keypass flag");
	kept("the --password flag is required");
	kept("The --token option takes a value.");
	kept("see the --api-key and --client-secret options");
	kept("the -keypass argument (and the -storepass argument)");
	kept("keytool has a -storepass switch");
});

test("a prose word that ends a clause is kept", () => {
	kept("Use --password instead.");
	kept("prefer a keychain to --passphrase, which is visible in ps");
	kept("(rather than the -storepass flag)");
	kept("These take a value: the --token flag; the --api-key flag.");
	kept("Three flags: --pass, --passwd and --password all mean the same.");
});

// 2. Hidden: a value after a flag.

test("a password after a flag is hidden as before", () => {
	assert.equal(scrub("--password Blue-Heron-77"), "--password <T>");
	assert.equal(scrub("-storepass Teal.Finch.12 -keypass Rose_Wren_13"), "-storepass <T> -keypass <T>");
	assert.equal(scrub(`deploy --password ${pw()} --host db1`), "deploy --password <T> --host db1");
	assert.equal(scrub(`keytool -importkeystore -srcstorepass ${pw()} -deststorepass ${pw()}`), "keytool -importkeystore -srcstorepass <T> -deststorepass <T>");
	assert.equal(scrub(`gpg --batch --passphrase ${pw()} -d f.gpg`), "gpg --batch --passphrase <T> -d f.gpg");
});

test("a flag after kept prose still has its value hidden", () => {
	assert.equal(scrub(`use -srcstorepass and -deststorepass ${pw()}`), "use -srcstorepass and -deststorepass <T>");
	assert.equal(scrub(`the -keypass flag, as in -keypass ${pw()}`), "the -keypass flag, as in -keypass <T>");
	assert.equal(scrub(`set --password only when asked:\n  deploy --password ${pw()}`), "set --password only when asked:\n  deploy --password <T>");
});

test("a listed word written as a value is hidden", () => {
	// After `=` or in quotes it is a value, not prose.
	assert.equal(scrub("deploy --password=only"), "deploy --password=<T>");
	assert.equal(scrub('deploy --password "only"'), 'deploy --password "<T>"');
	assert.equal(scrub("deploy --password 'flag'"), "deploy --password '<T>'");
	assert.equal(scrub("keytool -list -storepass=option"), "keytool -list -storepass=<T>");
});

test("a value that only looks like a listed word is hidden", () => {
	assert.equal(scrub("deploy --password Only"), "deploy --password <T>");
	assert.equal(scrub("deploy --password only7"), "deploy --password <T>");
	assert.equal(scrub("deploy --password and!"), "deploy --password <T>");
	assert.equal(scrub("deploy --password flag.."), "deploy --password <T>");
	assert.equal(scrub("deploy --password .when"), "deploy --password <T>");
	assert.equal(scrub("keytool -list -storepass option9 -keypass 4flags"), "keytool -list -storepass <T> -keypass <T>");
});

test("one lowercase word that is not on the list is hidden", () => {
	assert.equal(scrub("deploy --password hunter"), "deploy --password <T>");
	assert.equal(scrub("deploy --password orchid --host db1"), "deploy --password <T> --host db1");
	assert.equal(scrub("keytool -list -storepass walnut"), "keytool -list -storepass <T>");
});

// 3. Timing. The change adds no pattern that scans the text: it is a set
// lookup on the value CLI_FLAG has already matched. A kept word does not make
// CLI_FLAG start over, so a line of repeats takes a few milliseconds; the
// limit is fixed and not raised by REDACT_PERF_LIMIT_MS.

test("a long line that repeats a flag and a prose word stays fast", () => {
	const size = 50_000;
	const limit = 1_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	const units = [
		"--password and ",
		"--password only when ",
		"-storepass or -keypass flag ",
		"-srcstorepass and -deststorepass ",
		"--password flag. ",
		"--password and",
		"--password\t \t",
		"--password only=",
		'--password "and ',
		"--password=and ",
		" and ",
		"flag ",
	];
	for (const unit of units) {
		const text = fill(unit);
		let best = Number.POSITIVE_INFINITY;
		for (let run = 0; run < 3 && best >= limit; run++) {
			const t0 = performance.now();
			scrubSecrets(text, cfg);
			best = Math.min(best, Math.round(performance.now() - t0));
		}
		assert.ok(best < limit, `${JSON.stringify(unit)} repeated to ${text.length} characters took ${best} ms`);
	}
});
