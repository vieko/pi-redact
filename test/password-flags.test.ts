// pi-redact#20: more password flags on a command line: the source and
// destination passwords of `keytool -importkeystore` (-srcstorepass,
// -deststorepass, -srckeypass, -destkeypass) and the old passphrase of
// `ssh-keygen -P`. Each case takes a fresh fake password in the shape
// `Mint-Otter-41`, built here, so a value hidden by an earlier case cannot
// make a later one pass.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { hiddenByKey, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const SHADES = ["Mint", "Sand", "Rust", "Lime", "Navy", "Pink", "Onyx"];
const BEASTS = ["Otter", "Lemur", "Bison", "Hyena", "Moose", "Tapir", "Koala", "Llama", "Okapi", "Gecko", "Dingo"];
let made = 0;
/** The next fake password: `Mint-Otter-41`, `Sand-Lemur-42`, ... (77 values). */
const pw = (): string => {
	const n = made++;
	return [SHADES[n % SHADES.length], BEASTS[n % BEASTS.length], 41 + n].join("-");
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

// 1. keytool -importkeystore.

test("keytool -srcstorepass and -deststorepass are hidden", () => {
	assert.equal(
		scrub(`keytool -importkeystore -srckeystore app.p12 -srcstorepass ${pw()} -destkeystore app.jks -deststorepass ${pw()}`),
		"keytool -importkeystore -srckeystore app.p12 -srcstorepass <T> -destkeystore app.jks -deststorepass <T>",
	);
	assert.equal(scrub(`keytool -importkeystore -srckeystore app.p12 -srcstorepass ${pw()}`), "keytool -importkeystore -srckeystore app.p12 -srcstorepass <T>");
	assert.equal(scrub(`keytool -importkeystore -destkeystore app.jks -deststorepass "${pw()}" -noprompt`), 'keytool -importkeystore -destkeystore app.jks -deststorepass "<T>" -noprompt');
});

test("keytool -srckeypass and -destkeypass are hidden", () => {
	assert.equal(
		scrub(`keytool -importkeystore -srcalias app -srckeypass ${pw()} -destalias app -destkeypass ${pw()}`),
		"keytool -importkeystore -srcalias app -srckeypass <T> -destalias app -destkeypass <T>",
	);
	assert.equal(scrub(`  -srckeypass '${pw()}' \\\n  -destkeypass '${pw()}'`), "  -srckeypass '<T>' \\\n  -destkeypass '<T>'");
});

test("the four flags on one keytool command are hidden, and no value leaks", () => {
	const values = [pw(), pw(), pw(), pw()];
	const [a, b, c, d] = values;
	const line = `keytool -importkeystore -srckeystore old.jks -destkeystore new.p12 -deststoretype PKCS12 -srcstorepass ${a} -deststorepass ${b} -srckeypass ${c} -destkeypass ${d} -alias app`;
	const out = scrubSecrets(line, cfg);
	for (const v of values) assert.ok(!out.includes(v), `${v} leaked`);
	assert.equal(
		scrub(line),
		"keytool -importkeystore -srckeystore old.jks -destkeystore new.p12 -deststoretype PKCS12 -srcstorepass <T> -deststorepass <T> -srckeypass <T> -destkeypass <T> -alias app",
	);
});

test("keytool -storepass and -keypass are hidden as before", () => {
	assert.equal(scrub(`keytool -list -keystore app.jks -storepass ${pw()} -keypass ${pw()}`), "keytool -list -keystore app.jks -storepass <T> -keypass <T>");
});

test("a keytool password flag with no password on the command line is kept", () => {
	kept('keytool -importkeystore -srckeystore app.p12 -srcstorepass "$PASS" -destkeystore app.jks -deststorepass "$PASS"');
	kept("keytool -importkeystore -srcstorepass $SRC_PW -deststorepass ${DEST_PW} -srckeypass $SRC_KEY_PW -destkeypass $DEST_KEY_PW");
	kept("keytool -importkeystore -srcstorepass:env SRC_PW -deststorepass:env DEST_PW");
	kept("keytool -importkeystore -srcstorepass:file /run/keys/src.txt -deststorepass:file /run/keys/dest.txt");
	kept("keytool -importkeystore -srcstorepass <password> -deststorepass <password>");
	kept("keytool -importkeystore -srckeystore app.p12 -srcstoretype PKCS12 -destkeystore app.jks -deststoretype JKS");
	kept("The password flags of -importkeystore: -srcstorepass, -deststorepass, -srckeypass, -destkeypass.");
	kept("Without -srcstorepass, keytool asks for the source keystore password.");
});

// 2. ssh-keygen -P.

test("ssh-keygen -P is hidden", () => {
	assert.equal(scrub(`ssh-keygen -p -P ${pw()} -N ${pw()} -f id_deploy`), "ssh-keygen -p -P <T> -N <T> -f id_deploy");
	assert.equal(scrub(`ssh-keygen -p -N ${pw()} -P ${pw()} -f id_deploy`), "ssh-keygen -p -N <T> -P <T> -f id_deploy");
	assert.equal(scrub(`ssh-keygen -y -P ${pw()} -f id_deploy > id_deploy.pub`), "ssh-keygen -y -P <T> -f id_deploy > id_deploy.pub");
	assert.equal(scrub(`ssh-keygen -p -f id_deploy -P '${pw()}' -N ''`), "ssh-keygen -p -f id_deploy -P '<T>' -N ''");
	assert.equal(scrub(`sudo /usr/bin/ssh-keygen -p -P "${pw()}" -N "${pw()}" -f /etc/ssh/id_host`), 'sudo /usr/bin/ssh-keygen -p -P "<T>" -N "<T>" -f /etc/ssh/id_host');
});

test("neither passphrase of ssh-keygen -p leaks", () => {
	const [old, fresh] = [pw(), pw()];
	const out = scrubSecrets(`ssh-keygen -p -P ${old} -N ${fresh} -f id_deploy`, cfg);
	assert.ok(!out.includes(old), "the old passphrase leaked");
	assert.ok(!out.includes(fresh), "the new passphrase leaked");
});

test("each ssh-keygen command on a line is read", () => {
	assert.equal(
		scrub(`ssh-keygen -p -P ${pw()} -N ${pw()} -f id_a && ssh-keygen -p -P ${pw()} -N ${pw()} -f id_b`),
		"ssh-keygen -p -P <T> -N <T> -f id_a && ssh-keygen -p -P <T> -N <T> -f id_b",
	);
	assert.equal(scrub(`ssh-keygen -y -P ${pw()} -f id_a\nssh-keygen -y -P ${pw()} -f id_b`), "ssh-keygen -y -P <T> -f id_a\nssh-keygen -y -P <T> -f id_b");
});

test("ssh-keygen -N is hidden as before", () => {
	assert.equal(scrub(`ssh-keygen -t ed25519 -N ${pw()} -f id_deploy`), "ssh-keygen -t ed25519 -N <T> -f id_deploy");
	assert.equal(scrub(`ssh-keygen -t ed25519 -f id_deploy -N '${pw()}'`), "ssh-keygen -t ed25519 -f id_deploy -N '<T>'");
});

test("-P of another command is kept", () => {
	kept("ssh -P 2222 deploy@bastion-east-2");
	kept("scp -P 2222 app.tar deploy@bastion-east-2:/srv");
	kept("rsync -P -a build/ deploy@bastion-east-2:/srv/app/");
	kept("rsync -a -P build/ deploy@bastion-east-2:/srv/app/");
	kept("cp -P build/current /srv/app/current");
	kept("docker run -P --name web nginx:1.27");
	kept(`mytool -P ${pw()} -f out.txt`);
	kept(`ssh-keygen -l -f id_deploy; mytool -P ${pw()}`);
	kept("ssh-keygen -l -f id_deploy && rsync -P build/ deploy@bastion-east-2:/srv/app/");
	kept("ssh-keygen -R bastion-east-2 | xargs -P 4 -n 1 echo");
	kept("ssh-keygen -l -f id_deploy\nrsync -P build/ deploy@bastion-east-2:/srv/app/");
});

test("ssh-keygen with no passphrase on the command line is kept", () => {
	kept("ssh-keygen -p -f id_deploy");
	kept("ssh-keygen -p -P");
	kept("ssh-keygen -p -P\nrsync build/ deploy@bastion-east-2:/srv/app/");
	kept("ssh-keygen -p -P -f id_deploy");
	kept('ssh-keygen -p -P "" -N "" -f id_deploy');
	kept("ssh-keygen -p -P '' -f id_deploy");
	kept("ssh-keygen -p -P $OLD -N $NEW -f id_deploy");
	kept('ssh-keygen -p -P "$OLD" -N "$NEW" -f id_deploy');
	kept("ssh-keygen -p -P ${OLD_PASSPHRASE} -f id_deploy");
	kept("Run ssh-keygen -p to change the passphrase; -P gives the old one.");
});

// 3. Timing.

test("a long line that repeats a flag or the command stays fast", () => {
	const limit = Number(process.env.REDACT_PERF_LIMIT_MS ?? 5_000);
	const units = [
		"-srcstorepass ",
		"-deststorepass ",
		"-srckeypass ",
		"-destkeypass ",
		"-srcstorepass -destkeypass ",
		'-srcstorepass "abc ',
		"-srcstorepass\t \t",
		"ssh-keygen ",
		"ssh-keygen -P ",
		"ssh-keygen -p -P -N ",
		'ssh-keygen -P "abc ',
		"ssh-keygen;",
		" -P ",
		" -P\t \t",
		"-P -N ",
	];
	// 50k characters, and 1 MB: a start at each repeat that reads on to the end
	// of the line is over the limit there.
	for (const size of [50_000, 1_000_000]) {
		for (const unit of units) {
			const text = unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
			const t0 = performance.now();
			scrubSecrets(text, cfg);
			const ms = Math.round(performance.now() - t0);
			assert.ok(ms < limit, `${JSON.stringify(unit)} repeated to ${size} characters took ${ms} ms`);
		}
	}
});
