// pi-redact#20: every `-u user:PW` / `--user user:PW` of a curl command is
// hidden, also on a continuation line (CLI_USERPASS and scrubUserPass in
// src/detect.ts). Before, a command was read up to its first flag and ended
// at the first line break, so two values stayed visible: one after a later
// flag (`curl -u host:8080 x -u admin:PW`), and one on an indented line after
// a backslash (`curl https://a \` and then `    -u admin:PW`).
// Each case takes a fresh fake password in the shape `sunflower100`, built
// here: a plain word and a number, which no other rule hides, and new each
// time, so a value hidden by an earlier case cannot make a later one pass.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { hiddenByKey, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const WORDS = ["sunflower", "hunter", "marigold", "lantern", "walnut", "pebble", "harbor"];
let made = 0;
/** The next fake password: `sunflower100`, `hunter101`, ... The number makes each one new. */
const pw = (): string => {
	const n = made++;
	// Three digits each, so that no value is the start of a later one.
	assert.ok(n < 900, "out of fake passwords");
	return `${WORDS[n % WORDS.length]}${100 + n}`;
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

/**
 * `value` is hidden in `text`, and the placeholders restore to the input.
 * For a quoted `"user:PW"`, where the user name may be hidden with the
 * password or left before it.
 */
function gone(text: string, value: string): void {
	const out = scrubSecrets(text, cfg);
	assert.ok(!out.includes(value), `${value} is still in the output`);
	assert.equal(restore(out), text, "the round trip changed the text");
}

// The command names of CLI_USERPASS. `http` and `https` are left out of the
// cases below: a URL (`https://...`) starts a command too.
const NAMES = ["curl", "wget", "xh", "httpie", "lftp", "ftp"];

// 1. A later flag of a command.

test("a `-u user:PW` after a `-u host:port` is hidden", () => {
	assert.equal(scrub(`curl -u host:8080 x -u admin:${pw()} https://a`), "curl -u host:8080 x -u admin:<T> https://a");
	assert.equal(scrub(`curl -U proxy:3128 -u admin:${pw()} host1.example.org`), "curl -U proxy:3128 -u admin:<T> host1.example.org");
	assert.equal(scrub(`curl --proxy-user proxy:3128 --user admin:${pw()} host1.example.org`), "curl --proxy-user proxy:3128 --user admin:<T> host1.example.org");
	assert.equal(scrub(`curl --proxy-user=proxy:3128 --user=admin:${pw()} host1.example.org`), "curl --proxy-user=proxy:3128 --user=admin:<T> host1.example.org");
	assert.equal(scrub(`curl -u host:8080 -u host:8443 -u admin:${pw()} host1.example.org`), "curl -u host:8080 -u host:8443 -u admin:<T> host1.example.org");
});

test("a `-u user:PW` after a `-u host:port` is hidden for each command name", () => {
	for (const name of NAMES) {
		assert.equal(scrub(`${name} -u host:8080 x -u admin:${pw()} host1.example.org`), `${name} -u host:8080 x -u admin:<T> host1.example.org`);
	}
});

test("every `-u user:PW` of one command is hidden", () => {
	assert.equal(scrub(`curl -u admin:${pw()} host1.example.org -u other:${pw()}`), "curl -u admin:<T> host1.example.org -u other:<T>");
	assert.equal(scrub(`curl --user admin:${pw()} --proxy-user proxy:${pw()} host1.example.org`), "curl --user admin:<T> --proxy-user proxy:<T> host1.example.org");
	assert.equal(scrub(`curl -U proxy:${pw()} -u admin:${pw()} host1.example.org`), "curl -U proxy:<T> -u admin:<T> host1.example.org");
	assert.equal(scrub(`curl --user=admin:${pw()} -x proxy1:3128 --proxy-user=proxy:${pw()} host1.example.org`), "curl --user=admin:<T> -x proxy1:3128 --proxy-user=proxy:<T> host1.example.org");
	assert.equal(scrub(`wget -u a:${pw()} -u b:${pw()} -u c:${pw()} host1.example.org`), "wget -u a:<T> -u b:<T> -u c:<T> host1.example.org");
});

test("the flags of each command on a line are hidden", () => {
	assert.equal(
		scrub(`curl -u admin:${pw()} host1 -u other:${pw()} ; wget -u host:8080 -u admin:${pw()} host2 | xh -u a:${pw()} -u b:${pw()} host3`),
		"curl -u admin:<T> host1 -u other:<T> ; wget -u host:8080 -u admin:<T> host2 | xh -u a:<T> -u b:<T> host3",
	);
});

test("a later flag is hidden after a quoted value, also one that holds a `&` or a `;`", () => {
	const [a, b, c, d] = [pw(), pw(), pw(), pw()];
	const first = scrubSecrets(`curl -u "admin:${a}" host1.example.org -u other:${b}`, cfg);
	assert.ok(!first.includes(a) && !first.includes(b), "a value is still in the output");
	assert.ok(first.replace(TAG, "<T>").endsWith('" host1.example.org -u other:<T>'));
	// `&` and `;` end a command, and not a value that holds them.
	const second = scrubSecrets(`curl -u "admin:${c}&x;y" host1.example.org -u other:${d}`, cfg);
	assert.ok(!second.includes(c) && !second.includes(d), "a value is still in the output");
	assert.ok(second.replace(TAG, "<T>").endsWith('" host1.example.org -u other:<T>'));
	assert.equal(restore(second), `curl -u "admin:${c}&x;y" host1.example.org -u other:${d}`);
});

// 2. A flag on a continuation line.

test("a `-u user:PW` on an indented line after a backslash is hidden", () => {
	assert.equal(scrub(`curl https://a \\\n    -u admin:${pw()}`), "curl https://a \\\n    -u admin:<T>");
	assert.equal(scrub(`curl -sS host1.example.org \\\n\t--user admin:${pw()}`), "curl -sS host1.example.org \\\n\t--user admin:<T>");
	assert.equal(scrub(`curl -sS host1.example.org \\\n  --user=admin:${pw()} \\\n  -o out.json`), "curl -sS host1.example.org \\\n  --user=admin:<T> \\\n  -o out.json");
	assert.equal(scrub(`curl -sS host1.example.org \\\r\n    -u admin:${pw()}\r\nnext line`), "curl -sS host1.example.org \\\r\n    -u admin:<T>\r\nnext line");
	assert.equal(scrub(`curl -sS host1.example.org\\\n  -o out.json -u admin:${pw()}`), "curl -sS host1.example.org\\\n  -o out.json -u admin:<T>");
});

test("a flag on an indented continuation line is hidden for each command name", () => {
	for (const name of NAMES) {
		assert.equal(scrub(`${name} host1.example.org \\\n  -u admin:${pw()}`), `${name} host1.example.org \\\n  -u admin:<T>`);
	}
});

test("a flag is hidden any number of continuation lines after the command", () => {
	const text = `curl -sS \\\n  -X POST \\\n  -H 'Accept: application/json' \\\n  -d @body.json \\\n  -u admin:${pw()} \\\n  host1.example.org/items`;
	assert.equal(scrub(text), "curl -sS \\\n  -X POST \\\n  -H 'Accept: application/json' \\\n  -d @body.json \\\n  -u admin:<T> \\\n  host1.example.org/items");
	// 2,000 continuation lines, then the flag.
	const many = "  --label stage=blue \\\n".repeat(2_000);
	assert.equal(scrub(`curl host1.example.org \\\n${many}  -u admin:${pw()}`), `curl host1.example.org \\\n${many}  -u admin:<T>`);
});

test("each flag of a command that spans lines is hidden", () => {
	assert.equal(
		scrub(`curl -u admin:${pw()} \\\n  -x proxy1:3128 \\\n  --proxy-user proxy:${pw()} \\\n  host1.example.org`),
		"curl -u admin:<T> \\\n  -x proxy1:3128 \\\n  --proxy-user proxy:<T> \\\n  host1.example.org",
	);
	assert.equal(scrub(`curl -U proxy:3128 host1.example.org \\\n  -u admin:${pw()}`), "curl -U proxy:3128 host1.example.org \\\n  -u admin:<T>");
	assert.equal(scrub(`curl host1.example.org \\\n  -u a:${pw()} \\\n  -u b:${pw()}`), "curl host1.example.org \\\n  -u a:<T> \\\n  -u b:<T>");
});

test("the command after a `;` on a continuation line has its flags hidden too", () => {
	assert.equal(
		scrub(`curl -s host1 \\\n  -o out.json; wget -q host2 \\\n  -u admin:${pw()}`),
		"curl -s host1 \\\n  -o out.json; wget -q host2 \\\n  -u admin:<T>",
	);
});

test("a later flag on a line that starts with a flag is hidden", () => {
	// A flag at the start of the next line was the command's flag before this
	// change, with a backslash before the line break or not. The line it
	// starts is now read to its end.
	assert.equal(scrub(`curl -s host1.example.org \\\n-U proxy:3128 -u admin:${pw()}`), "curl -s host1.example.org \\\n-U proxy:3128 -u admin:<T>");
	assert.equal(scrub(`curl -s host1.example.org\n-u admin:${pw()} -x proxy1:3128 --proxy-user proxy:${pw()}`), "curl -s host1.example.org\n-u admin:<T> -x proxy1:3128 --proxy-user proxy:<T>");
});

test("the placeholder holds the password and nothing else", () => {
	const value = pw();
	const head = "curl -u host:8080 x \\\n    -u admin:";
	const out = scrubSecrets(`${head}${value} host1.example.org`, cfg);
	assert.equal(out.replace(TAG, "<T>"), `${head}<T> host1.example.org`);
	const tag = out.slice(head.length, -" host1.example.org".length);
	assert.equal(restore(tag), value);
	assert.ok(hiddenByKey(tag));
});

// Not a fix: these pass on both sides.

test("the first flag of a command is hidden as before", () => {
	assert.equal(scrub(`curl -u admin:${pw()} https://a`), "curl -u admin:<T> https://a");
	assert.equal(scrub(`curl -sS -o out.json --user admin:${pw()} host1.example.org`), "curl -sS -o out.json --user admin:<T> host1.example.org");
	assert.equal(scrub(`curl -u $PROXY_AUTH -u admin:${pw()} host1.example.org`), "curl -u $PROXY_AUTH -u admin:<T> host1.example.org");
	assert.equal(scrub(`curl -s host1.example.org \\\n-u admin:${pw()}`), "curl -s host1.example.org \\\n-u admin:<T>");
	assert.equal(scrub(`curl -s host1.example.org\n-u admin:${pw()}`), "curl -s host1.example.org\n-u admin:<T>");
	const a = pw();
	gone(`curl -u "admin:${a}" host1.example.org`, a);
});

test("`--password=PW` on a continuation line is hidden as before", () => {
	assert.equal(scrub(`mysql -h db \\\n  --password=${pw()}`), "mysql -h db \\\n  --password=<T>");
});

// 3. The same text is kept as before.

test("a `-u` value with no colon is kept", () => {
	kept("curl -u admin https://a");
	kept("curl -u admin host1.example.org -u deploy host2.example.org");
	kept("curl -u admin: host1.example.org -u deploy: host2.example.org");
	kept("curl host1.example.org \\\n    -u admin");
	kept("curl host1.example.org \\\n    --user admin \\\n    --proxy-user proxy");
	kept("curl -u host:8080 x -u admin https://a");
});

test("a value that is only `host:port` is kept", () => {
	kept("curl -u host:8080 https://a");
	kept("curl -u host:8080 x -U proxy:3128 https://a");
	kept("wget -U proxy:8080 host1.example.org --user=host:8443");
	kept("curl host1.example.org \\\n    -U proxy:8080");
	kept("curl -u host:8080 \\\n    -U proxy:3128 \\\n    host1.example.org");
});

test("a variable, a placeholder or the word `password` after a later flag is kept", () => {
	kept("curl -u $API_USER:$API_PASSWORD host1.example.org -u admin:$ADMIN_PW");
	kept("curl -u host:8080 x -u admin:$ADMIN_PW https://a");
	kept("curl -u host:8080 x -u admin:${ADMIN_PW} https://a");
	kept("curl host1.example.org \\\n    -u admin:$ADMIN_PW");
	kept('curl host1.example.org \\\n    -u "$API_USER:$API_PASSWORD"');
	kept("curl -u user:password https://a --proxy-user user:password");
	kept("curl https://a \\\n    -u user:password");
	kept("curl -u admin:<password> host1.example.org -u other:<password>");
});

test("a command with no credential flag on its continuation lines is kept", () => {
	kept("curl -sS https://a \\\n  -H 'Accept: application/json' \\\n  -o out.json");
	kept("curl -sS -X POST host1.example.org/items \\\n\t-d @body.json \\\n\t--retry 3\nnext line");
	kept("wget -q host1.example.org \\\r\n  -O out.html\r\n");
	kept("curl -sS https://a \\");
	kept("curl -sS https://a \\\n");
});

test("the same flag of another command after a `|`, `;` or `&` is kept, also on a continuation line", () => {
	kept(`curl -u host:8080 x | sort -u names:${pw()}`);
	kept(`curl -u host:8080 x; id -u deploy:${pw()}`);
	kept(`curl -u host:8080 x && useradd -U deploy:${pw()}`);
	kept(`curl -s host1.example.org \\\n  | sort -u names:${pw()}`);
	kept(`curl -s host1.example.org \\\n  -o out.json; id -u deploy:${pw()}`);
	kept(`curl -s host1.example.org \\\n  -o out.json && \\\n  useradd -U deploy:${pw()}`);
	kept(`curl -s host1.example.org | \\\n  sort -u names:${pw()}`);
});

test("a line after the end of a command is not the command's", () => {
	// No backslash before the line break: the next line is another command.
	kept(`curl -s host1.example.org\n  id -u deploy:${pw()}`);
	kept(`curl -u host:8080 x\n  id -u deploy:${pw()}`);
	kept(`curl -s host1.example.org \\\n  -o out.json\n  id -u deploy:${pw()}`);
	kept(`curl -s host1.example.org \\\n  -o out.json\n\n  id -u deploy:${pw()}`);
	// A backslash that is not right before the line break is no continuation.
	kept(`curl -s host1.example.org \\ \n  id -u deploy:${pw()}`);
	kept(`curl -s host1.example.org -o C:\\tmp\\out\n  id -u deploy:${pw()}`);
	kept(`curl -s host1.example.org \\\t\n  id -u deploy:${pw()}`);
});

test("the same flag on the continuation line of another command is kept", () => {
	kept(`id \\\n    -u deploy:${pw()}`);
	kept(`docker run --rm \\\n    -u node:${pw()} \\\n    app sh`);
	kept(`sudo -u www:${pw()} ls -l -u other:${pw()}`);
	kept(`sort -u host:8080 x -u names:${pw()}`);
	kept(`curlx -u host:8080 x -u admin:${pw()}`);
	kept(`mycurl.sh \\\n    -u admin:${pw()}`);
});

test("prose about the flags is kept", () => {
	kept("Use curl -u only over TLS, and never -u on a shared host.");
	kept("curl -u takes user:password; --user is the long form of -u");
	kept("With curl, -u and --user take user:password, and -U and --proxy-user take the proxy's.");
	kept("curl reads -u first and --proxy-user second: both may be given, each one once.");
	kept("A backslash at the end of a curl line \\\n    -u goes on the next line, and the shell joins the two.");
	kept("curl -u host:8080 is a mistake: -u is for user:password, and -x is for the proxy host:port");
	kept("wget --user name --password is the wget form; curl has -u name: and then asks.");
});

// Timing. scrubUserPass reads a command once, from its name to its end, and
// tries CLI_USERPASS only where a `-` follows; a line break after a backslash
// is one more character of the command. A pattern that began again at each
// flag or each backslash would take seconds on a line of this length, and a
// linear one takes a few ms, so the limit is fixed and not raised by
// REDACT_PERF_LIMIT_MS (that is for the 8 MB cases).

const LIMIT_MS = 1_000;
const SIZE = 50_000;
const fill = (unit: string): string => unit.repeat(Math.ceil(SIZE / unit.length)).slice(0, SIZE);

/** Scrubs `text` within the limit (best of three runs) and returns the result. */
function timed(text: string, label: string): string {
	let best = Number.POSITIVE_INFINITY;
	let out = "";
	for (let run = 0; run < 3 && best >= LIMIT_MS; run++) {
		const t0 = performance.now();
		out = scrubSecrets(text, cfg);
		best = Math.min(best, Math.round(performance.now() - t0));
	}
	assert.ok(best < LIMIT_MS, `${label} (${text.length} characters) took ${best} ms`);
	return out;
}

test("a 50,000-character command that repeats a flag with no password stays fast", () => {
	const units = [
		" -u host:8080 x",
		" -u host:8080",
		" -U proxy:3128 -u admin",
		" -u admin",
		" -u admin:",
		" -u $API_USER:$API_PASSWORD",
		" --user=admin",
		" --proxy-user",
		" -u",
		" -u ",
		" -u '",
		' -u "admin',
		" -",
		"-",
		" -u:",
		" -u a",
		":",
		" ",
	];
	const heads = ["curl", "curl -u host:8080 x", "curl -u host:8080 x \\\n   ", "id -u\ncurl"];
	for (const unit of units) {
		for (const head of heads) {
			const text = head + fill(unit);
			assert.equal(timed(text, `${JSON.stringify(head)} and ${JSON.stringify(unit)} repeated`), text);
		}
	}
});

test("a 50,000-character command that repeats a continuation line stays fast", () => {
	const units = [
		" \\\n",
		"\\\n",
		"\\\r\n",
		"\\",
		"\\ ",
		"\\\n\\",
		" \\\n    -u host:8080",
		" \\\n    -u admin",
		" \\\n    -u",
		" \\\n    -H 'Accept: application/json'",
		"\\\n-u host:8080 x",
		"\\\n-u admin",
		"\\\n-",
		" \\\r\n\t--user=admin",
	];
	const heads = ["curl", "curl -u host:8080 x", "id -u\ncurl"];
	for (const unit of units) {
		for (const head of heads) {
			const text = head + fill(unit);
			assert.equal(timed(text, `${JSON.stringify(head)} and ${JSON.stringify(unit)} repeated`), text);
		}
	}
});

test("a 50,000-character text that repeats a command and a line break stays fast", () => {
	const units = ["curl \\\n", "curl\\\n", "curl\n", "curl\n-u host:8080 x", "curl -u host:8080 x\n", "curl -u host:8080 x \\\n  -U proxy:3128\n", "https://a \\\n", "curl \\\n  | "];
	for (const unit of units) {
		const text = `id -u\n${fill(unit)}`;
		assert.equal(timed(text, `${JSON.stringify(unit)} repeated`), text);
	}
});

test("a 50,000-character command that repeats a flag with a password stays fast and hides each value", () => {
	const value = pw();
	const rows: [unit: string, shown: string][] = [
		[` -u admin:${value}`, " -u admin:<T>"],
		[` -u host:8080 x -u admin:${value}`, " -u host:8080 x -u admin:<T>"],
		[` --user=admin:${value} --proxy-user proxy:${value}`, " --user=admin:<T> --proxy-user proxy:<T>"],
		[` \\\n    -u admin:${value}`, " \\\n    -u admin:<T>"],
		[` \\\r\n\t--user admin:${value}`, " \\\r\n\t--user admin:<T>"],
		[` \\\n-u admin:${value}`, " \\\n-u admin:<T>"],
		[` \\\n  -H 'Accept: application/json' \\\n  -u host:8080 \\\n  -u admin:${value}`, " \\\n  -H 'Accept: application/json' \\\n  -u host:8080 \\\n  -u admin:<T>"],
	];
	for (const [unit, shown] of rows) {
		const count = Math.floor(SIZE / unit.length);
		const out = timed(`curl${unit.repeat(count)}`, `"curl" and ${JSON.stringify(unit)} repeated`);
		assert.ok(!out.includes(value), `${value} is still in the output`);
		assert.equal(out.replace(TAG, "<T>"), `curl${shown.repeat(count)}`);
	}
});

// The new shapes 50,000 times: these are five to nine times as long as the
// lines above.
test("the new shapes repeated 50,000 times stay fast", () => {
	const value = pw();
	const flags = `curl${` -u host:8080 x -u admin:${value}`.repeat(50_000)}`;
	assert.equal(timed(flags, "a port and a password 50,000 times").replace(TAG, "<T>"), `curl${" -u host:8080 x -u admin:<T>".repeat(50_000)}`);
	const lines = `curl${` \\\n    -u admin:${value}`.repeat(50_000)}`;
	assert.equal(timed(lines, "a continuation line with a password 50,000 times").replace(TAG, "<T>"), `curl${" \\\n    -u admin:<T>".repeat(50_000)}`);
	const ports = `curl${" -u host:8080 x".repeat(50_000)}`;
	assert.equal(timed(ports, "a port 50,000 times"), ports);
	const breaks = `id -u\ncurl${" \\\n".repeat(50_000)}`;
	assert.equal(timed(breaks, "a continuation line 50,000 times"), breaks);
	const commands = `id -u\n${"curl \\\n  -s host1; ".repeat(50_000)}`;
	assert.equal(timed(commands, "a command of two lines 50,000 times"), commands);
});
