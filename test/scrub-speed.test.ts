// pi-redact#20: the 8 MB `password lines` timing case was the slowest one and
// the only CI flake. Its time went to four things, and none of them was a
// pattern: the keyed hash of each placeholder, the index of the values hidden
// in the text and the scan with it, a slower compiler tier for that scan, and
// ten passes in scrubAssignments over a text that could not match them. The
// change is a speedup only: no pattern hides or keeps anything else.
//
// So no test here fails before the change. These tests pin the output down:
// a mixed corpus of the shapes the other password tests use must scrub to a
// stored output, the same whole as line by line; a value hidden once is still
// hidden at its other spots; and a placeholder is still the HMAC-SHA256 of
// its value. Each detector is loaded fresh with a fixed key, so the
// placeholders are the same on every run. Every value is fake and is built
// here: `Fern-Otter-101` passwords and seeded random words.
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";

type Detector = typeof import("../src/detect.ts");
const KEY = new Uint8Array(32).map((_, i) => (i * 37 + 11) & 255);
/** A detector of its own, with an empty vault and the fixed key. */
async function fresh(name: string): Promise<Detector> {
	const d: Detector = await import(new URL(`../src/detect.ts?speed-${name}`, import.meta.url).href);
	d.setTagKey(KEY);
	return d;
}

const TAG = /\[REDACTED-SECRET-[0-9a-f]{8}\]/g;
const marked = (text: string): string => text.replace(TAG, "<T>");

// ------------------------------------------------------------ fake values

const PLANTS = ["Fern", "Moss", "Reed", "Sage", "Kelp", "Vine", "Rush"];
const BEASTS = ["Otter", "Stoat", "Hyrax", "Tapir", "Lemur", "Okapi", "Bison", "Coati", "Dhole", "Genet", "Civet"];
let made = 0;
/** The next fake password: `Fern-Otter-101`, `Moss-Stoat-102`, ... */
const pw = (): string => {
	const n = made++;
	return [PLANTS[n % PLANTS.length], BEASTS[n % BEASTS.length], 101 + n].join("-");
};

// mulberry32, seeded: the same words on every run.
let seed = 0x20c0ffee;
function rand(): number {
	seed = (seed + 0x6d2b79f5) >>> 0;
	let t = seed;
	t = Math.imul(t ^ (t >>> 15), t | 1);
	t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
	return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGIT = "0123456789";
const pick = (abc: string, n: number): string => {
	let s = "";
	for (let i = 0; i < n; i++) s += abc[Math.floor(rand() * abc.length)];
	return s;
};
const words = new Set<string>();
/**
 * A random word of `n` characters with a lower, an upper and a digit in it,
 * never made before. A word that names a key (`...Key...`, `...Pwd...`) is
 * a stand-in for a value, not a value, and is left out.
 */
const word = (n = 10): string => {
	for (;;) {
		const w = pick(LOWER, 1) + pick(UPPER, 1) + pick(DIGIT, 1) + pick(LOWER + UPPER + DIGIT, n - 3);
		if (words.has(w) || /key|pwd|token|secret|pass/i.test(w)) continue;
		words.add(w);
		return w;
	}
};
/** A random password with a `-` in it, 10 to 21 characters: `kR4ty-pL0mQ2`. */
const dashed = (): string => {
	const n = Math.floor(rand() * 6);
	return `${word(4 + n)}-${word(5 + n)}`;
};

let number = 40_718_263;
/** The next fake numeric password, eight digits. */
const digits = (): string => String((number += 7_919));

// ----------------------------------------------------------- the shapes

/** A line with a password in it, and the line it must scrub to (`<T>` is a placeholder). */
type Shape = [line: (v: string) => string, out: string];
const HIDDEN: Shape[] = [
	// a password key at the start of a line
	[(v) => `password: ${v}`, "password: <T>"],
	[(v) => `  db_password: ${v}`, "  db_password: <T>"],
	[(v) => `- password: ${v}`, "- password: <T>"],
	[(v) => `export API_SECRET=${v}`, "export API_SECRET=<T>"],
	[(v) => `DB_PASS=${v}`, "DB_PASS=<T>"],
	[() => `SMTP_PASS=${digits()}`, "SMTP_PASS=<T>"],
	[(v) => `PGPASSWORD=${v} psql -h db1`, "PGPASSWORD=<T> psql -h db1"],
	// in quotes
	[(v) => `{"password": "${v}", "user": "deploy"}`, '{"password": "<T>", "user": "deploy"}'],
	[(v) => `db_password = '${v}'`, "db_password = '<T>'"],
	[(v) => `$env:DB_PASSWORD = "${v}"`, '$env:DB_PASSWORD = "<T>"'],
	[(v) => `os.environ["DB_PASSWORD"] = "${v}"`, 'os.environ["DB_PASSWORD"] = "<T>"'],
	[(v) => `echo 'password="${v}"' >> app.conf`, `echo 'password="<T>"' >> app.conf`],
	// later on a line
	[(v) => `user: deploy, password: ${v}`, "user: deploy, password: <T>"],
	[(v) => `host: db1; user: deploy; password: ${v}`, "host: db1; user: deploy; password: <T>"],
	[(v) => `{user: deploy, password: ${v}}`, "{user: deploy, password: <T>}"],
	[(v) => `password: ${v}, user: deploy`, "password: <T>, user: deploy"],
	[(v) => `the db password: ${v}`, "the db password: <T>"],
	// before a comment
	[(v) => `password: ${v} # prod`, "password: <T> # prod"],
	[(v) => `  secret: ${v} // rotate me`, "  secret: <T> // rotate me"],
	[(v) => `DB_PASS=${v} # rotated`, "DB_PASS=<T> # rotated"],
	[(v) => `user: deploy, password: ${v} # prod`, "user: deploy, password: <T> # prod"],
	[(v) => `the db password: ${v} # prod`, "the db password: <T> # prod"],
	// a Markdown bold key
	[(v) => `**password:** ${v}`, "**password:** <T>"],
	[(v) => `- **db password:** ${v}`, "- **db password:** <T>"],
	[(v) => `__Password__: ${v}`, "__Password__: <T>"],
	[(v) => `**Password:** "${v}"`, '**Password:** "<T>"'],
	[(v) => `**password:** ${v} # prod`, "**password:** <T> # prod"],
	// command-line flags
	[(v) => `deploy --password ${v} --host db1`, "deploy --password <T> --host db1"],
	[(v) => `gpg --batch --passphrase=${v} -d f.gpg`, "gpg --batch --passphrase=<T> -d f.gpg"],
	[(v) => `keytool -list -keystore app.jks -storepass ${v}`, "keytool -list -keystore app.jks -storepass <T>"],
	[(v) => `ssh-keygen -t ed25519 -N ${v} -f id_deploy`, "ssh-keygen -t ed25519 -N <T> -f id_deploy"],
	[(v) => `sshpass -p ${v} ssh deploy@db1`, "sshpass -p <T> ssh deploy@db1"],
	[(v) => `curl -u deploy:${v} https://db1.internal/health`, "curl -u deploy:<T> https://db1.internal/health"],
	[(v) => `mysql -u deploy -p${v} app`, "mysql -u deploy -p<T> app"],
];

/** Near misses: prose, code and stand-ins. Each must come back as it went in. */
const KEPT: ((v: string) => string)[] = [
	() => "password: required",
	() => "password: required # min 12 chars",
	() => "Password: case-sensitive # at least 12 characters",
	() => "password: $PW # from the env",
	() => "password: ******** # hidden",
	() => "the password: see the vault",
	() => "first pass: 3.2s # warm",
	() => "pass: 12 # tests",
	() => "checks: 4, pass: 12",
	() => "user: deploy, password: required",
	() => "const body = { user: name, password: pass }",
	() => "const login = (user: string, password: string) => {",
	() => "  password: string // the password of the user",
	() => "**Password:** see the vault",
	() => "**Password:** _redacted_",
	() => "**first pass:** 3.2s",
	() => "set --password only when the host asks for one",
	() => "use the -storepass or -keypass flag",
	() => "gpg --batch --passphrase $GPG_PASSPHRASE -d f.gpg",
	() => "ssh -N -L 8080:localhost:80 bastion-east-2",
	() => '$env:DB_PASSWORD = "$secret"',
	(v) => `username: ${v} # prod`,
	(v) => `**Username:** ${v}`,
	(v) => `$env:DB_HOST = "${v}"`,
	(v) => `mytool -N ${v} -f out.txt`,
];

type Corpus = { lines: string[]; expected: string[]; values: string[] };
/** `rounds` lines of every shape, each with a value of its own, the kept lines among them. */
function corpus(rounds: number, value: () => string): Corpus {
	const lines: string[] = [];
	const expected: string[] = [];
	const values: string[] = [];
	for (let r = 0; r < rounds; r++) {
		HIDDEN.forEach(([line, out], i) => {
			const v = value();
			lines.push(line(v));
			expected.push(out);
			values.push(v);
			const keep = KEPT[(r * HIDDEN.length + i) % KEPT.length]!(value());
			lines.push(keep);
			expected.push(keep);
		});
	}
	return { lines, expected, values };
}

/** Scrubs `text`; the placeholders must restore to it and count as hidden for a password key. */
function scrubWith(d: Detector, text: string): string {
	const out = d.scrubSecrets(text, d.makeConfig({}));
	assert.equal(d.restore(out), text, "the round trip changed the text");
	for (const tag of out.match(TAG) ?? []) assert.ok(d.hiddenByKey(tag), `${tag} is not counted as a password-key value`);
	return out;
}

// 1. A mixed corpus: the stored output, whole and line by line.

for (const [name, value, rounds] of [
	["word passwords", pw, 12],
	["random passwords", dashed, 40],
] as const) {
	test(`a mixed corpus of ${name} scrubs to the stored output`, async () => {
		const { lines, expected, values } = corpus(rounds, value);
		const whole = await fresh(`whole-${rounds}`);
		const out = scrubWith(whole, lines.join("\n"));
		assert.deepEqual(marked(out).split("\n"), expected);
		for (const v of values) assert.ok(!out.includes(v), `${v} is still in the output`);
	});

	test(`a mixed corpus of ${name} scrubs the same whole and line by line`, async () => {
		const { lines, expected } = corpus(rounds, value);
		const whole = await fresh(`joined-${rounds}`);
		const byLine = await fresh(`lines-${rounds}`);
		const out = scrubWith(whole, lines.join("\n"));
		const each = lines.map((line) => scrubWith(byLine, line));
		assert.equal(out, each.join("\n"));
		assert.deepEqual(each.map(marked), expected);
		// With `\r\n` between the lines too.
		const crlf = await fresh(`crlf-${rounds}`);
		assert.equal(scrubWith(crlf, lines.join("\r\n")), each.join("\r\n"));
	});
}

test("near-miss lines stay visible, alone and in one text", async () => {
	const d = await fresh("kept");
	const cfg = d.makeConfig({});
	const lines = KEPT.map((line) => line(pw()));
	for (const line of lines) assert.equal(d.scrubSecrets(line, cfg), line);
	assert.equal(d.scrubSecrets(lines.join("\n"), cfg), lines.join("\n"));
	// A text with no quote, `,`, `;`, `#`, `/`, `*`, `_`, `=`, `|` or `>` in it.
	const plain = ["password: required", "the password: see the vault", "first pass: 3.2s", "Password: optional"].join("\n");
	assert.equal(d.scrubSecrets(plain, cfg), plain);
});

test("a password on the line after a YAML block indicator is hidden", async () => {
	const d = await fresh("block");
	// One text with `|` and no `>`, one with `>` and no `|`.
	const literal = [`password: |\n  ${pw()}`, "user: deploy", `api_secret: |\n  ${dashed()}`, "host: db1"].join("\n");
	assert.equal(marked(scrubWith(d, literal)), "password: |\n  <T>\nuser: deploy\napi_secret: |\n  <T>\nhost: db1");
	const folded = ["user: deploy", `  db_password: >-\n    ${pw()}`, "host: db1"].join("\n");
	assert.equal(marked(scrubWith(d, folded)), "user: deploy\n  db_password: >-\n    <T>\nhost: db1");
	const prose = "password: |\nuser: deploy\nnote: a > b";
	assert.equal(d.scrubSecrets(prose, d.makeConfig({})), prose);
});

// 2. The shape of the timing case: `password: x` lines and nothing else.

test("20,000 password lines scrub to one placeholder each, the same as line by line", async () => {
	const some = 500; // lines scrubbed one by one: each scrub indexes the values hidden before it
	const values = Array.from({ length: 20_000 }, () => word(10));
	const lines = values.map((v) => `password: ${v}`);
	const whole = await fresh("pw-whole");
	const out = scrubWith(whole, `${lines.join("\n")}\n`);
	const tags = out.match(TAG) ?? [];
	assert.equal(tags.length, values.length);
	assert.equal(new Set(tags).size, values.length, "two values share a placeholder");
	assert.equal(marked(out), "password: <T>\n".repeat(values.length));
	const byLine = await fresh("pw-lines");
	assert.deepEqual(
		out.split("\n").slice(0, some),
		lines.slice(0, some).map((line) => scrubWith(byLine, line)),
	);
});

// 3. A value hidden for its key is hidden at its other spots too: in the
// same text (four more values are added to each count: up to 64 are looked
// for one by one, more than 64 with the index), and in a
// later text.

/** `text` with every value replaced by its placeholder, the longest value first. */
function replaced(d: Detector, text: string, values: string[]): string {
	let out = text;
	for (const v of [...values].sort((a, b) => b.length - a.length)) out = out.split(v).join(d.mint("SECRET", v));
	return out;
}

for (const count of [5, 60, 61, 600]) {
	test(`${count} values hidden once are hidden at their other spots`, async () => {
		const d = await fresh(`echo-${count}`);
		const values = Array.from({ length: count }, () => word(10 + Math.floor(rand() * 8)));
		// Values that share their first eight characters, one inside another.
		const stem = word(9);
		values.push(`${stem}x1`, `${stem}x1y2z3`, `${stem}Q`, `${stem}x1y2z3w4v5u6`);
		const lines = values.map((v) => `password: ${v}`);
		const bare = values.map((v, i) => `retry ${i} with ${v} then ${values[(i * 7 + 3) % values.length]}.`);
		const text = [...lines, ...bare].join("\n");
		const out = scrubWith(d, text);
		for (const v of values) assert.ok(!out.includes(v), `${v} is still in the output`);
		assert.equal(out, replaced(d, text, values));
		assert.equal((out.match(TAG) ?? []).length, 3 * values.length);
		// A later text: the values are known now.
		const later = values.map((v, i) => `step ${i}: ${v}, ${stem}, ${v.slice(0, 8)} and ${v.slice(1)}`).join("\n");
		assert.equal(scrubWith(d, later), replaced(d, later, values));
	});
}

test("a known value is found wherever it starts in a long text", async () => {
	const d = await fresh("offsets");
	const cfg = d.makeConfig({});
	const value = word(12);
	const tag = marked(scrubWith(d, `password: ${value}`)) === "password: <T>" ? d.mint("SECRET", value) : "";
	assert.match(tag, TAG);
	// The scan for known values reads the text 4096 offsets at a time.
	const starts = [0, 1, 7, 8, 9];
	for (const step of [4096, 8192, 12288]) for (let k = -12; k <= 12; k++) starts.push(step + k);
	for (const at of starts) {
		const head = ". ".repeat(at).slice(0, at);
		for (const tail of ["", ".", " and more", ` ${value}`, value]) {
			const text = head + value + tail;
			assert.equal(d.scrubSecrets(text, cfg), text.split(value).join(tag), `the value starts at ${at}, before ${JSON.stringify(tail)}`);
		}
	}
});

// 4. A placeholder is the keyed hash of its value, whatever the length: a
// short ASCII value takes the one-block path, the others the Hash objects.

test("a placeholder is the HMAC-SHA256 of kind, attempt and value, at every length", async () => {
	const d = await fresh("hmac");
	const tagOf = (kind: string, v: string): string =>
		`[REDACTED-${kind}-${createHmac("sha256", KEY).update(`${kind}\u00000\u0000${v}`).digest("hex").slice(0, 8)}]`;
	for (let n = 0; n <= 130; n++) {
		for (const unit of ["a", "Z9", "\u0000", "~", "\u007f", "\u0080", "é", "漢", "😀"]) {
			const v = `${n}:${unit.repeat(n)}`;
			assert.equal(d.mint("SECRET", v), tagOf("SECRET", v), `${n} times ${JSON.stringify(unit)}`);
		}
		// One value for each kind: a value keeps the placeholder it got first.
		for (const kind of ["SECRET", "EMAIL", "IP", "LITERAL"] as const) {
			const v = word(3) + pick(`${LOWER}${UPPER}${DIGIT} -_/+=.:`, n);
			assert.equal(d.mint(kind, v), tagOf(kind, v), `${kind}, ${v.length} characters`);
		}
	}
});

test("the same key mints the same placeholders after a key change", async () => {
	const d = await fresh("rekey");
	const values = Array.from({ length: 50 }, () => word(12));
	const first = values.map((v) => d.mint("SECRET", v));
	d.setTagKey(new Uint8Array(32).fill(9));
	const other = values.map((v) => d.mint("SECRET", v));
	for (let i = 0; i < values.length; i++) assert.notEqual(other[i], first[i]);
	d.setTagKey(KEY);
	assert.deepEqual(
		values.map((v) => d.mint("SECRET", v)),
		first,
	);
});

// 5. Timing. No pattern was added. The skipped passes are skipped on a test
// that reads the text once (`includes`), and the scan for known values is
// still one pass. A 50,000-character line that repeats a key, a character one
// of the skipped passes needs, or the first characters of a known value takes
// a few milliseconds; the limit is fixed and not raised by
// REDACT_PERF_LIMIT_MS (that is for the 8 MB cases).

test("a long line that repeats a key, a gate character or a known prefix stays fast", async () => {
	const d = await fresh("timing");
	const cfg = d.makeConfig({});
	const size = 50_000;
	const limit = 1_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	// A known value, and three more that share its first eight characters.
	const stem = "Zq7".repeat(3);
	const known = [`${stem}x1`, `${stem}x1y2`, `${stem}-a`, `${stem}Zq7Zq7-end`];
	const hidden = d.scrubSecrets(known.map((v) => `password: ${v}`).join("\n"), cfg);
	assert.equal(marked(hidden), known.map(() => "password: <T>").join("\n"));
	const units = [
		"password: ",
		"password: x ",
		'"password": ',
		"password, ",
		"password; ",
		"password: x # ",
		"password: x // ",
		"**password:** ",
		"__password__: ",
		"DB_PASS ",
		"_PASS",
		"password: | ",
		"password: > ",
		"password=",
		"Zq7",
		`${stem} `,
		`${stem}x`,
	];
	for (const unit of units) {
		const text = fill(unit);
		let best = Number.POSITIVE_INFINITY;
		for (let run = 0; run < 3 && best >= limit; run++) {
			const t0 = performance.now();
			d.scrubSecrets(text, cfg);
			best = Math.min(best, Math.round(performance.now() - t0));
		}
		assert.ok(best < limit, `${JSON.stringify(unit)} repeated to ${text.length} characters took ${best} ms`);
	}
});
