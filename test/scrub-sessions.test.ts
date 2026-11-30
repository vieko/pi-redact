// Contract for scripts/scrub-sessions.ts: it rewrites saved sessions in place
// and old history cannot be restored, so what it touches and what it leaves
// is pinned here. The script runs as a child process against a temporary
// --dir. The key-shaped values are generated at run time, new on each run,
// so no key-shaped string sits in the repo.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync, type BigIntStats } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test, type TestContext } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("../scripts/scrub-sessions.ts", import.meta.url));
const REPO = dirname(dirname(SCRIPT));

/** The prefix of the vendor shape the script looks for; a prefix alone is not a key. */
const PREFIX = "vck_";
// Random on every run and never a real credential: the script only acts on a
// vendor-shaped value, so the test has to make one. It opens nothing.
const generatedTestKey = `${PREFIX}${randomBytes(24).toString("hex")}`;

/** The first line of a private key file, put together here so the marker is not in the repo as one string. */
const BEGIN = `-----BEGIN ${["OPENSSH", "PRIVATE", "KEY"].join(" ")}-----`;
// What `head -3` shows of a private key file: the BEGIN line and two lines of
// base64, no END line. Random on every run as well, and the key of nothing.
const generatedCutBlock = [BEGIN, randomBytes(48).toString("base64"), randomBytes(48).toString("base64")].join("\n");

const TAG = /\[REDACTED-SECRET-[0-9a-f]{8}\]/g;
/** The placeholder the script writes for `value`: the first 8 hex of its sha256. */
const tagOf = (value: string): string => `[REDACTED-SECRET-${createHash("sha256").update(value).digest("hex").slice(0, 8)}]`;

const STAMP = "2025-03-04T05:06:07.000Z";
const CHANNEL = "message/toolResult/bash :: content.text";

type Report = {
	mode: string;
	filesScanned: number;
	filesWithKeys: number;
	linesChanged: number;
	skippedLive: string[];
	errors: string[];
	keys: {
		tag: string;
		family: string;
		length: number;
		occurrences: number;
		sessions: number;
		firstSeen: string | null;
		lastSeen: string | null;
		origin: string | null;
		channels: Record<string, number>;
		sessionFiles: string[];
	}[];
};

/** A session header line: no key in it, so the script must leave it byte for byte. */
const header = (): string => JSON.stringify({ type: "session", version: 3, id: "s-1", timestamp: STAMP, cwd: "/tmp/project" });

/** A tool result whose output is `text`. */
const toolResult = (text: string): string =>
	JSON.stringify({
		type: "message",
		id: "m-1",
		parentId: "s-1",
		timestamp: STAMP,
		message: { role: "toolResult", toolName: "bash", content: [{ type: "text", text }] },
	});

/** An assistant turn that carries `signature` in the signed field `field`. */
const signedTurn = (field: string, signature: string): string =>
	JSON.stringify({
		type: "message",
		id: "m-2",
		parentId: "m-1",
		timestamp: STAMP,
		message: { role: "assistant", content: [{ type: "thinking", thinking: "plan", [field]: signature }, { type: "text", text: "done" }] },
	});

/** A fresh root with a `sessions/project` folder inside, removed when the test ends. */
function sandbox(t: TestContext): { root: string; dir: string; project: string } {
	const root = mkdtempSync(join(tmpdir(), "pi-redact-scrub-"));
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const dir = join(root, "sessions");
	const project = join(dir, "project");
	mkdirSync(project, { recursive: true });
	return { root, dir, project };
}

/** Writes a session file from `lines`, last modified `ageMin` minutes ago, on a whole second. */
function session(file: string, lines: string[], ageMin: number): string {
	writeFileSync(file, `${lines.join("\n")}\n`);
	const when = new Date(Math.floor((Date.now() - ageMin * 60_000) / 1000) * 1000);
	utimesSync(file, when, when);
	return file;
}

/**
 * Runs the script on `dir` with `--report`, and returns its exit code and the
 * parsed report. HOME points into the sandbox, so a run can never reach real
 * sessions.
 */
function run(root: string, dir: string, ...args: string[]): { status: number | null; report: Report; text: string; stderr: string } {
	const out = join(root, "report.json");
	const r = spawnSync(process.execPath, [SCRIPT, "--dir", dir, "--report", out, ...args], {
		cwd: REPO,
		encoding: "utf8",
		env: { ...process.env, HOME: root, USERPROFILE: root },
	});
	assert.ok(existsSync(out), `the report is written (exit code ${r.status})\n${r.stderr}`);
	const text = readFileSync(out, "utf8");
	return { status: r.status, report: JSON.parse(text) as Report, text, stderr: r.stderr };
}

/** `run`, for a run that must end with exit code 0. */
function scrub(root: string, dir: string, ...args: string[]): { report: Report; text: string; stderr: string } {
	const { status, ...rest } = run(root, dir, ...args);
	assert.equal(status, 0, rest.stderr);
	return rest;
}

test("a dry run changes no file, and its report counts the leak", (t) => {
	const { root, dir, project } = sandbox(t);
	const leaky = session(join(project, "leaky.jsonl"), [header(), toolResult(`API_KEY=${generatedTestKey}\nok`), toolResult(`again ${generatedTestKey}`)], 120);
	const clean = session(join(project, "clean.jsonl"), [header(), toolResult("nothing to see")], 120);
	const before = { leaky: readFileSync(leaky, "utf8"), clean: readFileSync(clean, "utf8"), mtime: statSync(leaky).mtimeMs };

	const { report, text, stderr } = scrub(root, dir, "--skip-recent-min", "0");

	assert.equal(readFileSync(leaky, "utf8"), before.leaky, "the leaky file is byte for byte the same");
	assert.equal(readFileSync(clean, "utf8"), before.clean);
	assert.equal(statSync(leaky).mtimeMs, before.mtime);
	assert.deepEqual(readdirSync(project).sort(), ["clean.jsonl", "leaky.jsonl"], "no temp file is left behind");

	assert.equal(report.mode, "dry-run");
	assert.equal(report.filesScanned, 2);
	assert.equal(report.filesWithKeys, 1);
	assert.equal(report.linesChanged, 2);
	assert.deepEqual(report.skippedLive, []);
	assert.deepEqual(report.errors, []);
	assert.equal(report.keys.length, 1, "one distinct key, seen twice");
	const key = report.keys[0]!;
	assert.equal(key.tag, tagOf(generatedTestKey));
	assert.equal(key.family, PREFIX);
	assert.equal(key.length, generatedTestKey.length);
	assert.equal(key.occurrences, 2);
	assert.equal(key.sessions, 1);
	assert.equal(key.firstSeen, STAMP);
	assert.equal(key.lastSeen, STAMP);
	assert.equal(key.origin, CHANNEL);
	assert.deepEqual(key.channels, { [CHANNEL]: 2 });
	assert.deepEqual(key.sessionFiles, [join("/project", "leaky.jsonl")]);

	assert.ok(!text.includes(generatedTestKey), "the report never holds the key");
	assert.match(stderr, /^dry-run: 2 files, 1 with keys, 2 lines, 1 distinct keys, 0 live skipped, 0 errors$/m);
});

test("--write replaces a vendor-shaped key with [REDACTED-SECRET-<8 hex>] and keeps the mtime", (t) => {
	const { root, dir, project } = sandbox(t);
	// A line pi would not write itself: odd spacing, to show an untouched line is not re-serialized.
	const spaced = `{"type": "model_change",  "id": "c-1", "timestamp": "${STAMP}"}`;
	const lines = [header(), spaced, toolResult(`API_KEY=${generatedTestKey}\nand ${generatedTestKey} again`), toolResult("plain output")];
	const file = session(join(project, "leaky.jsonl"), lines, 1);
	const before = statSync(file);

	const { report, text } = scrub(root, dir, "--write", "--skip-recent-min", "0");

	const after = readFileSync(file, "utf8");
	assert.ok(!after.includes(generatedTestKey), "no key is left in the file");
	assert.deepEqual(after.match(TAG), [tagOf(generatedTestKey), tagOf(generatedTestKey)]);
	const out = after.split("\n");
	assert.equal(out.length, lines.length + 1, "same number of lines, trailing newline kept");
	for (const i of [0, 1, 3]) assert.equal(out[i], lines[i], `line ${i + 1} is byte for byte the same`);
	const expected = JSON.parse(lines[2]!);
	expected.message.content[0].text = `API_KEY=${tagOf(generatedTestKey)}\nand ${tagOf(generatedTestKey)} again`;
	assert.deepEqual(JSON.parse(out[2]!), expected, "only the key changed in the rewritten line");

	assert.equal(statSync(file).mtimeMs, before.mtimeMs, "mtime is kept");
	assert.deepEqual(readdirSync(project), ["leaky.jsonl"], "no temp file is left behind");

	assert.equal(report.mode, "write");
	assert.equal(report.filesWithKeys, 1);
	assert.equal(report.linesChanged, 1);
	assert.deepEqual(report.skippedLive, []);
	assert.deepEqual(report.errors, []);
	assert.deepEqual(report.keys.map((k) => [k.tag, k.occurrences]), [[tagOf(generatedTestKey), 1]]);
	assert.ok(!text.includes(generatedTestKey), "the report never holds the key");
});

for (const field of ["thinkingSignature", "signature"]) {
	test(`a key inside ${field} is left as it is`, (t) => {
		const { root, dir, project } = sandbox(t);
		const file = session(join(project, "signed.jsonl"), [header(), signedTurn(field, `sig:${generatedTestKey}:end`)], 120);
		const before = readFileSync(file, "utf8");
		const mtime = statSync(file).mtimeMs;

		const { report } = scrub(root, dir, "--write", "--skip-recent-min", "0");

		assert.equal(readFileSync(file, "utf8"), before, "the file is byte for byte the same");
		assert.equal(statSync(file).mtimeMs, mtime);
		assert.equal(report.filesScanned, 1);
		assert.equal(report.filesWithKeys, 0);
		assert.equal(report.linesChanged, 0);
		assert.deepEqual(report.keys, []);
		assert.deepEqual(report.errors, []);
	});
}

test("a file modified within --skip-recent-min is skipped", (t) => {
	const { root, dir, project } = sandbox(t);
	const recent = session(join(project, "recent.jsonl"), [header(), toolResult(`live ${generatedTestKey}`)], 30);
	const old = session(join(project, "old.jsonl"), [header(), toolResult(`old ${generatedTestKey}`)], 120);
	const before = readFileSync(recent, "utf8");
	const mtime = statSync(recent).mtimeMs;

	// 30 minutes old, inside a 60 minute window: skipped, but still counted.
	const { report, stderr } = scrub(root, dir, "--write", "--skip-recent-min", "60");

	assert.equal(readFileSync(recent, "utf8"), before, "the recent file is byte for byte the same");
	assert.equal(statSync(recent).mtimeMs, mtime);
	assert.deepEqual(readFileSync(old, "utf8").match(TAG), [tagOf(generatedTestKey)], "the old file beside it is rewritten");
	assert.deepEqual(report.skippedLive, [recent]);
	assert.equal(report.filesWithKeys, 2);
	assert.equal(report.keys.length, 1);
	assert.equal(report.keys[0]!.occurrences, 2);
	assert.deepEqual(report.errors, []);
	assert.match(stderr, /1 live skipped/);
});

test("the same key gets the same tag in every file", (t) => {
	const { root, dir, project } = sandbox(t);
	const other = join(dir, "other");
	mkdirSync(other);
	const a = session(join(project, "a.jsonl"), [header(), toolResult(`one ${generatedTestKey}`)], 120);
	const b = session(join(other, "b.jsonl"), [header(), toolResult(`two ${generatedTestKey}`)], 120);

	const { report, text } = scrub(root, dir, "--write", "--skip-recent-min", "0");

	for (const file of [a, b]) {
		const after = readFileSync(file, "utf8");
		assert.ok(!after.includes(generatedTestKey), "no key is left in the file");
		assert.deepEqual(after.match(TAG), [tagOf(generatedTestKey)]);
	}
	assert.equal(report.filesScanned, 2);
	assert.equal(report.filesWithKeys, 2);
	assert.equal(report.linesChanged, 2);
	assert.deepEqual(report.errors, []);
	assert.equal(report.keys.length, 1, "one key, listed once");
	const key = report.keys[0]!;
	assert.equal(key.tag, tagOf(generatedTestKey));
	assert.equal(key.occurrences, 2);
	assert.equal(key.sessions, 2);
	assert.deepEqual([...key.sessionFiles].sort(), [join("/other", "b.jsonl"), join("/project", "a.jsonl")]);
	assert.ok(!text.includes(generatedTestKey), "the report never holds the key");
});

test("a line that is not JSON is scrubbed as text, and the rest of the file with it", (t) => {
	const { root, dir, project } = sandbox(t);
	// A crash in the middle of an append: the line stops inside its text.
	const cut = toolResult(`tail\n${generatedTestKey}\nstill writing when the process died`).slice(0, -30);
	assert.ok(cut.includes(generatedTestKey), "the key is in the part that was written");
	assert.throws(() => JSON.parse(cut), "the cut line is not JSON");
	const lines = [header(), toolResult(`first ${generatedTestKey}`), cut, toolResult("plain output")];
	const file = session(join(project, "cut.jsonl"), lines, 120);
	const before = statSync(file);

	const { report, text, stderr } = scrub(root, dir, "--write", "--skip-recent-min", "0");

	const after = readFileSync(file, "utf8");
	assert.ok(!after.includes(generatedTestKey), "no key is left in the file");
	const out = after.split("\n");
	assert.equal(out.length, lines.length + 1, "same number of lines, trailing newline kept");
	for (const i of [0, 3]) assert.equal(out[i], lines[i], `line ${i + 1} is byte for byte the same`);
	const expected = JSON.parse(lines[1]!);
	expected.message.content[0].text = `first ${tagOf(generatedTestKey)}`;
	assert.deepEqual(JSON.parse(out[1]!), expected);
	assert.equal(out[2], cut.replace(generatedTestKey, tagOf(generatedTestKey)), "only the key changed in the cut line, which is still cut");

	assert.equal(statSync(file).mtimeMs, before.mtimeMs, "mtime is kept");
	assert.deepEqual(readdirSync(project), ["cut.jsonl"], "no temp file is left behind");

	assert.deepEqual(report.errors, []);
	assert.equal(report.filesWithKeys, 1);
	assert.equal(report.linesChanged, 2);
	assert.equal(report.keys.length, 1);
	const key = report.keys[0]!;
	assert.equal(key.tag, tagOf(generatedTestKey));
	assert.equal(key.occurrences, 2);
	assert.equal(key.firstSeen, STAMP, "the cut line still gives its timestamp");
	assert.deepEqual(key.channels, { [CHANNEL]: 1, "unparseable line": 1 });
	assert.ok(!text.includes(generatedTestKey), "the report never holds the key");
	assert.match(stderr, /^write: 1 files, 1 with keys, 2 lines, 1 distinct keys, 0 live skipped, 0 errors$/m);
});

test("a file that cannot be rewritten is left as it is, listed in errors, and makes the exit code 1", (t) => {
	const { root, dir, project } = sandbox(t);
	const blocked = session(join(project, "blocked.jsonl"), [header(), toolResult(`one ${generatedTestKey}`)], 120);
	const fine = session(join(project, "fine.jsonl"), [header(), toolResult(`two ${generatedTestKey}`)], 120);
	// The script writes the new text beside the file and renames it over. A folder in that place stops the write.
	mkdirSync(`${blocked}.pi-redact-tmp`);
	const before = readFileSync(blocked, "utf8");
	const mtime = statSync(blocked).mtimeMs;

	const { status, report, stderr } = run(root, dir, "--write", "--skip-recent-min", "0");

	assert.equal(status, 1, stderr);
	assert.equal(readFileSync(blocked, "utf8"), before, "the blocked file is byte for byte the same");
	assert.equal(statSync(blocked).mtimeMs, mtime);
	assert.deepEqual(readFileSync(fine, "utf8").match(TAG), [tagOf(generatedTestKey)], "the file beside it is rewritten");
	assert.deepEqual(readdirSync(project).sort(), ["blocked.jsonl", "blocked.jsonl.pi-redact-tmp", "fine.jsonl"]);
	assert.equal(report.errors.length, 1);
	assert.ok(report.errors[0]!.startsWith(`write failed, left as is: ${blocked}`), report.errors[0]);
	assert.equal(report.filesWithKeys, 2);
	assert.match(stderr, /1 errors$/m);
});

test("a line that is the JSON literal null is kept, and the file is still scrubbed", (t) => {
	const { root, dir, project } = sandbox(t);
	const lines = [header(), "null", toolResult(`after ${generatedTestKey}`), "42", "true"];
	const file = session(join(project, "null.jsonl"), lines, 120);
	const before = statSync(file);

	const { report, text, stderr } = scrub(root, dir, "--write", "--skip-recent-min", "0");

	const out = readFileSync(file, "utf8").split("\n");
	assert.equal(out.length, lines.length + 1, "same number of lines, trailing newline kept");
	for (const i of [0, 1, 3, 4]) assert.equal(out[i], lines[i], `line ${i + 1} is byte for byte the same`);
	const expected = JSON.parse(lines[2]!);
	expected.message.content[0].text = `after ${tagOf(generatedTestKey)}`;
	assert.deepEqual(JSON.parse(out[2]!), expected, "the line after the null is scrubbed");

	assert.equal(statSync(file).mtimeMs, before.mtimeMs, "mtime is kept");
	assert.deepEqual(readdirSync(project), ["null.jsonl"], "no temp file is left behind");
	assert.deepEqual(report.errors, []);
	assert.equal(report.filesWithKeys, 1);
	assert.equal(report.linesChanged, 1);
	assert.deepEqual(report.keys.map((k) => [k.tag, k.occurrences]), [[tagOf(generatedTestKey), 1]]);
	assert.ok(!text.includes(generatedTestKey), "the report never holds the key");
	assert.match(stderr, /^write: 1 files, 1 with keys, 1 lines, 1 distinct keys, 0 live skipped, 0 errors$/m);
});

test("a JSON line that is not an object is scrubbed as text: a string, an array, a block cut at the end of a string", (t) => {
	const { root, dir, project } = sandbox(t);
	// Spacing and escapes pi would not write: a line scrubbed as text keeps them, a line written again from its value would not.
	const string = `"pasted from https:\\/\\/host.invalid\\/x ${generatedTestKey}"`;
	const array = `[ "one",  {"timestamp": "${STAMP}", "note": "${generatedTestKey}"} ]`;
	// The block ends where its string ends, not where the line ends.
	const block = `[ ${JSON.stringify(`$ head -3 id_key\n${generatedCutBlock}`)},  1 ]`;
	for (const line of [string, array, block]) assert.doesNotThrow(() => JSON.parse(line), "the line is JSON");
	const lines = [header(), string, array, block, toolResult("plain output")];
	const file = session(join(project, "odd.jsonl"), lines, 120);

	const { report, text } = scrub(root, dir, "--write", "--skip-recent-min", "0");

	const key = tagOf(generatedTestKey);
	const cut = tagOf(generatedCutBlock);
	const out = readFileSync(file, "utf8").split("\n");
	assert.equal(out.length, lines.length + 1, "same number of lines, trailing newline kept");
	for (const i of [0, 4]) assert.equal(out[i], lines[i], `line ${i + 1} is byte for byte the same`);
	assert.equal(out[1], string.replace(generatedTestKey, key), "only the key changed in the string");
	assert.equal(out[2], array.replace(generatedTestKey, key), "only the key changed in the array");
	assert.equal(out[3], `[ ${JSON.stringify(`$ head -3 id_key\n${cut}`)},  1 ]`, "the whole block changed, and nothing else");
	for (const i of [1, 2, 3]) assert.doesNotThrow(() => JSON.parse(out[i]!), `line ${i + 1} is still JSON`);

	assert.deepEqual(report.errors, []);
	assert.equal(report.filesWithKeys, 1);
	assert.equal(report.linesChanged, 3);
	const byTag = new Map(report.keys.map((k) => [k.tag, k]));
	assert.deepEqual([...byTag.keys()].sort(), [key, cut].sort());
	assert.deepEqual(byTag.get(key)!.channels, { "line that is not an object": 2 });
	assert.equal(byTag.get(key)!.lastSeen, STAMP, "a timestamp in the line is still read");
	assert.deepEqual(byTag.get(cut)!.channels, { "line that is not an object": 1 });
	assert.equal(byTag.get(cut)!.family, "PRIVATE KEY");
	assert.ok(!text.includes(generatedTestKey) && !text.includes(BEGIN), "the report never holds a key");
});

test("a file that cannot be read is listed in errors and makes the exit code 1, and the other files are still scrubbed", (t) => {
	const { root, dir, project } = sandbox(t);
	// Two failures that do not depend on who runs the test (root reads a file
	// of mode 000): a link to nothing fails at stat, a link to a folder at read.
	const gone = join(project, "gone.jsonl");
	symlinkSync(join(root, "nothing-here.jsonl"), gone);
	const folder = join(project, "folder.jsonl");
	mkdirSync(join(root, "a-folder"));
	symlinkSync(join(root, "a-folder"), folder);
	// Names that sort before and after the two, so the order of the scan does not matter.
	const first = session(join(project, "a-first.jsonl"), [header(), toolResult(`one ${generatedTestKey}`)], 120);
	const last = session(join(project, "z-last.jsonl"), [header(), toolResult(`two ${generatedTestKey}`)], 120);

	const { status, report, text, stderr } = run(root, dir, "--write", "--skip-recent-min", "0");

	assert.equal(status, 1, stderr);
	for (const file of [first, last]) assert.deepEqual(readFileSync(file, "utf8").match(TAG), [tagOf(generatedTestKey)], "the readable file is rewritten");
	assert.deepEqual(readdirSync(project).sort(), ["a-first.jsonl", "folder.jsonl", "gone.jsonl", "z-last.jsonl"], "nothing is added or removed");
	assert.deepEqual([...report.errors].sort(), [`read failed, skipped: ${folder}: EISDIR`, `read failed, skipped: ${gone}: ENOENT`]);
	assert.equal(report.filesScanned, 2, "only a file that was read counts as scanned");
	assert.equal(report.filesWithKeys, 2);
	assert.equal(report.linesChanged, 2);
	assert.deepEqual(report.keys.map((k) => [k.tag, k.occurrences, k.sessions]), [[tagOf(generatedTestKey), 2, 2]]);
	assert.ok(!text.includes(generatedTestKey), "the report never holds the key");
	assert.match(stderr, /^write: 2 files, 2 with keys, 2 lines, 1 distinct keys, 0 live skipped, 2 errors$/m);
});

test("--write keeps atime and mtime to the nanosecond", async (t) => {
	const { root, dir, project } = sandbox(t);
	const file = join(project, "leaky.jsonl");
	const text = `${[header(), toolResult(`API_KEY=${generatedTestKey}`)].join("\n")}\n`;
	// The time of a real write, not one set by hand: it has a part below the
	// millisecond, and all nine digits, which a Date or a number of seconds
	// cannot hold. Written twice, so atime and mtime are not the same either.
	const write = async (): Promise<BigIntStats> => {
		writeFileSync(file, "");
		await sleep(5);
		writeFileSync(file, text);
		return statSync(file, { bigint: true });
	};
	let before = await write();
	for (let i = 0; i < 20 && before.mtimeNs % 1_000_000n === 0n; i++) before = await write();
	if (before.mtimeNs % 1_000_000n === 0n) return t.skip("this filesystem keeps no time below the millisecond");

	const { report } = scrub(root, dir, "--write", "--skip-recent-min", "0");

	const after = statSync(file, { bigint: true });
	assert.equal(after.mtimeNs, before.mtimeNs, "mtime is kept to the nanosecond");
	assert.equal(after.atimeNs, before.atimeNs, "atime is kept to the nanosecond");
	assert.deepEqual(readFileSync(file, "utf8").match(TAG), [tagOf(generatedTestKey)], "the file was rewritten");
	assert.deepEqual(report.errors, []);
});

test("a private key block cut before its END line is rewritten: alone in a file, beside another key, in a cut line", (t) => {
	const { root, dir, project } = sandbox(t);
	const shown = `$ head -3 id_key\n${generatedCutBlock}`;
	const alone = session(join(project, "alone.jsonl"), [header(), toolResult(shown)], 120);
	const beside = session(join(project, "beside.jsonl"), [header(), toolResult(shown), toolResult(`and ${generatedTestKey}`)], 120);
	// The line stops right after its text, so the block ends where the line ends.
	const cutLine = toolResult(shown).slice(0, -'"}]}}'.length);
	assert.throws(() => JSON.parse(cutLine), "the cut line is not JSON");
	const cut = session(join(project, "cut.jsonl"), [header(), cutLine], 120);

	const { report, text } = scrub(root, dir, "--write", "--skip-recent-min", "0");

	const tag = tagOf(generatedCutBlock);
	const whole = JSON.parse(toolResult(shown));
	whole.message.content[0].text = `$ head -3 id_key\n${tag}`;
	for (const file of [alone, beside]) {
		const out = readFileSync(file, "utf8").split("\n");
		assert.equal(out[0], header());
		assert.deepEqual(JSON.parse(out[1]!), whole, "only the block changed");
	}
	assert.deepEqual(readFileSync(beside, "utf8").match(TAG), [tag, tagOf(generatedTestKey)]);
	assert.equal(readFileSync(cut, "utf8"), `${header()}\n${cutLine.slice(0, cutLine.indexOf(BEGIN))}${tag}\n`, "the same tag in the cut line");
	for (const file of [alone, beside, cut]) assert.ok(!readFileSync(file, "utf8").includes(BEGIN), "no block is left in the file");

	assert.equal(report.filesScanned, 3);
	assert.equal(report.filesWithKeys, 3);
	assert.equal(report.linesChanged, 4);
	assert.deepEqual(report.errors, []);
	const block = report.keys.find((k) => k.tag === tag)!;
	assert.equal(block.family, "PRIVATE KEY");
	assert.equal(block.occurrences, 3);
	assert.equal(block.sessions, 3);
	assert.ok(!text.includes(BEGIN), "the report never holds the block");
});

// pi-redact#20: keys that stand alone, with no key name before them. Built
// here from random bytes and digits, in the shape of the real thing.
test("--write rewrites keys with no key name before them: Slack session tokens, an AWS session token, a 1Password Secret Key", (t) => {
	const { root, dir, project } = sandbox(t);
	const digits = (n: number): string => Array.from(randomBytes(n), (b) => b % 10).join("");
	const upper = (n: number): string => Array.from(randomBytes(n), (b) => "ABCDEFGHJKLMNPQRSTVWXYZ23456789"[b % 31]).join("");
	const keys: [family: string, value: string][] = [
		["xox", `${"xox"}c-${digits(12)}-${digits(13)}-${digits(13)}-${randomBytes(32).toString("hex")}`],
		["xoxd-", `${"xox"}d-${encodeURIComponent(randomBytes(94).toString("base64"))}`],
		["F[wQ]oGZXIvYXdz|IQoJb3JpZ2luX2Vj", Buffer.concat([Buffer.from([0x17, 0x0a, 0x06]), Buffer.from("er/aws"), Buffer.from([0x10]), randomBytes(200)]).toString("base64")],
		["A3-", ["A3", upper(6), upper(6), upper(5), upper(5), upper(5), upper(5)].join("-")],
	];
	const shown = (value: string): string => `I copied ${value} from the browser`;
	const lines = [header(), ...keys.map(([, value]) => toolResult(shown(value)))];
	const file = session(join(project, "bare.jsonl"), lines, 120);

	const { report, text } = scrub(root, dir, "--write", "--skip-recent-min", "0");

	const out = readFileSync(file, "utf8").split("\n");
	assert.equal(out[0], header());
	keys.forEach(([, value], i) => {
		const expected = JSON.parse(toolResult(shown(tagOf(value))));
		assert.deepEqual(JSON.parse(out[i + 1]!), expected, "only the key changed, and all of it");
	});
	assert.equal(report.linesChanged, keys.length);
	assert.deepEqual(report.errors, []);
	assert.deepEqual(report.keys.map((k) => [k.tag, k.family, k.length]).sort(), keys.map(([family, value]) => [tagOf(value), family, value.length]).sort());
	for (const [, value] of keys) assert.ok(!text.includes(value), "the report never holds the key");
});
