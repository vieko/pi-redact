/**
 * scrub-sessions: rewrite vendor-shaped keys out of saved pi sessions, and
 * report how many leaked, how often, and how they got in.
 *
 *   node scripts/scrub-sessions.ts [--write] [--dir ~/.pi/agent/sessions]
 *                                  [--report out.json] [--skip-recent-min 15]
 *
 * Dry run by default. Only high-confidence matches (vendor shapes and private
 * key blocks) are rewritten; entropy guesses are not, because old history
 * cannot be restored and a false positive would corrupt it for good. Each key
 * becomes `[REDACTED-SECRET-<sha256/8>]`, the same tag for the same key in
 * every file, so the report can track one key across sessions without
 * holding the value. Signature fields are never touched.
 *
 * Files that are open in a process or modified in the last N minutes are
 * skipped: pi appends to the live session file. Rewritten files keep their
 * atime and mtime, so /resume ordering and session-audit windows do not move.
 *
 * A line that is not JSON (a crash in the middle of an append cuts one) is
 * scrubbed as text, and so is a line that is JSON but not an object (`null`,
 * a number, a string, an array). A file that could not be read, or that holds
 * a key and could not be rewritten, is listed in `errors` and makes the exit
 * code 1; the run goes on with the other files.
 */

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, renameSync, rmSync, statSync, utimesSync, writeFileSync, type BigIntStats } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { findVendorKeys } from "../src/detect.ts";

const args = process.argv.slice(2);
const flag = (name: string): string | undefined => {
	const i = args.indexOf(name);
	return i >= 0 ? args[i + 1] : undefined;
};
const WRITE = args.includes("--write");
const DIR = flag("--dir") ?? join(homedir(), ".pi", "agent", "sessions");
const REPORT = flag("--report");
const RECENT_MS = Number(flag("--skip-recent-min") ?? 15) * 60_000;

/** Fields whose value is signed or opaque; editing them breaks a resume. */
const SKIP_KEYS = new Set(["thinkingSignature", "signature", "textSignature", "encrypted_content", "id", "parentId"]);

/** A match that reads like a docs example or a test fixture, not a key. */
const FAKE = /(.)\1{5}|abcdef|123456|xxxx|example|sandbox|dummy|fake|test|0000/i;

type Occurrence = { file: string; ts: string; channel: string };
type KeyStats = { family: string; likelyFake: boolean; length: number; occurrences: Occurrence[] };

const keys = new Map<string, KeyStats>();
const errors: string[] = [];
/** Files that could not be read, or that hold a key and could not be rewritten; any of them makes the exit code 1. */
let filesFailed = 0;
let filesScanned = 0;
let filesChanged = 0;
let linesChanged = 0;
const skipped: string[] = [];

const tagFor = (value: string): string => `[REDACTED-SECRET-${createHash("sha256").update(value).digest("hex").slice(0, 8)}]`;

function openFiles(): Set<string> {
	try {
		const out = execFileSync("lsof", ["-Fn", "-c", "node", "-c", "pi", "-c", "bun"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
		return new Set(out.split("\n").filter((l) => l.startsWith("n") && l.endsWith(".jsonl")).map((l) => l.slice(1)));
	} catch {
		return new Set();
	}
}

function channelOf(entry: any, path: string[]): string {
	const m = entry.message;
	const parts = [entry.type];
	if (m?.role) parts.push(m.role);
	if (m?.role === "toolResult" && m.toolName) parts.push(m.toolName);
	if (m?.role === "custom" || entry.type === "custom_message") parts.push(m?.customType ?? entry.customType ?? "");
	const field = path.filter((p) => !/^\d+$/.test(p)).slice(-2).join(".");
	return `${parts.filter(Boolean).join("/")} :: ${field}`;
}

function scrubValue(value: unknown, path: string[], onHit: (v: string, family: string, path: string[]) => void): unknown {
	if (typeof value === "string") {
		const hits = findVendorKeys(value);
		if (hits.length === 0) return value;
		let out = value;
		for (const { value: v, family } of hits.sort((a, b) => b.value.length - a.value.length)) {
			if (!out.includes(v)) continue;
			onHit(v, family, path);
			out = out.split(v).join(tagFor(v));
		}
		return out;
	}
	if (Array.isArray(value)) {
		let changed = false;
		const out = value.map((v, i) => {
			const r = scrubValue(v, [...path, String(i)], onHit);
			if (r !== v) changed = true;
			return r;
		});
		return changed ? out : value;
	}
	if (value && typeof value === "object") {
		let changed = false;
		const out: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(value)) {
			const r = SKIP_KEYS.has(k) ? v : scrubValue(v, [...path, k], onHit);
			if (r !== v) changed = true;
			out[k] = r;
		}
		return changed ? out : value;
	}
	return value;
}

/** One JSON string escape, as it stands in the raw text of a line. */
const ESCAPE = /\\(?:u[0-9a-fA-F]{4}|["\\/bfnrt])/g;

/**
 * A line that is not JSON, read the way its strings would decode: each escape
 * becomes its character, the rest stays. `at[i]` is where character `i` of
 * `text` starts in `line`, so a match in `text` maps back to a span of `line`.
 */
function decodeEscapes(line: string): { text: string; at: Uint32Array } {
	const at = new Uint32Array(line.length + 1);
	const parts: string[] = [];
	let from = 0;
	let n = 0;
	const plain = (to: number): void => {
		parts.push(line.slice(from, to));
		while (from < to) at[n++] = from++;
	};
	for (const m of line.matchAll(ESCAPE)) {
		plain(m.index);
		at[n++] = from;
		parts.push(JSON.parse(`"${m[0]}"`) as string);
		from += m[0].length;
	}
	plain(line.length);
	at[n] = line.length;
	return { text: parts.join(""), at };
}

/** Every string value inside a parsed line. */
function stringsIn(value: unknown): string[] {
	if (typeof value === "string") return [value];
	if (Array.isArray(value)) return value.flatMap(stringsIn);
	if (value && typeof value === "object") return Object.values(value).flatMap(stringsIn);
	return [];
}

/**
 * Scrubs a line that is not a session entry: not JSON, or JSON that is not
 * an object. There are no fields to walk, so the whole line is one text and
 * every key in it is replaced, in a signed field too: pi cannot read the line
 * back anyway. Keys are looked for in the decoded text, where a private key
 * block has its real newlines and so gets the tag it has in an entry, and are
 * replaced in the raw line. `known` adds keys found some other way: when the
 * line is JSON, the keys of each of its strings, since a block cut before its
 * END line is only whole where its string ends, not where the line goes on.
 */
function scrubText(line: string, known: ReturnType<typeof findVendorKeys>, onHit: (v: string, family: string) => void): string {
	const { text, at } = decodeEscapes(line);
	const spans: { start: number; end: number; tag: string }[] = [];
	const seen = new Set<string>();
	for (const { value: v, family } of [...findVendorKeys(text), ...known].sort((a, b) => b.value.length - a.value.length)) {
		if (seen.has(v)) continue;
		seen.add(v);
		let hit = false;
		for (let i = text.indexOf(v); i >= 0; i = text.indexOf(v, i + v.length)) {
			const start = at[i]!;
			const end = at[i + v.length]!;
			if (spans.some((s) => start < s.end && s.start < end)) continue;
			spans.push({ start, end, tag: tagFor(v) });
			hit = true;
		}
		if (hit) onHit(v, family);
	}
	let out = line;
	for (const s of spans.sort((a, b) => b.start - a.start)) out = out.slice(0, s.start) + s.tag + out.slice(s.end);
	return out;
}

function parses(line: string): boolean {
	try {
		JSON.parse(line);
		return true;
	} catch {
		return false;
	}
}

/**
 * Gives `path` the atime and mtime of `st`, to the nanosecond where the
 * platform can. Node takes a time in seconds as a double, which for a date
 * of today moves in steps of 238 ns, so that alone is only the nearest it
 * can hold. `touch -d` takes all nine digits; when it is missing or does not
 * get there, the nearest double stays.
 */
function keepTimes(path: string, st: BigIntStats): void {
	const seconds = (ns: bigint): number => Number(ns / 1_000_000_000n) + Number(ns % 1_000_000_000n) / 1e9;
	const stamp = (ns: bigint): string =>
		new Date(Number(ns / 1_000_000n)).toISOString().replace(/\.\d+Z$/, `.${String(ns % 1_000_000_000n).padStart(9, "0")}Z`);
	const nearest = (): void => utimesSync(path, seconds(st.atimeNs), seconds(st.mtimeNs));
	const exact = (): boolean => {
		const now = statSync(path, { bigint: true });
		return now.atimeNs === st.atimeNs && now.mtimeNs === st.mtimeNs;
	};
	nearest();
	if (exact()) return;
	try {
		execFileSync("touch", ["-c", "-a", "-d", stamp(st.atimeNs), "--", path], { stdio: "ignore" });
		execFileSync("touch", ["-c", "-m", "-d", stamp(st.mtimeNs), "--", path], { stdio: "ignore" });
	} catch {
		// No touch here, or one that does not read this date.
	}
	if (!exact()) nearest();
}

function sessionFiles(dir: string): string[] {
	const out: string[] = [];
	for (const e of readdirSync(dir, { withFileTypes: true })) {
		const p = join(dir, e.name);
		if (e.isDirectory()) out.push(...sessionFiles(p));
		else if (e.name.endsWith(".jsonl")) out.push(p);
	}
	return out;
}

const open = openFiles();
const now = Date.now();
for (const file of sessionFiles(DIR)) {
	let st: BigIntStats;
	let raw: string;
	try {
		st = statSync(file, { bigint: true });
		raw = readFileSync(file, "utf8");
	} catch (e) {
		errors.push(`read failed, skipped: ${file}: ${(e as NodeJS.ErrnoException).code ?? String(e)}`);
		filesFailed++;
		continue;
	}
	filesScanned++;
	// Cheap gate: most files hold no vendor key at all. In the raw text a
	// newline is a `\n` escape, and a private key block cut before its END line
	// is only known by its real newlines, so its marker passes the gate too and
	// the lines below, which look at decoded text, decide.
	if (findVendorKeys(raw).length === 0 && !raw.includes("PRIVATE KEY")) continue;
	const lines = raw.split("\n");
	let fileChanged = false;
	/** Lines that are not JSON, by index. */
	const unparsed = new Set<number>();
	const note = (v: string, family: string, ts: string, channel: string): void => {
		const id = tagFor(v);
		const k = keys.get(id) ?? { family, likelyFake: FAKE.test(v), length: v.length, occurrences: [] };
		k.occurrences.push({ file, ts, channel });
		keys.set(id, k);
	};
	const outLines = lines.map((line, i) => {
		if (!line.trim()) return line;
		let entry: any;
		let isJson = true;
		try {
			entry = JSON.parse(line);
		} catch {
			isJson = false;
			unparsed.add(i);
		}
		// Only an object is a session entry. Anything else has no fields to
		// walk: it is scrubbed as text and stays as it is otherwise.
		if (!isJson || entry === null || typeof entry !== "object" || Array.isArray(entry)) {
			const ts = /"timestamp":\s*"([^"\\]+)"/.exec(line)?.[1] ?? "";
			const known = isJson ? stringsIn(entry).flatMap(findVendorKeys) : [];
			const channel = isJson ? "line that is not an object" : "unparseable line";
			const scrubbed = scrubText(line, known, (v, family) => note(v, family, ts, channel));
			if (scrubbed === line) return line;
			fileChanged = true;
			linesChanged++;
			return scrubbed;
		}
		const ts = entry.timestamp ?? entry.message?.timestamp ?? "";
		const scrubbed = scrubValue(entry, [], (v, family, path) => {
			note(v, family, typeof ts === "number" ? new Date(ts).toISOString() : String(ts), channelOf(entry, path));
		});
		if (scrubbed === entry) return line;
		fileChanged = true;
		linesChanged++;
		return JSON.stringify(scrubbed);
	});
	if (!fileChanged) continue;
	filesChanged++;
	const live = open.has(file) || now - Number(st.mtimeMs) < RECENT_MS;
	if (live) {
		skipped.push(file);
		continue;
	}
	if (!WRITE) continue;
	const next = outLines.join("\n");
	// Verify before swapping: same line count, a line that parsed still
	// parses, and a line that did not still does not.
	const check = next.split("\n");
	if (check.length !== lines.length || check.some((l, i) => l.trim() !== "" && parses(l) === unparsed.has(i))) {
		errors.push(`verify failed, left as is: ${file}`);
		filesFailed++;
		continue;
	}
	const tmp = `${file}.pi-redact-tmp`;
	let left: ReturnType<typeof findVendorKeys>;
	try {
		writeFileSync(tmp, next, { mode: Number(st.mode) });
		left = findVendorKeys(readFileSync(tmp, "utf8"));
		// The times go on before the swap, so the file never shows a new mtime.
		keepTimes(tmp, st);
		renameSync(tmp, file);
	} catch (e) {
		try {
			rmSync(tmp, { force: true });
		} catch {
			// Nothing of ours to remove.
		}
		errors.push(`write failed, left as is: ${file}: ${(e as NodeJS.ErrnoException).code ?? String(e)}`);
		filesFailed++;
		continue;
	}
	if (left.length > 0) errors.push(`${left.length} match(es) remain in signed fields or ids: ${file}`);
}

// ------------------------------------------------------------------ report

const report = {
	generatedAt: new Date().toISOString(),
	mode: WRITE ? "write" : "dry-run",
	dir: DIR,
	filesScanned,
	filesWithKeys: filesChanged,
	linesChanged,
	skippedLive: skipped,
	errors,
	keys: [...keys].map(([tag, k]) => {
		const files = new Set(k.occurrences.map((o) => o.file));
		const times = k.occurrences.map((o) => o.ts).filter(Boolean).sort();
		const channels: Record<string, number> = {};
		for (const o of k.occurrences) channels[o.channel] = (channels[o.channel] ?? 0) + 1;
		const first = [...k.occurrences].sort((a, b) => a.ts.localeCompare(b.ts))[0];
		return {
			tag,
			family: k.family,
			likelyFake: k.likelyFake,
			length: k.length,
			occurrences: k.occurrences.length,
			sessions: files.size,
			firstSeen: times[0] ?? null,
			lastSeen: times.at(-1) ?? null,
			origin: first?.channel ?? null,
			channels,
			sessionFiles: [...files].map((f) => f.replace(DIR, "")),
		};
	}),
};

const json = JSON.stringify(report, null, 2);
if (REPORT) writeFileSync(REPORT, json);
else console.log(json);
console.error(
	`${report.mode}: ${filesScanned} files, ${filesChanged} with keys, ${linesChanged} lines, ${keys.size} distinct keys, ${skipped.length} live skipped, ${errors.length} errors`,
);
if (filesFailed > 0) process.exitCode = 1;
