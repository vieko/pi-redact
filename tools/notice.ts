/**
 * notice: one file per change for the NOTICE list of local changes.
 *
 *   node tools/notice.ts check   # validate notice.d/*.md and NOTICE
 *   node tools/notice.ts fold    # append notice.d/*.md to NOTICE, delete them
 *   node tools/notice.ts empty   # fail if notice.d/*.md has entries (release)
 *
 * Each PR adds `notice.d/<branch>.md` with its NOTICE line(s) instead of a
 * line at the end of NOTICE, so parallel PRs never conflict there. A release
 * folds the entries into NOTICE in its `chore: vX.Y.Z` commit, so the
 * published NOTICE is complete. Entries fold in the order git first added
 * them, then by name.
 */
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const LIST_HEAD = 'Local changes in src/detect.ts are marked with "pi-redact:" comments:';
const MARKER = /^[<=>|]{7}/m;

export interface Entry {
	name: string;
	text: string;
}

export function readEntries(root = ROOT): Entry[] {
	const dir = join(root, "notice.d");
	let names: string[];
	try {
		names = readdirSync(dir).filter((n) => n.endsWith(".md"));
	} catch {
		return [];
	}
	const added = (n: string): number => {
		try {
			const out = execFileSync("git", ["log", "--diff-filter=A", "--format=%ct", "--", join("notice.d", n)], {
				cwd: root,
				encoding: "utf8",
				stdio: ["ignore", "pipe", "ignore"],
			}).trim();
			const last = out.split("\n").pop();
			return last ? Number(last) : Number.POSITIVE_INFINITY;
		} catch {
			return Number.POSITIVE_INFINITY;
		}
	};
	return names
		.map((name) => ({ name, text: readFileSync(join(dir, name), "utf8"), at: added(name) }))
		.sort((a, b) => a.at - b.at || a.name.localeCompare(b.name))
		.map(({ name, text }) => ({ name, text }));
}

/** Problems with one entry; an empty list means it folds cleanly. */
export function entryProblems(e: Entry): string[] {
	const p: string[] = [];
	const lines = e.text.replace(/\n+$/, "").split("\n");
	if (MARKER.test(e.text)) p.push(`${e.name}: conflict marker`);
	if (!lines[0]?.startsWith("- ")) p.push(`${e.name}: must start with "- "`);
	for (const [i, l] of lines.entries()) {
		if (i > 0 && !l.startsWith("- ") && !l.startsWith("  ")) p.push(`${e.name}:${i + 1}: a line is "- " or two blanks`);
		if (l.trim() === "") p.push(`${e.name}:${i + 1}: blank line`);
	}
	return p;
}

export function noticeProblems(notice: string): string[] {
	const p: string[] = [];
	if (MARKER.test(notice)) p.push("NOTICE: conflict marker");
	if (!notice.includes(LIST_HEAD)) p.push("NOTICE: list head not found");
	return p;
}

/** NOTICE with the entries appended to the end of the src/detect.ts list. */
export function fold(notice: string, entries: Entry[]): string {
	const lines = notice.split("\n");
	const head = lines.indexOf(LIST_HEAD);
	if (head < 0) throw new Error("NOTICE: list head not found");
	let end = head + 1;
	while (end < lines.length && lines[end] !== "") end++;
	const add = entries.flatMap((e) => e.text.replace(/\n+$/, "").split("\n"));
	lines.splice(end, 0, ...add);
	return lines.join("\n");
}

function main(cmd: string | undefined): number {
	const path = join(ROOT, "NOTICE");
	const notice = readFileSync(path, "utf8");
	const entries = readEntries();
	const problems = [...noticeProblems(notice), ...entries.flatMap(entryProblems)];
	if (cmd === "check" || cmd === "fold") {
		if (problems.length) {
			for (const p of problems) console.error(p);
			return 1;
		}
		if (cmd === "check") {
			console.log(`ok: ${entries.length} entr${entries.length === 1 ? "y" : "ies"} in notice.d`);
			return 0;
		}
		writeFileSync(path, fold(notice, entries));
		for (const e of entries) rmSync(join(ROOT, "notice.d", e.name));
		console.log(`folded ${entries.length} into NOTICE`);
		return 0;
	}
	if (cmd === "empty") {
		if (entries.length) {
			console.error(`notice.d has ${entries.length} entries not in NOTICE; run: node tools/notice.ts fold`);
			return 1;
		}
		return 0;
	}
	console.error("usage: node tools/notice.ts check|fold|empty");
	return 2;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) process.exit(main(process.argv[2]));
