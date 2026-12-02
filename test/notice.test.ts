// NOTICE entries live one per change in notice.d/ so parallel PRs never
// conflict; this pins the entry format and the fold into NOTICE.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { entryProblems, fold, noticeProblems, readEntries, ROOT } from "../tools/notice.ts";

const HEAD = 'Local changes in src/detect.ts are marked with "pi-redact:" comments:';
const NOTICE = `intro\n\n${HEAD}\n- one\n  more\n- two\n\nIn test/detect.vendor.mts:\n- t\n`;

test("NOTICE and every notice.d entry are valid", () => {
	const notice = readFileSync(join(ROOT, "NOTICE"), "utf8");
	assert.deepEqual([...noticeProblems(notice), ...readEntries().flatMap(entryProblems)], []);
});

test("fold appends entries to the end of the src/detect.ts list, in order", () => {
	const out = fold(NOTICE, [
		{ name: "a.md", text: "- three\n  wrapped\n" },
		{ name: "b.md", text: "- four\n" },
	]);
	assert.equal(out, `intro\n\n${HEAD}\n- one\n  more\n- two\n- three\n  wrapped\n- four\n\nIn test/detect.vendor.mts:\n- t\n`);
	assert.equal(fold(NOTICE, []), NOTICE);
});

test("an entry must be bullets with two-blank continuations", () => {
	assert.deepEqual(entryProblems({ name: "ok.md", text: "- a\n  b\n- c\n" }), []);
	assert.ok(entryProblems({ name: "x.md", text: "a\n" }).length);
	assert.ok(entryProblems({ name: "x.md", text: "- a\n\n- b\n" }).length);
	assert.ok(entryProblems({ name: "x.md", text: "- a\nb\n" }).length);
	assert.ok(entryProblems({ name: "x.md", text: "- a\n||||||| base\n" }).length);
});

test("NOTICE with a conflict marker or without the list head fails", () => {
	assert.ok(noticeProblems(`${NOTICE}<<<<<<< HEAD\n`).length);
	assert.ok(noticeProblems("no list\n").length);
	assert.throws(() => fold("no list\n", []));
});
