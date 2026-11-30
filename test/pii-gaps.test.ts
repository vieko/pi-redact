// pi-redact#20 (PII slice, `pii: true` only): compressed IPv6 addresses are
// hidden, and an address is an example only when its local part is a bare
// example word or its domain is an example domain. Every value is built here
// from fixed parts: the IPv6 groups are repeated characters, the mail
// addresses are joined pieces on made-up domains.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { restore, scrubPii } from "../src/detect.ts";

const cfg = buildConfig({ pii: true });
const withPrivate = buildConfig({ pii: true, redactPrivateIps: true });
const IP_TAG = /\[REDACTED-IP-[0-9a-f]{8}\]/g;
const EMAIL_TAG = /\[REDACTED-EMAIL-[0-9a-f]{8}\]/g;

// One IPv6 group: a character repeated, `g("a")` is `aaaa`.
const g = (c: string, n = 4): string => c.repeat(n);
const v6 = (head: string[], tail: string[]): string => `${head.join(":")}::${tail.join(":")}`;
const DOC = ["2001", "db8"]; // the documentation prefix, 2001:db8::/32

// The three shapes of the issue, and the other places a `::` can sit.
const PUBLIC_V6: [string, string][] = [
	["three groups, one group", v6([`2${g("6", 3)}`, g("4"), g("4")], [g("1")])],
	["three groups, three groups", v6([...DOC, g("8")], [g("a"), g("3", 3), g("7")])],
	["two groups, one short group", v6(DOC, ["1"])],
	["`::` at the end", v6([...DOC, g("c")], [])],
	["`::` at the start", v6([], [g("f"), `c${g("0", 3)}`, g("2", 3)])],
	["one group, then `::`", v6([`2${g("6", 3)}`], [])],
	["seven groups", v6([...DOC, g("1"), g("2"), g("3"), g("4")], [g("5")])],
	["upper case", v6(["2001", "DB8", g("A")], [g("B"), g("9")])],
];

test("a compressed IPv6 address is hidden and comes back", () => {
	for (const [label, ip] of PUBLIC_V6) {
		const text = `origin ${ip} hit the worker`;
		const out = scrubPii(text, cfg);
		assert.ok(!out.includes(ip), `${label}: ${ip} was left visible`);
		assert.equal(out.match(IP_TAG)?.length, 1, `${label}: expected one IP placeholder in ${out}`);
		assert.equal(out.replace(IP_TAG, ""), "origin  hit the worker", `${label}: a piece was left around the placeholder`);
		assert.equal(restore(out), text, label);
	}
});

test("a compressed IPv6 address is hidden inside a URL, a CIDR block and a sentence", () => {
	const ip = v6([...DOC, g("8")], [g("a"), g("7")]);
	for (const text of [`curl http://[${ip}]:8080/health`, `route ${ip}/64 via eth0`, `The peer was ${ip}.`, `addr=${ip},port=443`]) {
		const out = scrubPii(text, cfg);
		assert.ok(!out.includes(ip), `left visible in: ${text}`);
		assert.equal(out.match(IP_TAG)?.length, 1, out);
		assert.equal(restore(out), text);
	}
});

test("a private compressed IPv6 address follows redactPrivateIps", () => {
	const linkLocal = v6(["fe80"], ["1"]);
	const linkLocalLong = v6(["fe80"], [g("a"), g("b"), g("c"), g("1")]);
	const uniqueLocal = v6([`fd${g("0", 2)}`, g("1")], [g("2")]);
	const loopback = v6([], ["1"]);
	for (const ip of [linkLocal, linkLocalLong, uniqueLocal, loopback]) {
		const text = `listening on [${ip}]:5173`;
		assert.equal(scrubPii(text, cfg), text, `${ip} is private and was hidden`);
		const out = scrubPii(text, withPrivate);
		assert.ok(!out.includes(ip), `${ip} was left visible with redactPrivateIps`);
		assert.equal(restore(out), text);
	}
});

test("an allowed compressed IPv6 address is kept", () => {
	const ip = v6([...DOC, g("8")], [g("5")]);
	const text = `resolver ${ip} answered`;
	assert.equal(scrubPii(text, buildConfig({ pii: true, allow: ip })), text);
	assert.notEqual(scrubPii(text, cfg), text);
});

test("text with colons that is not an address is kept", () => {
	const kept = [
		"build started at 12:30:45 and ended at 12:31:02",
		"std::vector<int> v; std::map<std::string, int> m;",
		"use a::b::c; let x = f64::from(3); let y = u8::MAX;",
		"class Ace::Bad < Dead::Beef; end",
		"a::before { content: '' } li::after { color: red }",
		"evens = items[::2]; odds = items[1::2]; rest = items[10::]",
		"let xs = 1::[] in 1::2::xs",
		"SELECT 1::int, total::numeric, '2024'::date FROM t",
		"parse :: String -> Int",
		"expr ::= term | expr '+' term",
		"dead::beef and face::cafe are words, not hosts",
	];
	for (const text of kept) {
		assert.equal(scrubPii(text, cfg), text);
		assert.equal(scrubPii(text, withPrivate), text);
	}
});

test("a compressed form with too many groups is not an address", () => {
	const eight = [g("1"), g("2"), g("3"), g("4"), g("5"), g("6"), g("7"), g("8")];
	for (const text of [`${eight.join(":")}::`, `${g("9")}::${eight.join(":")}`]) {
		assert.equal(scrubPii(`id ${text} end`, cfg), `id ${text} end`);
	}
});

const DOMAIN = ["northwind", "labs"].join("-") + ".io";
const at = (local: string, domain = DOMAIN): string => `${local}@${domain}`;

test("an address that only starts with an example word is hidden", () => {
	const real = [
		at(["john", "whitfield"].join(".")),
		at(["alice", "moreno"].join(".")),
		at("bob" + "by"),
		at(["jane", "doe"].join("_")),
		at("admin" + "-ops"),
		at("user" + "4821"),
		at("you" + "ssef"),
		at(["test", "pilot"].join(".")),
		at("bob+billing"),
	];
	for (const address of real) {
		const text = `invoice sent to ${address} on Monday`;
		const out = scrubPii(text, cfg);
		assert.ok(!out.includes(address), `${address} was left visible`);
		assert.equal(out.match(EMAIL_TAG)?.length, 1, out);
		assert.equal(restore(out), text);
	}
});

test("both addresses on one line are hidden", () => {
	const first = at(["john", "whitfield"].join("."));
	const second = at(["dana", "whitfield"].join("."));
	const text = `cc: ${first}, ${second}`;
	const out = scrubPii(text, cfg);
	assert.ok(!out.includes(first) && !out.includes(second), out);
	assert.equal(out.match(EMAIL_TAG)?.length, 2, out);
	assert.equal(restore(out), text);
});

test("an address at mail.com or email.com is hidden", () => {
	for (const domain of ["mail.com", "email.com"]) {
		const address = at(["dana", "whitfield"].join("."), domain);
		const text = `reply to ${address}`;
		const out = scrubPii(text, cfg);
		assert.ok(!out.includes(address), `${address} was left visible`);
		assert.equal(restore(out), text);
	}
});

test("a bare example word is still an example address", () => {
	for (const word of ["john", "jane", "alice", "bob", "admin", "you", "user", "name", "test", "first.last"]) {
		for (const address of [at(word), at(word.toUpperCase())]) {
			const text = `placeholder="${address}"`;
			assert.equal(scrubPii(text, cfg), text, `${address} was hidden`);
		}
	}
});

test("any address at an example domain is still an example address", () => {
	const local = ["john", "whitfield"].join(".");
	for (const domain of ["example.com", "example.org", "example.net", "EXAMPLE.com"]) {
		const text = `mailto:${at(local, domain)}`;
		assert.equal(scrubPii(text, cfg), text, `${at(local, domain)} was hidden`);
	}
});

test("an example word in the middle of a longer line does not keep a real address", () => {
	const real = at(["alice", "moreno"].join("."));
	const text = `from ${at("alice", "example.com")} to ${real}`;
	const out = scrubPii(text, cfg);
	assert.ok(out.includes(at("alice", "example.com")), "the example address was hidden");
	assert.ok(!out.includes(real), "the real address was left visible");
});

test("a long run of colons and groups stays fast", () => {
	const limit = Number(process.env.REDACT_PERF_LIMIT_MS ?? 5_000);
	const size = 8_000_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	for (const unit of ["::", "a::", "1:", "1::2 ", "1:2:3:4 ", `${v6(DOC, ["1"])} `, "::a:b "]) {
		const text = fill(unit);
		const t0 = performance.now();
		scrubPii(text, cfg);
		const ms = Math.round(performance.now() - t0);
		assert.ok(ms < limit, `${JSON.stringify(unit)} repeated to 8 MB took ${ms} ms`);
	}
});
