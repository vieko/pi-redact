// pi-redact#20, the three kinds of normal text that were hidden: a MAC
// address (as an IP, with `pii: true`), the word after ".NET user" in prose
// (as a `net user` password), and the value after a name that only ends in
// "key" (a cache key, `partition_key`, `monkey=`). Each case has a kept side and a
// hidden side. Values are built at run time from a fixed generator, one per
// case: a value hidden once is rightly hidden again wherever it turns up.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { scrubPii, scrubSecrets } from "../src/detect.ts";

let seed = 0x20fa15e;
const pick = (abc: string, n: number): string => {
	let s = "";
	for (let i = 0; i < n; i++) {
		seed = (seed * 1103515245 + 12345) >>> 0;
		s += abc[(seed >>> 16) % abc.length];
	}
	return s;
};
// Hex is only hidden beside a key's name, so it shows whether a name counts.
// The fixed head keeps a digit and a letter in every value.
const hex = (n: number) => `0a${pick("0123456789abcdef", n - 2)}`;
// 16 lowercase letters and digits, each used once: too short and too plain
// without a name, and varied enough to be hidden with one.
const short = () => {
	const abc = [..."abcdefghijkmnpqrstuvwxyz23456789"];
	let s = "q7";
	while (s.length < 16) s += abc.splice(Number(pick("0123456789", 3)) % abc.length, 1)[0];
	return s;
};
// Upper, lower and digits, 40 long: hidden with or without a name.
const mixed = () => `Zq7${pick("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789", 37)}`;
// A password in the shape people type: a word, digits, a symbol.
const password = () => `Pw${pick("abcdefghijkmnpqrstuvwxyz", 6)}${pick("23456789", 3)}!`;

const cfg = buildConfig({});
const pii = buildConfig({ pii: true });
// What the extension runs on a text when `pii` is on.
const scrubAll = (text: string) => scrubPii(scrubSecrets(text, pii), pii);
const kept = (text: string) => assert.equal(scrubSecrets(text, cfg), text);
const hidden = (text: string, value: string) => {
	const out = scrubSecrets(text, cfg);
	assert.ok(!out.includes(value), `leaked: ${text}`);
	assert.equal(out, text.replace(value, out.match(/\[REDACTED-SECRET-[0-9a-f]{8}\]/)?.[0] ?? ""), `more than the value changed: ${text}`);
};

// ------------------------------------------------------------ MAC addresses

const mac = (sep: string) => ["02", "42", pick("abcdef", 2), pick("0123456789", 2), pick("0123456789abcdef", 2), pick("0123456789abcdef", 2)].join(sep);

test("a MAC address is kept with pii on, with colons or dashes", () => {
	for (const sep of [":", "-"]) {
		for (const address of [mac(sep), mac(sep).toUpperCase(), ["ff", "ff", "ff", "ff", "ff", "ff"].join(sep)]) {
			for (const text of [`link/ether ${address} brd`, `"MacAddress": "${address}",`, address]) {
				assert.equal(scrubPii(text, pii), text);
				assert.equal(scrubAll(text), text);
			}
		}
	}
});

test("a MAC address alone on a line is kept, and a .pgpass line is still hidden", () => {
	// `cat /sys/class/net/eth0/address` prints the address alone on a line,
	// which has the five fields of a .pgpass line.
	for (const text of [["02", "42", "ac", "11", "00", "02"].join(":"), `$ cat /sys/class/net/eth0/address\n${mac(":")}\n`, `eth0\n${mac(":").toUpperCase()}\nup`]) {
		kept(text);
		assert.equal(scrubAll(text), text);
	}
	const pw = password();
	hidden(`db.internal:5432:app:deploy:${pw}`, pw);
	const pw2 = password();
	hidden(`10:5432:ab:cd:${pw2}`, pw2);
});

test("an IPv6 address is still hidden, also beside a MAC address", () => {
	const v6 = ["2001", "db8", pick("0123456789abcdef", 4), "0", "0", pick("0123456789abcdef", 4), "370", pick("123456789", 4)].join(":");
	const address = mac(":");
	const out = scrubAll(`link/ether ${address} inet6 ${v6} scope global`);
	assert.ok(out.includes(address), "the MAC address was hidden");
	assert.ok(!out.includes(v6), "the IPv6 address leaked");
	assert.match(out, /inet6 \[REDACTED-IP-[0-9a-f]{8}\] scope/);
});

test("only six groups of two hex digits are a MAC address", () => {
	// Seven or eight groups, or a group that is not two digits: not a MAC,
	// so the address rule decides as before.
	const m = mac(":");
	for (const address of [`${m}:${pick("0123456789abcdef", 2)}`, `${m}:${pick("0123456789abcdef", 2)}:${pick("0123456789abcdef", 2)}`, `${m.slice(0, -1)}`, `${m}${pick("abcdef", 1)}`]) {
		const out = scrubPii(`addr ${address} seen`, pii);
		assert.ok(!out.includes(address), `kept: ${address}`);
	}
});

// ---------------------------------------------------------------- net user

test('prose about a ".NET user" is kept', () => {
	kept("A .NET user can run dotnet test locally.");
	kept("Every .net user needs the SDK installed first.");
	kept("An ASP.NET user secrets file holds the settings.");
});

test("the net user command still hides the password", () => {
	const forms: ((pw: string) => string)[] = [
		(pw) => `net user alice ${pw}`,
		(pw) => `net user "Some Name" ${pw} /add`,
		(pw) => `NET USER alice ${pw} /ADD`,
		(pw) => `whoami\nnet user alice ${pw}\n`,
		(pw) => `cd C:\\Users && net user alice ${pw}`,
		(pw) => `echo start; net user alice ${pw}`,
		(pw) => `echo start & net user alice ${pw} /add`,
		(pw) => `ver | net user alice ${pw}`,
		(pw) => `C:\\> net user alice ${pw} /add`,
	];
	for (const form of forms) {
		const pw = password();
		hidden(form(pw), pw);
	}
});

// ------------------------------------------------- names that end in "key"

test("a cache key after a bare `key:` is kept", () => {
	kept(`Cache restored from key: node-cache-Linux-x64-npm-${hex(64)}`);
	kept(`Cache saved with key: setup-python-Linux-pip-${hex(64)}`);
	kept(`key: node-cache-Linux-x64-npm-${hex(64)}`);
	// A data key does not lower the bar at all.
	kept(`cache-key: ${hex(32)}`);
	kept(`cache_key = "${short()}"`);
});

test("a bare key still lowers the bar", () => {
	for (const name of ["KEY=", "key: ", "key=", "api:\n  key: ", '{ "key": "', "Cache saved with key: ", "API key: ", "Authorization: key="]) {
		for (const value of [hex(32), short()]) hidden(`${name}${value}`, value);
	}
});

test("only the cache key shape is kept after a bare key", () => {
	const values = [
		// Two words, then hex: `live-secret-<hex>` is a key.
		`live-secret-${hex(32)}`,
		// Three words, one of them letters only.
		`x64-v2-npm-${hex(32)}`,
		// The tail is not hex.
		`node-cache-Linux-${short()}`,
		// Words joined by `_`.
		`node_cache_Linux_${hex(32)}`,
	];
	for (const value of values) hidden(`key: ${value}`, value);
	// The same shape under a real key name is hidden.
	for (const name of ["api_key=", "secret_key: ", "x-api-key: "]) {
		const value = `node-cache-Linux-x64-npm-${hex(64)}`;
		hidden(`${name}${value}`, value);
	}
});

test("a data key or a word that ends in key does not lower the bar", () => {
	kept(`partition_key = "${hex(32)}"`);
	kept(`partition_key = "${short()}"`);
	kept(`PartitionKey: ${hex(32)}`);
	kept(`sortKey=${short()}`);
	kept(`monkey=${hex(32)}`);
	kept(`monkey=${short()}`);
	kept(`the monkey: ${hex(32)}`);
});

test("a real key name still lowers the bar", () => {
	const names = ["api_key=", "API_KEY=", "secret_key: ", 'access_key = "', "private_key=", 'apiKey: "', "apikey=", "x-api-key: ", "X-Api-Key: ", '"api_key": "', "aws_secret_access_key = ", "stripe.api.key=", "encryption_key=", "signing_key: ", "ssh-key: ", "mykey=", "monkey_api_key="];
	for (const name of names) {
		for (const value of [hex(32), short()]) hidden(`${name}${value}`, value);
	}
});

test("a value that looks like a key on its own is hidden under any name", () => {
	for (const name of ["key: ", "key=", '<Row key="', 'partition_key = "', "monkey=", "Cache restored from key: "]) {
		const value = mixed();
		hidden(`${name}${value}`, value);
	}
});
