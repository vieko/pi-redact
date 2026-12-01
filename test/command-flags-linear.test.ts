// pi-redact#20: four more credentials that belong to one command are read in
// one pass over a line: `curl -u user:PW` (CLI_USERPASS in src/detect.ts),
// `mysql -pPW` (MYSQL_P), `gh secret set NAME --body PW` (GH_SECRET) and
// `smbclient -U user%PW` (SMB_USER). Before, a line that repeated a command
// name with no flag after it was read once per name: `mysql ` 50,000 times
// took about 9 s. The hidden and kept results are the same as before, so only
// the four "repeated 50,000 times" cases at the end fail without the fix. Each case takes a fresh fake
// password in the shape `Opal-Marten-71`, built here, so a value hidden by an
// earlier case cannot make a later one pass.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { hiddenByKey, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const STONES = ["Opal", "Onyx", "Ruby", "Jade", "Iron", "Zinc", "Salt"];
const BEASTS = ["Marten", "Badger", "Ferret", "Weasel", "Gopher", "Beaver", "Jackal", "Marmot", "Possum", "Coyote", "Ocelot"];
let made = 0;
/** The next fake password: `Opal-Marten-71`, `Onyx-Badger-72`, ... */
const pw = (): string => {
	const n = made++;
	return [STONES[n % STONES.length], BEASTS[n % BEASTS.length], 71 + n].join("-");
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

// The command names of each pattern.
const HTTP = ["curl", "wget", "http", "https", "xh", "httpie", "lftp", "ftp"];
const MYSQL = ["mysql", "mysqldump", "mysqladmin", "mysqlimport", "mysqlsh", "mysqlcheck", "mysqlslap", "mysqlbinlog", "mariadb", "mariadb-dump", "mariadb-admin"];
const GH = ["gh secret set"];
const SMB = ["smbclient"];

// 1. The same values are hidden as before.

test("`-u user:PW` of each HTTP and FTP command is hidden", () => {
	for (const name of HTTP) {
		assert.equal(scrub(`${name} -u admin:${pw()} host1.example.org`), `${name} -u admin:<T> host1.example.org`);
	}
	assert.equal(scrub(`curl -U proxy:${pw()} host1.example.org`), "curl -U proxy:<T> host1.example.org");
	assert.equal(scrub(`curl --user admin:${pw()} host1.example.org`), "curl --user admin:<T> host1.example.org");
	assert.equal(scrub(`curl --user=admin:${pw()} host1.example.org`), "curl --user=admin:<T> host1.example.org");
	assert.equal(scrub(`curl --proxy-user proxy:${pw()} host1.example.org`), "curl --proxy-user proxy:<T> host1.example.org");
	assert.equal(scrub(`curl -sS -o out.json -u admin:${pw()} host1.example.org`), "curl -sS -o out.json -u admin:<T> host1.example.org");
	const [a, b] = [pw(), pw()];
	gone(`curl -u "admin:${a}" host1.example.org`, a);
	gone(`curl -u 'admin:${b}' host1.example.org`, b);
});

test("`-pPW` of each MySQL and MariaDB command is hidden", () => {
	for (const name of MYSQL) {
		assert.equal(scrub(`${name} -u root -p${pw()} shop`), `${name} -u root -p<T> shop`);
	}
	assert.equal(scrub(`mysql -h db1 -P 3306 -u root -p${pw()} -e status`), "mysql -h db1 -P 3306 -u root -p<T> -e status");
});

test("`gh secret set --body PW` is hidden", () => {
	assert.equal(scrub(`gh secret set DEPLOY_PW --body ${pw()}`), "gh secret set DEPLOY_PW --body <T>");
	assert.equal(scrub(`gh secret set DEPLOY_PW -b ${pw()}`), "gh secret set DEPLOY_PW -b <T>");
	assert.equal(scrub(`gh secret set DEPLOY_PW --body=${pw()}`), "gh secret set DEPLOY_PW --body=<T>");
	assert.equal(scrub(`gh secret set DEPLOY_PW -b "${pw()}"`), 'gh secret set DEPLOY_PW -b "<T>"');
	assert.equal(scrub(`gh secret set DEPLOY_PW --body='${pw()}' --repo acme/shop`), "gh secret set DEPLOY_PW --body='<T>' --repo acme/shop");
	assert.equal(scrub(`gh  secret\tset DEPLOY_PW --env staging --repo acme/shop -b ${pw()}`), "gh  secret\tset DEPLOY_PW --env staging --repo acme/shop -b <T>");
});

test("`smbclient -U user%PW` is hidden", () => {
	assert.equal(scrub(`smbclient //srv/share -U ray%${pw()}`), "smbclient //srv/share -U ray%<T>");
	assert.equal(scrub(`smbclient -L srv -U ray%${pw()} -c ls`), "smbclient -L srv -U ray%<T> -c ls");
	const a = pw();
	gone(`smbclient //srv/share -U "ray%${a}" -c ls`, a);
});

test("the flag is found any number of options after the command", () => {
	// No bound on the gap: 20,000 characters of options, then the flag.
	const many = "--label stage=blue ".repeat(1_053).trimEnd();
	assert.equal(scrub(`curl ${many} -u admin:${pw()} host1.example.org`), `curl ${many} -u admin:<T> host1.example.org`);
	assert.equal(scrub(`mysqldump ${many} -p${pw()} shop`), `mysqldump ${many} -p<T> shop`);
	assert.equal(scrub(`gh secret set DEPLOY_PW ${many} --body ${pw()}`), `gh secret set DEPLOY_PW ${many} --body <T>`);
	assert.equal(scrub(`smbclient //srv/share ${many} -U ray%${pw()}`), `smbclient //srv/share ${many} -U ray%<T>`);
});

test("a command with no flag does not stop a later command on the line", () => {
	assert.equal(scrub(`curl -s host1; curl -u admin:${pw()} host2`), "curl -s host1; curl -u admin:<T> host2");
	assert.equal(scrub(`curl -s host1 | wget -u admin:${pw()} host2`), "curl -s host1 | wget -u admin:<T> host2");
	assert.equal(scrub(`curl -s host1 && curl -u admin:${pw()} host2`), "curl -s host1 && curl -u admin:<T> host2");
	assert.equal(scrub(`curl -s host1\ncurl -u admin:${pw()} host2`), "curl -s host1\ncurl -u admin:<T> host2");
	assert.equal(scrub(`mysql -e status; mysqldump -p${pw()} shop`), "mysql -e status; mysqldump -p<T> shop");
	assert.equal(scrub(`mysql -e status | mysql -p${pw()} shop`), "mysql -e status | mysql -p<T> shop");
	assert.equal(scrub(`gh secret set A < a.txt; gh secret set B -b ${pw()}`), "gh secret set A < a.txt; gh secret set B -b <T>");
	assert.equal(scrub(`gh secret set A < a.txt && gh secret set B --body ${pw()}`), "gh secret set A < a.txt && gh secret set B --body <T>");
	assert.equal(scrub(`smbclient -N //srv/pub -c ls; smbclient //srv/share -U ray%${pw()}`), "smbclient -N //srv/pub -c ls; smbclient //srv/share -U ray%<T>");
	assert.equal(scrub(`smbclient -N //srv/pub -c ls\nsmbclient //srv/share -U ray%${pw()}`), "smbclient -N //srv/pub -c ls\nsmbclient //srv/share -U ray%<T>");
	// The command name twice before one flag.
	assert.equal(scrub(`curl curl -u admin:${pw()} host1`), "curl curl -u admin:<T> host1");
	assert.equal(scrub(`mysql mysql -p${pw()} shop`), "mysql mysql -p<T> shop");
	assert.equal(scrub(`smbclient smbclient -U ray%${pw()}`), "smbclient smbclient -U ray%<T>");
});

test("each command on a line has its own flag hidden, and no value leaks", () => {
	const values = [pw(), pw(), pw(), pw(), pw(), pw(), pw(), pw()];
	const [a, b, c, d, e, f, g, h] = values;
	const text = [
		`curl -u admin:${a} host1; wget -u admin:${b} host2`,
		`mysql -p${c} shop | mysqldump -p${d} shop`,
		`gh secret set A -b ${e} && gh secret set B --body ${f}`,
		`smbclient //srv/a -U ray%${g} -c ls; smbclient //srv/b -U ray%${h}`,
	].join("\n");
	const out = scrubSecrets(text, cfg);
	for (const v of values) assert.ok(!out.includes(v), `${v} is still in the output`);
	assert.equal(
		out.replace(TAG, "<T>"),
		[
			"curl -u admin:<T> host1; wget -u admin:<T> host2",
			"mysql -p<T> shop | mysqldump -p<T> shop",
			"gh secret set A -b <T> && gh secret set B --body <T>",
			"smbclient //srv/a -U ray%<T> -c ls; smbclient //srv/b -U ray%<T>",
		].join("\n"),
	);
});

test("a flag with no value is passed over for the next one of the command", () => {
	assert.equal(scrub(`curl -u $PROXY_AUTH -u admin:${pw()} host1`), "curl -u $PROXY_AUTH -u admin:<T> host1");
	assert.equal(scrub(`curl -u admin: -u admin:${pw()} host1`), "curl -u admin: -u admin:<T> host1");
	assert.equal(scrub(`mysql -p -e status -p${pw()} shop`), "mysql -p -e status -p<T> shop");
	assert.equal(scrub(`gh secret set DEPLOY_PW -b "" --body ${pw()}`), 'gh secret set DEPLOY_PW -b "" --body <T>');
	assert.equal(scrub(`smbclient //srv/share -U ray -U ray%${pw()}`), "smbclient //srv/share -U ray -U ray%<T>");
});

test("a flag at the start of the next line is the command's flag for curl and mysql", () => {
	assert.equal(scrub(`curl -s host1.example.org \\\n-u admin:${pw()}`), "curl -s host1.example.org \\\n-u admin:<T>");
	assert.equal(scrub(`mysql shop \\\n-p${pw()}`), "mysql shop \\\n-p<T>");
});

// 2. The same text is kept as before.

test("the first flag of a command is read, and a later one of the line is kept", () => {
	const [a, b, c] = [pw(), pw(), pw()];
	assert.equal(scrub(`curl -u admin:${pw()} host1 -u other:${a}`), `curl -u admin:<T> host1 -u other:${a}`);
	assert.equal(scrub(`mysql -p${pw()} shop -p${b}`), `mysql -p<T> shop -p${b}`);
	assert.equal(scrub(`smbclient //srv/share -U ray%${pw()} -U kim%${c}`), `smbclient //srv/share -U ray%<T> -U kim%${c}`);
});

test("a command with no credential flag is kept", () => {
	kept("curl -sS -o out.json host1.example.org/health");
	kept("wget -q -O out.html host1.example.org");
	kept("http GET host1.example.org/health");
	kept("lftp -e 'ls; bye' ftp.example.org");
	kept("mysql -h db1 --port 3306 -P 3306 -e status");
	kept("mysqldump --single-transaction shop > shop.sql");
	kept("mariadb-admin ping");
	kept("gh secret set DEPLOY_PW < pw.txt");
	kept("gh secret list --json name");
	kept("smbclient -N //srv/pub -c ls");
	kept("smbclient -L srv -k");
});

test("a flag with a variable, a prompt, a port or no value is kept", () => {
	kept("curl -u $API_USER:$API_PASSWORD host1.example.org");
	kept("curl -u admin host1.example.org");
	kept("curl -u admin: host1.example.org");
	kept("wget -U proxy:8080 host1.example.org");
	kept("mysql -u root -p shop");
	kept("mysql -u root -p$MYSQL_PWD shop");
	kept("mysqldump -u root -p --all-databases");
	kept('gh secret set DEPLOY_PW --body "$DEPLOY_PW"');
	kept('gh secret set DEPLOY_PW --body ""');
	kept("gh secret set DEPLOY_PW --body");
	kept("smbclient //srv/share -U ray");
	kept("smbclient //srv/share -U ray%$SMB_PASSWORD");
	kept("smbclient //srv/share -U ray% -c ls");
});

test("the same flag after a `|`, `;`, `&` or on a new line is not the command's flag", () => {
	kept(`curl -s host1 | sort -u names:${pw()}`);
	kept(`curl -s host1; id -u deploy:${pw()}`);
	kept(`curl -s host1 && useradd -U deploy:${pw()}`);
	kept(`curl -s host1\n  id -u deploy:${pw()}`);
	kept(`mysql -e status | nc -p${pw()} host1`);
	kept(`mysql -e status; ssh -p${pw()} host1`);
	kept(`mysql shop\n  -p${pw()}`);
	kept(`gh secret delete DEPLOY_PW; gh pr comment 12 -b ${pw()}`);
	kept(`gh secret set DEPLOY_PW < pw.txt && gh issue comment 12 --body ${pw()}`);
	kept(`gh secret set DEPLOY_PW < pw.txt\n  --body ${pw()}`);
	kept(`smbclient -L srv | grep -U ray%${pw()}`);
	kept(`smbclient -L srv; mount -U ray%${pw()}`);
	kept(`smbclient -L srv\n-U ray%${pw()}`);
});

test("the same flag of another command is kept", () => {
	kept(`id -u deploy:${pw()}`);
	kept(`sort -u names:${pw()}`);
	kept(`curlx -u admin:${pw()} host1`);
	kept(`psql -p${pw()}`);
	kept(`mysqlx -p${pw()}`);
	kept(`gh pr create --title fix --body ${pw()}`);
	kept(`gh secret list -b ${pw()}`);
	kept(`smbclientx -U ray%${pw()}`);
});

test("prose that names the commands is kept", () => {
	kept("curl, wget, mysql, gh secret set and smbclient each take a password on the command line");
	kept("Use curl -u only over TLS. mysql -p with no value asks for the password.");
	kept("gh secret set reads the value from stdin when --body is not given");
	kept("smbclient -U takes user%password; prefer a credentials file");
	kept("curl -u takes user:password; prefer a .netrc file");
});

// 3. A long line that repeats a command name is read once. A pattern that
// starts again at each name and reads on to the end of the line takes 0.1 to
// 0.7 s on 50,000 characters and 8 to 31 s on 50,000 names; a linear one
// takes about 10 ms and 30 to 150 ms. The limit is fixed and not raised by
// REDACT_PERF_LIMIT_MS (that is for the 8 MB cases).

/**
 * One pattern: its command names, its flags as they are typed before a value,
 * what may follow a flag and is no value (the line is kept), and a fake
 * credential to put after a flag.
 */
type Row = { names: string[]; flags: string[]; empty: string[]; cred: (value: string) => string; shown: string; open: string };
const ROWS: Row[] = [
	// CLI_USERPASS is only run on a text that holds ` -u`, ` -U`, ` --user` or
	// ` --proxy-user`: `open` is a first line that has one, for the cases where
	// the long line has no flag.
	{ names: HTTP, flags: ["-u ", "-U ", "--user ", "--user=", "--proxy-user "], empty: ["$API_USER:$API_PASSWORD", "admin", "admin:", "proxy:8080"], cred: (v) => `admin:${v}`, shown: "admin:<T>", open: "id -u\n" },
	{ names: MYSQL, flags: ["-p"], empty: ["", "$MYSQL_PWD", "-x", "ab"], cred: (v) => v, shown: "<T>", open: "" },
	{ names: GH, flags: ["-b ", "--body ", "--body="], empty: ['"$DEPLOY_PW"', '""', "''", "ab"], cred: (v) => v, shown: "<T>", open: "" },
	{ names: SMB, flags: ["-U "], empty: ["ray", "ray%", "ray%$SMB_PASSWORD", "ray%ab"], cred: (v) => `ray%${v}`, shown: "ray%<T>", open: "" },
];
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

test("a 50,000-character line that repeats a command name with no flag stays fast", () => {
	for (const { names, open } of ROWS) {
		for (const name of names) {
			for (const unit of [`${name} `, `${name} -v host `, `${name}\t`]) {
				const text = open + fill(unit);
				assert.equal(timed(text, `${JSON.stringify(unit)} repeated`), text);
			}
		}
	}
});

test("a 50,000-character line that repeats a command name with a flag and no value stays fast", () => {
	for (const { names, flags, empty } of ROWS) {
		for (const name of names) {
			for (const flag of flags) {
				// A variable, an empty string and a user name alone are no value,
				// and the line is kept.
				for (const word of empty) {
					const unit = `${name} ${flag}${word} `;
					const text = fill(unit);
					assert.equal(timed(text, `${JSON.stringify(unit)} repeated`), text);
				}
				// The flag alone: the next word of the line is the command name.
				const unit = `${name} ${flag.trimEnd()} `;
				timed(fill(unit), `${JSON.stringify(unit)} repeated`);
			}
		}
	}
});

// One test per pattern: these are the cases that fail without the fix.
for (const { names, open } of ROWS) {
	const unit = `${names[0]} `;
	test(`\`${names[0]}\` repeated 50,000 times on one line stays fast`, () => {
		const text = open + unit.repeat(50_000);
		assert.equal(timed(text, `${JSON.stringify(unit)} 50,000 times`), text);
	});
}

test("one command and a long tail of blanks, flags or options stays fast", () => {
	for (const { names, flags, empty } of ROWS) {
		const name = names[0];
		const flag = flags[0] ?? "";
		for (const unit of [" ", "\t ", ` ${flag.trimEnd()}`, ` ${flag}${empty[0]}`, ` ${flag}"`, ` ${flag}'x`, " --label stage=blue"]) {
			timed(`${name}${fill(unit)}`, `${JSON.stringify(name)} and ${JSON.stringify(unit)} repeated`);
			timed(`${name} ${flag.trimEnd()}${fill(unit)}`, `${JSON.stringify(`${name} ${flag.trimEnd()}`)} and ${JSON.stringify(unit)} repeated`);
		}
	}
});

test("a long line with a command at each `;` stays fast and hides each value", () => {
	const value = pw();
	for (const { names, flags, cred, shown } of ROWS) {
		const name = names[0];
		const flag = flags[0] ?? "";
		const plain = fill(`${name} -v host; `);
		assert.equal(timed(plain, `${JSON.stringify(name)} at each ;`), plain);
		const unit = `${name} -v ${flag}${cred(value)} host; `;
		const out = timed(fill(unit).slice(0, SIZE - (SIZE % unit.length)), `${JSON.stringify(unit)} repeated`);
		assert.ok(!out.includes(value), `${value} is still in the output`);
		assert.equal(out.replace(TAG, "<T>"), `${name} -v ${flag}${shown} host; `.repeat(Math.floor(SIZE / unit.length)));
	}
});
