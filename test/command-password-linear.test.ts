// pi-redact#20: the short password flags that belong to one command
// (`sshpass -p`, `docker login -p`, `mongosh -p`, `7z -pPW`, `sqlcmd -P`,
// `zip -P`, `redis-cli -a`, `ldapsearch -w`; CMD_PW in src/detect.ts) are read
// in one pass over a line. Before, a line that repeated a command name with no
// flag after it was read once per name: `sshpass ` 50,000 times took 33 s.
// The hidden and kept results are the same as before, so only the timing
// cases at the end fail without the fix. Each case takes a fresh fake password
// in the shape `Opal-Marten-71`, built here, so a value hidden by an earlier
// case cannot make a later one pass.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { hiddenByKey, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const STONES = ["Opal", "Onyx", "Ruby", "Jade", "Iron", "Zinc", "Salt"];
const BEASTS = ["Marten", "Badger", "Ferret", "Weasel", "Gopher", "Beaver", "Jackal", "Marmot", "Possum", "Coyote", "Ocelot"];
let made = 0;
/** The next fake password: `Opal-Marten-71`, `Onyx-Badger-72`, ... (77 values). */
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

// 1. The same values are hidden as before.

test("the password flag of each command is hidden", () => {
	assert.equal(scrub(`sshpass -p ${pw()} ssh app@host`), "sshpass -p <T> ssh app@host");
	assert.equal(scrub(`sshpass -p '${pw()}' ssh app@host`), "sshpass -p '<T>' ssh app@host");
	assert.equal(scrub(`sshpass -p${pw()} ssh app@host`), "sshpass -p<T> ssh app@host");
	assert.equal(scrub(`podman login -u deploy -p ${pw()} quay.example.org`), "podman login -u deploy -p <T> quay.example.org");
	assert.equal(scrub(`nerdctl login -u deploy -p ${pw()} registry.example.org`), "nerdctl login -u deploy -p <T> registry.example.org");
	assert.equal(scrub(`helm registry login -u deploy -p ${pw()} registry.example.org`), "helm registry login -u deploy -p <T> registry.example.org");
	assert.equal(scrub(`mongo -u admin -p ${pw()} --host db1`), "mongo -u admin -p <T> --host db1");
	assert.equal(scrub(`mongodump -u admin -p ${pw()} --out /backup`), "mongodump -u admin -p <T> --out /backup");
	assert.equal(scrub(`7z a -p${pw()} backup.7z dir`), "7z a -p<T> backup.7z dir");
	assert.equal(scrub(`7za x -p${pw()} backup.7z`), "7za x -p<T> backup.7z");
	assert.equal(scrub(`7zz a -p${pw()} backup.7z dir`), "7zz a -p<T> backup.7z dir");
	assert.equal(scrub(`sqlcmd -S db1 -U sa -P ${pw()} -Q "select 1"`), 'sqlcmd -S db1 -U sa -P <T> -Q "select 1"');
	assert.equal(scrub(`zip -r -P ${pw()} out.zip dir`), "zip -r -P <T> out.zip dir");
	assert.equal(scrub(`redis-cli -h cache1 -a ${pw()} ping`), "redis-cli -h cache1 -a <T> ping");
	assert.equal(scrub(`valkey-cli -h cache1 -a ${pw()} ping`), "valkey-cli -h cache1 -a <T> ping");
	assert.equal(scrub(`ldapsearch -x -D cn=admin,dc=example,dc=org -w ${pw()} -b dc=example,dc=org`), "ldapsearch -x -D cn=admin,dc=example,dc=org -w <T> -b dc=example,dc=org");
	assert.equal(scrub(`ldapmodify -x -D cn=admin -w ${pw()} -f change.ldif`), "ldapmodify -x -D cn=admin -w <T> -f change.ldif");
});

test("the flag is found any number of options after the command", () => {
	assert.equal(scrub(`docker login --username deploy -p ${pw()} registry.example.org`), "docker login --username deploy -p <T> registry.example.org");
	const options =
		"--username deploy --config /home/deploy/.docker/staging --log-level debug --tls --tlscacert /etc/docker/certs.d/registry.example.org/ca.crt --tlscert /etc/docker/certs.d/registry.example.org/client.cert --tlskey /etc/docker/certs.d/registry.example.org/client.key";
	assert.equal(scrub(`docker login ${options} -p ${pw()} registry.example.org`), `docker login ${options} -p <T> registry.example.org`);
	// No bound on the gap: 20,000 characters of options, then the flag.
	const many = "--label stage=blue ".repeat(1_053).trimEnd();
	assert.equal(scrub(`docker login ${many} -p ${pw()} registry.example.org`), `docker login ${many} -p <T> registry.example.org`);
});

test("a command with no flag does not stop a later command on the line", () => {
	assert.equal(scrub(`sshpass -e ssh host1; sshpass -p ${pw()} ssh host2`), "sshpass -e ssh host1; sshpass -p <T> ssh host2");
	assert.equal(scrub(`sshpass -e ssh host1 | sshpass -p ${pw()} ssh host2`), "sshpass -e ssh host1 | sshpass -p <T> ssh host2");
	assert.equal(scrub(`sshpass -e ssh host1 && sshpass -p ${pw()} ssh host2`), "sshpass -e ssh host1 && sshpass -p <T> ssh host2");
	assert.equal(scrub(`sshpass -e ssh host1\nsshpass -p ${pw()} ssh host2`), "sshpass -e ssh host1\nsshpass -p <T> ssh host2");
	assert.equal(scrub(`zip -r out.zip dir && redis-cli -a ${pw()} ping`), "zip -r out.zip dir && redis-cli -a <T> ping");
	assert.equal(scrub(`docker login registry.example.org; zip -P ${pw()} out.zip dir`), "docker login registry.example.org; zip -P <T> out.zip dir");
	// The command name twice before one flag.
	assert.equal(scrub(`sshpass sshpass -p ${pw()} ssh host`), "sshpass sshpass -p <T> ssh host");
});

test("each command on a line has its own flag hidden, and no value leaks", () => {
	const values = [pw(), pw(), pw(), pw()];
	const [a, b, c, d] = values;
	const out = scrubSecrets(`sshpass -p ${a} ssh host1; sshpass -p ${b} ssh host2\nsshpass -p ${c} ssh host3 sshpass -p ${d} ssh host4`, cfg);
	for (const v of values) assert.ok(!out.includes(v), `${v} is still in the output`);
	assert.equal(out.replace(TAG, "<T>"), "sshpass -p <T> ssh host1; sshpass -p <T> ssh host2\nsshpass -p <T> ssh host3 sshpass -p <T> ssh host4");
});

test("a value that holds a `;`, `&` or `|` is hidden whole", () => {
	const [a, b, c] = [pw(), pw(), pw()];
	assert.equal(scrub(`sshpass -p ${a};${b}&${c} ssh host`), "sshpass -p <T> ssh host");
	assert.equal(scrub(`redis-cli -a ${a}|${b} ping`), "redis-cli -a <T> ping");
});

test("a flag with no value is passed over for the next one of the command", () => {
	assert.equal(scrub(`sshpass -p $PW ssh host; sshpass -p ${pw()} ssh host2`), "sshpass -p $PW ssh host; sshpass -p <T> ssh host2");
	assert.equal(scrub(`ldapsearch -x -w "" -b dc=example -w ${pw()}`), 'ldapsearch -x -w "" -b dc=example -w <T>');
});

// 2. The same text is kept as before.

test("the first flag of a command is read, and a later `-p` of the line is kept", () => {
	assert.equal(scrub(`sshpass -p ${pw()} ssh -p 2222 app@host`), "sshpass -p <T> ssh -p 2222 app@host");
});

test("a command with no password flag is kept", () => {
	kept("sshpass ssh app@host");
	kept("sshpass -e ssh app@host");
	kept("sshpass -f /run/secrets/ssh ssh app@host");
	kept("docker login registry.example.org");
	kept("docker login -u deploy --password-stdin registry.example.org");
	kept("mongosh --host db1 --eval 'db.stats()'");
	kept("7z a backup.7z dir");
	kept("zip -r out.zip dir");
	kept("redis-cli -h cache1 ping");
	kept("ldapsearch -x -W -D cn=admin -b dc=example");
});

test("a flag with a variable, an empty value or no value is kept", () => {
	kept("sshpass -p $SSH_PASSWORD ssh app@host");
	kept("docker login -u deploy -p $REGISTRY_PASSWORD registry.example.org");
	kept("redis-cli -a $REDIS_PASSWORD ping");
	kept('ldapsearch -x -w "" -b dc=example');
	kept("mongosh -u admin -p --host db1");
	kept("7z a -p backup.7z dir");
	kept("sshpass -p -v ssh app@host");
});

test("the same flag after a `|`, `;`, `&` or a new line is not the command's flag", () => {
	kept(`sshpass -e ssh app@host | grep -p ${pw()}`);
	kept(`sshpass -e ssh app@host; nc -p ${pw()} host`);
	kept(`sshpass -e ssh app@host && rsync -a ${pw()} dst`);
	kept(`sshpass -e ssh app@host\n  -p ${pw()}`);
	kept("docker login registry.example.org && docker run -p 8080:80 nginx:1.27");
});

test("the same flag of another command is kept", () => {
	kept(`ssh -p ${pw()} app@host`);
	kept("docker run -p 8080:80 nginx:1.27");
	kept(`unzip -P ${pw()} out.zip`);
	kept(`gzip -P ${pw()} out`);
	kept(`rsync -a ${pw()} dst`);
	kept(`sshpassx -p ${pw()} ssh host`);
	kept(`p7zip -p${pw()} x`);
});

test("prose that names the commands is kept", () => {
	kept("sshpass, docker login, mongosh, 7z, sqlcmd, zip, redis-cli and ldapsearch each have a password flag");
	kept("Use sshpass only in CI. For docker login, pipe the token to --password-stdin.");
	kept("zip the logs, then ask redis-cli for the queue length");
});

// 3. A long line that repeats a command name is read once. A pattern that
// starts again at each name and reads on to the end of the line takes 0.4 to
// 1.3 s on 50,000 characters and 33 s on 50,000 names; a linear one takes
// about 10 ms and 100 ms. The limit is fixed and not raised by
// REDACT_PERF_LIMIT_MS (that is for the 8 MB cases).

// Every command of CMD_PW_TOOLS, by row, with the row's flag as it is typed
// before a value.
const TOOLS: [names: string[], flag: string][] = [
	[["sshpass", "docker login", "podman login", "nerdctl login", "helm registry login", "mongo", "mongosh", "mongodump", "mongorestore", "mongoimport", "mongoexport"], "-p "],
	[["7z", "7za", "7zz"], "-p"],
	[["sqlcmd", "zip"], "-P "],
	[["redis-cli", "valkey-cli"], "-a "],
	[["ldapsearch", "ldapmodify", "ldapadd", "ldapdelete", "ldapwhoami", "ldappasswd"], "-w "],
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
	for (const [names] of TOOLS) {
		for (const name of names) {
			for (const unit of [`${name} `, `${name} -v host `, `${name}\t`]) {
				const text = fill(unit);
				assert.equal(timed(text, `${JSON.stringify(unit)} repeated`), text);
			}
		}
	}
});

test("a 50,000-character line that repeats a command name with a flag and no value stays fast", () => {
	for (const [names, flag] of TOOLS) {
		for (const name of names) {
			// A variable and an empty string are no value, and the line is kept.
			for (const unit of [`${name} ${flag}$PW `, `${name} ${flag}"" `, `${name} ${flag}- `]) {
				const text = fill(unit);
				assert.equal(timed(text, `${JSON.stringify(unit)} repeated`), text);
			}
			// The flag alone: the next word of the line (the command name) is
			// read as its value where the flag takes a blank before the value.
			const unit = `${name} ${flag.trimEnd()} `;
			timed(fill(unit), `${JSON.stringify(unit)} repeated`);
		}
	}
});

test("a command name repeated 50,000 times on one line stays fast", () => {
	for (const [names] of TOOLS) {
		const unit = `${names[0]} `;
		const text = unit.repeat(50_000);
		assert.equal(timed(text, `${JSON.stringify(unit)} 50,000 times`), text);
	}
});

test("one command and a long tail of blanks, flags or options stays fast", () => {
	for (const [names, flag] of TOOLS) {
		const name = names[0];
		for (const unit of [" ", "\t ", ` ${flag.trimEnd()}`, ` ${flag}$PW`, ` ${flag}"`, " --label stage=blue"]) {
			timed(`${name}${fill(unit)}`, `${JSON.stringify(name)} and ${JSON.stringify(unit)} repeated`);
			timed(`${name} ${flag.trimEnd()}${fill(unit)}`, `${JSON.stringify(`${name} ${flag.trimEnd()}`)} and ${JSON.stringify(unit)} repeated`);
		}
	}
});

test("a long line with a command at each `;` stays fast and hides each value", () => {
	const value = pw();
	for (const [names, flag] of TOOLS) {
		const name = names[0];
		const plain = fill(`${name} -v host; `);
		assert.equal(timed(plain, `${JSON.stringify(name)} at each ;`), plain);
		const unit = `${name} -v ${flag}${value} host; `;
		const out = timed(fill(unit).slice(0, SIZE - (SIZE % unit.length)), `${JSON.stringify(unit)} repeated`);
		assert.ok(!out.includes(value), `${value} is still in the output`);
		assert.equal(out.replace(TAG, "<T>"), `${name} -v ${flag}<T> host; `.repeat(Math.floor(SIZE / unit.length)));
	}
});
