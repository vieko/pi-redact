// pi-redact#20: four more forms of a password under a password-like key or
// flag: an item of a `,` list, an environment assignment, the password flags
// of gpg, keytool and ssh-keygen, and a quote escaped inside a quoted value.
// Each case takes a fresh fake password in the shape `Blue-Heron-77`, built
// here, so a value hidden by an earlier case cannot make a later one pass.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { hiddenByKey, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const COLORS = ["Blue", "Teal", "Grey", "Rose", "Jade", "Plum", "Gold"];
const BIRDS = ["Heron", "Finch", "Robin", "Egret", "Crane", "Stork", "Wren", "Swift", "Raven", "Quail", "Snipe"];
let made = 0;
/** The next fake password: `Blue-Heron-10`, `Teal-Finch-11`, ... (77 values). */
const pw = (): string => {
	const n = made++;
	return [COLORS[n % COLORS.length], BIRDS[n % BIRDS.length], 10 + n].join("-");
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

// 1. `password:` in the middle of a line.

test("a password after a comma in a key-value line is hidden", () => {
	assert.equal(scrub(`user: deploy, password: ${pw()}`), "user: deploy, password: <T>");
	assert.equal(scrub(`user: deploy, password: ${pw()}, host: db1`), "user: deploy, password: <T>, host: db1");
	assert.equal(scrub(`host: db1; user: deploy; password: ${pw()}`), "host: db1; user: deploy; password: <T>");
	assert.equal(scrub(`login ok, db_password: ${pw()}\nnext line`), "login ok, db_password: <T>\nnext line");
	assert.equal(scrub(`user: deploy, password: ${pw()}\r\nnext line`), "user: deploy, password: <T>\r\nnext line");
});

test("a bracket that closes the list stays outside the placeholder", () => {
	assert.equal(scrub(`{user: deploy, password: ${pw()}}`), "{user: deploy, password: <T>}");
	assert.equal(scrub(`(user: deploy, password: ${pw()})`), "(user: deploy, password: <T>)");
});

test("the password alone on a line is hidden as before", () => {
	assert.equal(scrub(`password: ${pw()}`), "password: <T>");
});

test("code and prose with `password:` in the middle of a line are kept", () => {
	kept("const body = { user: name, password: pass }");
	kept("const body = {user: name, password: pass}");
	kept("api.login(user: name, password: pass)");
	kept("render(user: name, password: hash, role: role)");
	kept("type Login = { user: string; password: Hash; role: Role }");
	kept("type Login = {user: string; password: Hash; role: Role}");
	kept("const login = (user: string, password: string) => {");
	kept("function login(user: string, password: string): Promise<void> {");
	kept("Enter a username, password: then press Enter");
	kept("user: deploy, password: required");
	kept("user: deploy, password: ****");
	kept("checks: 4, pass: 12");
});

// 2. An environment assignment.

test("a PowerShell $env: assignment is hidden", () => {
	assert.equal(scrub(`$env:DB_PASSWORD = "${pw()}"`), '$env:DB_PASSWORD = "<T>"');
	assert.equal(scrub(`$env:DB_PASSWORD='${pw()}'`), "$env:DB_PASSWORD='<T>'");
	assert.equal(scrub(`$Env:PASSWORD = "${pw()}"; ./deploy.ps1`), '$Env:PASSWORD = "<T>"; ./deploy.ps1');
});

test("an os.environ[...] assignment is hidden", () => {
	assert.equal(scrub(`os.environ["DB_PASSWORD"] = "${pw()}"`), 'os.environ["DB_PASSWORD"] = "<T>"');
	assert.equal(scrub(`os.environ['DB_PASSWORD'] = '${pw()}'`), "os.environ['DB_PASSWORD'] = '<T>'");
	assert.equal(scrub(`    os.environ["PGPASSWORD"]="${pw()}"`), '    os.environ["PGPASSWORD"]="<T>"');
});

test("an environment assignment with no password in it is kept", () => {
	kept(`$env:DB_HOST = "${pw()}"`);
	kept(`os.environ["DB_HOST"] = "${pw()}"`);
	kept('$env:DB_PASSWORD = "$secret"');
	kept('os.environ["DB_PASSWORD"] = os.environ["PGPASSWORD"]');
	kept(`[password]: "${pw()}"`);
});

// 3. Password flags.

test("gpg --passphrase is hidden", () => {
	assert.equal(scrub(`gpg --batch --passphrase ${pw()} -d f.gpg`), "gpg --batch --passphrase <T> -d f.gpg");
	assert.equal(scrub(`gpg --batch --passphrase=${pw()} -d f.gpg`), "gpg --batch --passphrase=<T> -d f.gpg");
	assert.equal(scrub(`gpg --batch --passphrase "${pw()}" -d f.gpg`), 'gpg --batch --passphrase "<T>" -d f.gpg');
});

test("keytool -storepass and -keypass are hidden", () => {
	assert.equal(scrub(`keytool -list -keystore app.jks -storepass ${pw()}`), "keytool -list -keystore app.jks -storepass <T>");
	assert.equal(
		scrub(`keytool -genkeypair -alias app -keystore app.jks -storepass ${pw()} -keypass ${pw()} -validity 365`),
		"keytool -genkeypair -alias app -keystore app.jks -storepass <T> -keypass <T> -validity 365",
	);
});

test("ssh-keygen -N is hidden", () => {
	assert.equal(scrub(`ssh-keygen -t ed25519 -N ${pw()} -f id_deploy`), "ssh-keygen -t ed25519 -N <T> -f id_deploy");
	assert.equal(scrub(`ssh-keygen -t ed25519 -f id_deploy -N '${pw()}'`), "ssh-keygen -t ed25519 -f id_deploy -N '<T>'");
});

test("--password is hidden as before", () => {
	assert.equal(scrub(`deploy --password ${pw()} --host db1`), "deploy --password <T> --host db1");
});

test("-N of another command is kept", () => {
	kept(`mytool -N ${pw()} -f out.txt`);
	kept(`tar -c -N ${pw()} -f out.tar src`);
	kept("ssh -N -L 8080:localhost:80 bastion-east-2");
	kept(`ssh-keygen -l -f id_deploy; mytool -N ${pw()}`);
});

test("a flag that takes no password on the command line is kept", () => {
	kept('ssh-keygen -t ed25519 -N "" -f id_deploy');
	kept("gpg --batch --passphrase-file /run/gpg/pass.txt -d f.gpg");
	kept("gpg --batch --passphrase-fd 0 -d f.gpg");
	kept("gpg --batch --passphrase $GPG_PASSPHRASE -d f.gpg");
	kept("keytool -list -keystore app.jks -storepass:env STORE_PW");
	kept("keytool -list -keystore app.jks -storepass $STORE_PW");
});

// 4. A quote inside a quoted password value.

test("a backslash-escaped quote does not cut a JSON password", () => {
	const [a, b] = [pw(), pw()];
	const out = scrubSecrets(`{"password":"${a}\\"${b}"}`, cfg);
	assert.ok(!out.includes(a), "the part before the quote leaked");
	assert.ok(!out.includes(b), "the part after the quote leaked");
	assert.equal(scrub(`{"password":"${a}\\"${b}"}`), '{"password":"<T>"}');
	assert.equal(scrub(`{"password": "${pw()}\\"${pw()}", "user": "deploy"}`), '{"password": "<T>", "user": "deploy"}');
	assert.equal(scrub(`{"password":"\\"${pw()}\\"","user":"deploy"}`), '{"password":"<T>","user":"deploy"}');
	assert.equal(scrub(`db_password = '${pw()}\\'${pw()}'`), "db_password = '<T>'");
});

test("the same JSON inside a JSON string is hidden whole too", () => {
	const [a, b] = [pw(), pw()];
	const inner = JSON.stringify({ user: "deploy", password: `${a}"${b}` });
	const line = JSON.stringify({ output: inner });
	const out = scrubSecrets(line, cfg);
	assert.ok(!out.includes(a) && !out.includes(b), "a part of the password leaked");
	assert.equal(scrub(line), '{"output":"{\\"user\\":\\"deploy\\",\\"password\\":\\"<T>\\"}"}');
});

test("an escaped backslash before the closing quote still ends the value", () => {
	assert.equal(scrub(`{"password":"${pw()}\\\\","user":"deploy"}`), '{"password":"<T>","user":"deploy"}');
	const line = JSON.stringify({ output: JSON.stringify({ password: `${pw()}\\`, user: "deploy" }) });
	assert.equal(scrub(line), '{"output":"{\\"password\\":\\"<T>\\",\\"user\\":\\"deploy\\"}"}');
});

test("a quote in a later field does not stretch the password", () => {
	assert.equal(scrub(`{"password":"${pw()}","note":"say \\"hi\\" twice"}`), '{"password":"<T>","note":"say \\"hi\\" twice"}');
	assert.equal(scrub(`password: '${pw()}', note: ''`), "password: '<T>', note: ''");
});

test("a value that ends in a backslash, with no later quote on the line, ends at its quote", () => {
	assert.equal(scrub(`DB_PASSWORD='${pw()}\\'`), "DB_PASSWORD='<T>'");
	assert.equal(scrub(`$env:DB_PASSWORD = "${pw()}\\"`), '$env:DB_PASSWORD = "<T>"');
});

test("a doubled quote in a single-quoted YAML password does not cut it", () => {
	const [a, b] = [pw(), pw()];
	const out = scrubSecrets(`password: '${a}''${b}'`, cfg);
	assert.ok(!out.includes(a) && !out.includes(b), "a part of the password leaked");
	assert.equal(scrub(`password: '${a}''${b}'`), "password: '<T>'");
	assert.equal(scrub(`  db_password: '${pw()}'''\n  user: deploy`), "  db_password: '<T>'\n  user: deploy");
});
