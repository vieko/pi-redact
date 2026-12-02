// pi-redact#20: two more places for a password-like key: right after a quote
// with a bare value (`echo 'password=sunflower' > f`), and right after an
// opening brace (`{password: sunflower, user: x}`).
// The values are fake and low in entropy on purpose: a plain word
// (`sunflower`), a word and a digit (`tulip10`), and the shape
// `Blue-Heron-77`. A random-looking value is often hidden by another rule,
// and the case would pass for the wrong reason. `short()` and `pw()` build a
// new value at each call, so a value hidden by an earlier case cannot make a
// later one pass. `word()` walks a short list: a plain word under 12 letters
// is never hidden again where it turns up later, so it may come back.
import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfig } from "../extensions/pi-redact.ts";
import { hiddenByKey, restore, scrubSecrets } from "../src/detect.ts";

const cfg = buildConfig({});
const WORDS = ["sunflower", "marigold", "lavender", "primrose", "foxglove", "bluebell", "snowdrop", "hollyhock", "larkspur", "buttercup", "goldenrod"];
const FLOWERS = ["tulip", "daisy", "aster", "lilac", "poppy", "pansy", "peony"];
const COLORS = ["Blue", "Teal", "Grey", "Rose", "Jade", "Plum", "Gold"];
const BIRDS = ["Heron", "Finch", "Robin", "Egret", "Crane", "Stork", "Wren", "Swift", "Raven", "Quail", "Snipe"];
let made = 0;
/** The next plain word: `sunflower`, `marigold`, ... */
const word = (): string => WORDS[made++ % WORDS.length]!;
/** The next word with a number: `tulip10`, `daisy11`, ... The number makes each one new. */
const short = (): string => {
	const n = made++;
	return FLOWERS[n % FLOWERS.length]! + (10 + (n % 90));
};
/** The next fake password: `Blue-Heron-10`, `Teal-Finch-11`, ... The number makes each one new. */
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

// 1. The key right after a quote, with a bare value.

test("a bare password after a quoted `password=` is hidden", () => {
	assert.equal(scrub("echo 'password=sunflower' > f"), "echo 'password=<T>' > f");
	assert.equal(scrub(`echo "password=${word()}" >> f`), 'echo "password=<T>" >> f');
	assert.equal(scrub(`echo 'password=${short()}'`), "echo 'password=<T>'");
	assert.equal(scrub("echo 'password=hunter2' > f"), "echo 'password=<T>' > f");
	assert.equal(scrub(`echo 'password=${pw()}' > f`), "echo 'password=<T>' > f");
	assert.equal(scrub(`echo 'db_password=${word()}' >> .env\nnext line`), "echo 'db_password=<T>' >> .env\nnext line");
	assert.equal(scrub(`echo "DB_PASSWORD=${word()}" >> .env`), 'echo "DB_PASSWORD=<T>" >> .env');
	assert.equal(scrub(`echo 'PGPASSWORD=${word()}' >> .env`), "echo 'PGPASSWORD=<T>' >> .env");
	assert.equal(scrub(`kubectl create secret generic db --from-literal="password=${word()}"`), 'kubectl create secret generic db --from-literal="password=<T>"');
});

test("after a quoted `password=` the value ends at a blank, `&`, `;` or `,`", () => {
	assert.equal(scrub(`curl -d 'password=${word()}&user=deploy' https://example.com/login`), "curl -d 'password=<T>&user=deploy' https://example.com/login");
	assert.equal(scrub(`curl -d "password=${short()}&user=deploy" https://example.com/login`), 'curl -d "password=<T>&user=deploy" https://example.com/login');
	assert.equal(scrub(`echo 'password=${word()} user=deploy' > f`), "echo 'password=<T> user=deploy' > f");
	assert.equal(scrub(`conn = "Password=${word()};Server=db1"`), 'conn = "Password=<T>;Server=db1"');
	assert.equal(scrub(`opts = 'password=${word()},user=deploy'`), "opts = 'password=<T>,user=deploy'");
});

test("a bare value after another quoted key is hidden when it runs to the closing quote", () => {
	assert.equal(scrub(`echo 'DB_PASS=${word()}' >> .env`), "echo 'DB_PASS=<T>' >> .env");
	assert.equal(scrub(`echo "SECRET_KEY=${word()}" >> .env`), 'echo "SECRET_KEY=<T>" >> .env');
	assert.equal(scrub(`echo 'api_key=${word()}' > f`), "echo 'api_key=<T>' > f");
	assert.equal(scrub(`echo 'secret=${short()}' > f`), "echo 'secret=<T>' > f");
	assert.equal(scrub(`echo 'pass=${short()}' > f`), "echo 'pass=<T>' > f");
	assert.equal(scrub(`echo 'db_pwd=${short()}' > f`), "echo 'db_pwd=<T>' > f");
	assert.equal(scrub(`curl --data-urlencode "client_secret=${word()}" https://example.com/token`), 'curl --data-urlencode "client_secret=<T>" https://example.com/token');
});

test("a quoted `password: x` and `password = x` are hidden when the value runs to the closing quote", () => {
	assert.equal(scrub("echo 'password: sunflower' >> config.yml"), "echo 'password: <T>' >> config.yml");
	assert.equal(scrub(`echo "password: ${short()}" >> config.yml`), 'echo "password: <T>" >> config.yml');
	assert.equal(scrub(`echo 'db_password: ${pw()}' >> config.yml`), "echo 'db_password: <T>' >> config.yml");
	assert.equal(scrub(`echo 'password = ${word()}' >> my.cnf`), "echo 'password = <T>' >> my.cnf");
	assert.equal(scrub(`echo "secret = ${short()}" >> app.ini`), 'echo "secret = <T>" >> app.ini');
	assert.equal(scrub(`curl -H 'X-Api-Key: ${short()}' https://example.com/v1/items`), "curl -H 'X-Api-Key: <T>' https://example.com/v1/items");
});

test("the same inside a JSON string, and an escape before the closing quote stays outside", () => {
	assert.equal(scrub(`{"command":"echo 'password=${word()}' > f"}`), `{"command":"echo 'password=<T>' > f"}`);
	assert.equal(scrub(`{"command":"echo \\"password=${word()}\\" > f"}`), `{"command":"echo \\"password=<T>\\" > f"}`);
	assert.equal(scrub(`{"command":"echo \\"DB_PASS=${word()}\\" >> .env"}`), `{"command":"echo \\"DB_PASS=<T>\\" >> .env"}`);
	assert.equal(scrub(`printf 'password=${word()}\\n' > f`), "printf 'password=<T>\\n' > f");
	assert.equal(scrub(`printf 'DB_PASS=${word()}\\n' >> .env`), "printf 'DB_PASS=<T>\\n' >> .env");
	assert.equal(scrub(`{"command":"printf 'DB_PASS=${word()}\\\\n' >> .env"}`), `{"command":"printf 'DB_PASS=<T>\\\\n' >> .env"}`);
});

test("the placeholder after a quoted key holds the value and nothing else", () => {
	for (const [head, tail] of [
		["echo 'password=", "' > f"],
		['{"command":"echo \\"password=', '\\" > f"}'],
		["printf 'DB_PASS=", "\\n' >> .env"],
		["curl -d 'password=", "&user=deploy'"],
	] as const) {
		const value = short();
		const out = scrubSecrets(head + value + tail, cfg);
		assert.equal(out.replace(TAG, "<T>"), `${head}<T>${tail}`);
		const tag = out.slice(head.length, out.length - tail.length);
		assert.equal(restore(tag), value);
		assert.ok(hiddenByKey(tag));
	}
});

// The hex digits of a placeholder made `'DB_PASS=[REDACTED-...]'` look like a
// generated password to a later pass, which then hid the key with it. That
// depends on the digits, so many values are tried. The last line is not a new
// form: `&pwd=` was read before this change, and lost its key the same way.
test("the key stays on screen beside its placeholder, whatever the placeholder", () => {
	for (let i = 0; i < 40; i++) {
		assert.equal(scrub(`echo 'DB_PASS=${short()}' >> .env`), "echo 'DB_PASS=<T>' >> .env");
		assert.equal(scrub(`echo 'pass=${short()}' >> .env`), "echo 'pass=<T>' >> .env");
		assert.equal(scrub(`echo 'API_KEY=${word()}${i}' >> .env`), "echo 'API_KEY=<T>' >> .env");
		assert.equal(scrub(`echo 'a&pwd=${short()}' > f`), "echo 'a&pwd=<T>' > f");
	}
});

test("a format, an interpolation or a variable after a quoted key is kept", () => {
	kept("printf 'password=%s\\n' \"$PW\" > f");
	kept('fmt.Sprintf("password=%s", pw)');
	kept('"password=%(pw)s" % args');
	kept('print(f"password={password!r}")');
	kept('print(f"password={pw}")');
	kept('"password={}".format(pw)');
	kept('echo "password=$PW" > f');
	kept('echo "password=${PW}" > f');
	kept('echo "password=$(pass show db)" > f');
	kept('echo "password=`cat /run/secrets/db`" > f');
	kept('"password=#{pw}"');
	kept('"password=\\(pw)"');
	kept("echo 'password=<password>' > f");
	kept("echo 'password=***' > f");
	kept('echo "DB_PASS=$DB_PASS" >> .env');
	kept("echo 'password: <password>' >> config.yml");
	kept('echo "password: $PW" >> config.yml');
});

test("a string that ends at the `=`, or goes on in code, is kept", () => {
	kept("'password=' + pw");
	kept('"password=" + pw + "&user=" + user');
	kept("const body = 'password=' + encodeURIComponent(pw)");
	kept('print("password: " + pw)');
	kept("grep 'password=' config.ini");
	kept("echo 'password=' > f");
	kept("echo 'password=ab' > f");
});

test("a pattern or a bound parameter after a quoted key is kept", () => {
	kept("grep 'password=.*' config.ini");
	kept("grep -E 'password=.+' config.ini");
	kept('grep -E "password=[^&]+" access.log');
	kept("rg 'password=\\S+' logs");
	kept('re.compile(r"password=(\\S+)")');
	kept("sed -E 's/x/y/' | grep 'secret=[a-z]+'");
	kept('users.where("password=:password", pw)');
	kept('cmd.CommandText = "password=@password"');
});

test("a `:` with no blank after it in a string is kept", () => {
	kept("sort: ['password:asc', 'name:desc']");
	kept('scopes: ["secret:read", "secret:write"]');
	kept('case "apiKey:header":');
	kept('names = { "--password:env" }');
	kept(`'password:${word()}'`);
});

test("prose in a string after a quoted key is kept", () => {
	kept('"password: see the vault"');
	kept("'password: must be at least 12 characters'");
	kept('"Password: required"');
	kept('"secret: one per tenant"');
	kept(`echo 'DB_PASS=${word()} is the old one' > note.txt`);
	kept(`"secret=${word()} ${word()}"`);
	kept(`'password: ${word()} ${word()}'`);
});

test("another key, a count or a status after a quote is kept", () => {
	kept(`echo 'username=${word()}' > f`);
	kept(`echo "host=${word()}" > f`);
	kept(`echo 'compass=${short()}' > f`);
	kept(`echo 'password_hint=${word()}' > f`);
	kept(`echo 'publishable_key=${word()}' > f`);
	kept('echo "pass=120 fail=0"');
	kept("echo 'pass=120'");
	kept("echo 'pass=ok'");
});

test("the quoted forms read before this change are hidden as before", () => {
	assert.equal(scrub(`echo 'password="${pw()}"' > f`), "echo 'password=\"<T>\"' > f");
	assert.equal(scrub(`echo 'user=deploy password=${pw()}' > f`), "echo 'user=deploy password=<T>' > f");
	assert.equal(scrub(`curl -d 'user=deploy&password=${pw()}' https://example.com/login`), "curl -d 'user=deploy&password=<T>' https://example.com/login");
	assert.equal(scrub(`{"password": "${pw()}"}`), '{"password": "<T>"}');
});

// 2. The key right after an opening brace.

test("a password after `{password:` is hidden, before a `,` or the closing brace", () => {
	assert.equal(scrub("{password: sunflower, user: x}"), "{password: <T>, user: x}");
	assert.equal(scrub("{ password: sunflower }"), "{ password: <T> }");
	assert.equal(scrub("{password: sunflower}"), "{password: <T>}");
	assert.equal(scrub("{ password: hunter2, user: deploy }"), "{ password: <T>, user: deploy }");
	assert.equal(scrub(`{password: ${short()}, user: x}`), "{password: <T>, user: x}");
	assert.equal(scrub(`{ password: ${word()}, user: x }`), "{ password: <T>, user: x }");
	assert.equal(scrub(`{password: ${pw()}, user: x}`), "{password: <T>, user: x}");
	assert.equal(scrub(`{ password : ${word()} , user: x }`), "{ password : <T> , user: x }");
	assert.equal(scrub(`{password:${short()},user:x}`), "{password:<T>,user:x}");
	assert.equal(scrub("{password: Welcome1, user: x}"), "{password: <T>, user: x}");
	assert.equal(scrub("{ password: Sunflower }"), "{ password: <T> }");
});

test("a flow map later on a line, in a list or inside another map is hidden", () => {
	assert.equal(scrub(`db: {password: ${word()}, user: x}`), "db: {password: <T>, user: x}");
	assert.equal(scrub(`  - {password: ${word()}, user: x}\n  - {user: y}`), "  - {password: <T>, user: x}\n  - {user: y}");
	assert.equal(scrub(`creds: { db_password: ${short()} }\r\nnext line`), "creds: { db_password: <T> }\r\nnext line");
	assert.equal(scrub(`{db: {password: ${word()}}, cache: {host: c1}}`), "{db: {password: <T>}, cache: {host: c1}}");
	assert.equal(scrub(`[{password: ${word()}, user: x}, {user: y}]`), "[{password: <T>, user: x}, {user: y}]");
	assert.equal(scrub(`login failed for {password: ${short()}, user: x} at 10:02`), "login failed for {password: <T>, user: x} at 10:02");
	assert.equal(scrub(`{"content":"db: {password: ${word()}, user: x}\\n"}`), '{"content":"db: {password: <T>, user: x}\\n"}');
});

test("the other password-like keys are hidden after a brace too", () => {
	assert.equal(scrub(`{secret: ${word()}, id: 7}`), "{secret: <T>, id: 7}");
	assert.equal(scrub(`{ api_key: ${short()} }`), "{ api_key: <T> }");
	assert.equal(scrub(`{apiKey: ${short()}, region: eu}`), "{apiKey: <T>, region: eu}");
	assert.equal(scrub(`{ passphrase: ${word()} }`), "{ passphrase: <T> }");
	assert.equal(scrub(`{db_pass: ${short()}, user: x}`), "{db_pass: <T>, user: x}");
	assert.equal(scrub(`{pass: ${short()}, user: x}`), "{pass: <T>, user: x}");
});

test("`{password=x}`, a map as Java prints it, is hidden", () => {
	assert.equal(scrub("{password=sunflower, user=x}"), "{password=<T>, user=x}");
	assert.equal(scrub(`{password=${short()}}`), "{password=<T>}");
	assert.equal(scrub(`params={password=${word()}, username=deploy}`), "params={password=<T>, username=deploy}");
	assert.equal(scrub(`{client_secret=${short()}, grant_type=password}`), "{client_secret=<T>, grant_type=password}");
});

test("the brace that closes the map stays outside the placeholder", () => {
	const value = short();
	const head = "{user: {password: ";
	const out = scrubSecrets(`${head}${value}}}`, cfg);
	assert.equal(out.replace(TAG, "<T>"), `${head}<T>}}`);
	assert.equal(restore(out.slice(head.length, -2)), value);
	assert.ok(hiddenByKey(out.slice(head.length, -2)));
	assert.equal(scrub(`{password: ${word()}} # prod`), "{password: <T>} # prod");
});

test("a later password-like key in the same map is hidden too", () => {
	assert.equal(scrub(`{password: ${pw()}, secret: ${pw()}}`), "{password: <T>, secret: <T>}");
	assert.equal(scrub(`{password: ${word()}, user: x, api_key: ${pw()}}`), "{password: <T>, user: x, api_key: <T>}");
});

// The brief: prose after `{password:` is read as it is after `password:` at
// the start of a line. Two words are prose there, and so is a stand-in.
test("prose after `{password:` is kept, as it is at the start of a line", () => {
	kept("{password: see below}");
	kept("password: see below");
	kept("{password: see the vault, user: deploy}");
	kept("{ password: at least 12 characters }");
	kept("{password: required}");
	kept("password: required");
	kept("{ password: optional, user: required }");
	kept("{password: (optional)}");
});

test("a variable or a placeholder after `{password:` is kept", () => {
	kept("{password: $DB_PASS, user: x}");
	kept("{password: ${DB_PASS}, user: x}");
	kept("{password: <password>, user: x}");
	kept("{ password: ******** }");
	kept("{password: {{ db_password }}, user: x}");
	kept("{password: ${{ secrets.DB_PASSWORD }}}");
	kept("{password: !vault db_password, user: x}");
});

test("a shell expansion is kept", () => {
	kept('echo "${DB_PASSWORD:-changeme}"');
	kept(`: "\${PASSWORD:=${short()}}"`);
	kept('export SECRET="${SECRET:?must be set}"');
	kept(`POSTGRES_PASSWORD: \${POSTGRES_PASSWORD:-${word()}}`);
});

test("a JavaScript object with a name as the value is kept", () => {
	kept("{ password: pass, user: name }");
	kept("{ password: pwd }");
	kept("login({ password: hash, user })");
	kept("const row = { password: hashed, email }");
	kept("{ password: value }");
	kept("{ secret: key }");
	kept("{ apiKey: credential }");
	kept("{ password: hashedPassword, user }");
	kept("{ apiKey: resolvedKey }");
	kept("const ai = new GoogleGenAI({apiKey: GEMINI_API_KEY});");
	kept("{ password: PASSWORD }");
	kept("{ password: user_password }");
	kept("%User{hashed_password: hashed_password}");
	kept("{ confirmPassword: _confirmPassword, ...rest }");
	kept("put :update, params: { current_password: @password }");
	kept("route: { password: :reset }");
	kept("{ password, user }");
	kept("{ password }");
});

test("an expression, a call, a type or a literal after `{password:` is kept", () => {
	kept("{ password: req.body.password, user }");
	kept("{apiKey:options?.apiKey,env:options?.env}");
	kept("{apiKey:provider??apiKey}");
	kept("{ password: hash(pw, salt), user }");
	kept("{ password: await hash(pw) }");
	kept("{ password: users[0].password }");
	kept("{ password: z.string().min(8), user: z.string() }");
	kept("{ password: String, required: true }");
	kept("type Login = { password: string; user: string }");
	kept("type Login = { password: Hash; role: Role }");
	kept("{ password: null }");
	kept("select: { password: true, email: true }");
	kept("{ password: 0 }");
	kept("{ pass: 12, fail: 0 }");
	kept("{ pass: true }");
});

test("an assignment in a block of code is kept", () => {
	kept("if (!password) { password = fallback }");
	kept(`else { secret = ${short()} }`);
	kept(`{ password = ${word()}, user = x }`);
});

test("the brace of a destructuring is kept", () => {
	kept("const { password: plain, ...rest } = body");
	kept("const { password: omitted, ...safe } = user;");
	kept("let { secret: current } = store");
	kept("  const { apiKey: stored2 } = await load()");
});

test("another key after a brace is kept", () => {
	kept(`{username: ${word()}, host: db1}`);
	kept(`{ host: ${short()} }`);
	kept(`{password_hint: ${word()}}`);
	kept(`{compass: ${short()}}`);
	kept(`{ publishable_key: ${short()} }`);
});

// Not covered, on purpose (see the pull request): `[` and `(` open code more
// often than data, and a plain name before the brace that closes a list has
// been read as code since #24.
test("a key after `[` or `(`, and a plain name later in a list, are kept as before", () => {
	kept(`[password: ${word()}]`);
	kept(`[password: ${word()}, user: x]`);
	kept(`(password: ${word()})`);
	kept("login(password: pass, user: name)");
	kept("(password: string, user: string) => {");
	kept(`{user: x, password: ${word()}}`);
	kept("const body = { user: name, password: pass }");
});

// Timing. QUOTE_BARE starts once per quote and BRACE_PASSWORD once per brace,
// and every repeat in them is bounded, so a line of quotes, braces, keys or
// blanks costs a fixed amount per start. A pattern that starts again at each
// trigger takes seconds on a line of this length, and a linear one a few ms,
// so the limit is fixed and not raised by REDACT_PERF_LIMIT_MS (that is for
// the 8 MB cases).

test("a long line that repeats the new shapes stays fast", () => {
	const size = 50_000;
	const limit = 1_000;
	const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
	const units = [
		"'password=sunflower' ",
		'"password=sunflower" ',
		"'password=sunflower&user=x' ",
		"'password=sunflower",
		"'password=",
		"'password",
		"'password ",
		"'password = ",
		"'password: sunflower' ",
		"'password: ",
		"'DB_PASS=sunflower' ",
		"'DB_PASS=sunflower ",
		"'db_pass",
		"'password=%s' ",
		"'password=sunflower\\n' ",
		'\\"password=sunflower\\" ',
		"'password=sunflower\\",
		"'a_",
		"'a.",
		"'a",
		"'",
		'"',
		"'\"",
		"' ",
		"\\",
		"'\\",
		"{password: sunflower, user: x} ",
		"{ password: sunflower } ",
		"{password: sunflower}",
		"{password=sunflower, user=x} ",
		"{password: sunflower",
		"{password: sunflower ",
		"{password: see below} ",
		"{password: ",
		"{password:",
		"{password",
		"{ password ",
		"{ db_pass: ",
		"{a_",
		"{a.",
		"{a",
		"{ ",
		"{",
		"{}",
		"${password:-x} ",
		"const { password: plain } = x; ",
		"password",
		"password: ",
		"a_",
		" ",
		"\t",
	];
	const heads = ["", "'", '"', "'password=", "'DB_PASS=", "{", "{ ", "{password: ", "{password: sunflower"];
	for (const unit of units) {
		for (const head of heads) {
			const text = head + fill(unit);
			let best = Number.POSITIVE_INFINITY;
			for (let run = 0; run < 3 && best >= limit; run++) {
				const t0 = performance.now();
				scrubSecrets(text, cfg);
				best = Math.min(best, Math.round(performance.now() - t0));
			}
			assert.ok(best < limit, `${JSON.stringify(unit)} repeated to ${text.length} characters took ${best} ms`);
		}
	}
});
