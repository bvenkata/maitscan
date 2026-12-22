import test from "node:test";
import assert from "node:assert/strict";
import { RULES, LANGUAGES, SEVERITIES, scanText } from "../src/index.js";
import { EXAMPLES } from "./examples.js";

const hits = (path, line, options) => scanText(path, line, options).findings.map(f => f.rule);

test("rule ids are unique and every rule has an example", () => {
  const ids = RULES.map(r => r.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.deepEqual(Object.keys(EXAMPLES).sort(), [...ids].sort());
});

for (const rule of RULES) test(`rule ${rule.id}`, () => {
  assert.ok(SEVERITIES.includes(rule.severity));
  if (rule.languages !== "*") for (const l of rule.languages) assert.ok(LANGUAGES[l], `unknown language ${l}`);
  assert.ok(!rule.pattern.global, "a global pattern keeps state between lines");
  const [path, bad, good] = EXAMPLES[rule.id];
  assert.ok(hits(path, bad).includes(rule.id), `should match: ${bad}`);
  assert.ok(!hits(path, good).includes(rule.id), `should not match: ${good}`);
});

test("no pattern is slow on long hostile lines", () => {
  const seeds = ["a", " ", "(", '"', "curl ", "password", "exec.Command(", "select ", "FROM ", "ADD --a ", "${{", "cidr_blocks=", "postgres://", "`", "system(\"", "curl -"];
  for (const rule of RULES) for (const s of seeds) {
    const line = s.repeat(1000).slice(0, 1000), start = performance.now();
    rule.pattern.test(line);
    assert.ok(performance.now() - start < 200, `${rule.id} is slow on ${JSON.stringify(s)}`);
  }
});

test("comments are skipped, except for secrets", () => {
  assert.deepEqual(hits("a.py", "# os.system(cmd)"), []);
  assert.deepEqual(hits("a.js", "// eval(x)"), []);
  assert.deepEqual(hits("a.py", "# " + EXAMPLES["secret-aws-key"][1]), ["secret-aws-key"]);
});

test("a secret is never shown, even by another rule on the same line", () => {
  const secret = EXAMPLES["secret-github-token"][1];
  const { findings } = scanText("a.py", `os.system("curl -H ${secret}")`);
  assert.equal(findings.length, 2);
  assert.ok(!JSON.stringify(findings).includes(secret));
});

test("ignore comments work only when allowed", () => {
  const line = "eval(x) # maitscan-ignore: python-eval";
  assert.deepEqual(hits("a.py", line), ["python-eval"]);
  assert.deepEqual(hits("a.py", line, { allowIgnore: true }), []);
});

test("common false alarms stay quiet", () => {
  for (const url of ["mysql://user:password@host/db", "redis://user:pass@host"]) assert.deepEqual(hits("a.py", `# ${url}`), []);
  assert.deepEqual(hits("a.py", 'github_token_env = "MY_GITHUB_TOKEN"'), []);
  assert.deepEqual(hits("a.py", 'password = "summer_2024x"'), ["secret-hardcoded"]);
  assert.deepEqual(hits("a.js", 'token: "string.xml",'), []);
  assert.deepEqual(hits("a.rb", 'get "forgot_password" => "password_resets#forgot_password"'), []);
  assert.deepEqual(hits("a.html", "<p>Avoid <code>eval()</code></p>"), []);
});
