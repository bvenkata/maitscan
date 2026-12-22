import test from "node:test";
import assert from "node:assert/strict";
import { assess, parseDependencies, scan } from "../src/index.js";

const NOW = Date.parse("2026-12-22");
const good = { license: "MIT", commitDate: "2026-12-01" };
const run = async (files, info = {}, options = {}) => scan({
  name: "a/b", info: { ...good, ...info }, list: async () => Object.keys(files).map(path => ({ path, size: files[path].length })), read: async p => files[p]
}, options);
const status = (a, id) => a.checks.find(c => c.id === id).status;
const osv = severity => async url => ({ ok: true, status: 200, json: async () => url.includes("/vulns/")
  ? { id: "V", database_specific: { severity } } : { results: [{ vulns: [{ id: "V" }] }] } });

test("a clean project passes, and says it is not proof", async () => {
  const a = assess(await run({ "a.js": "let x = 1;" }), "closed", NOW);
  assert.equal(a.verdict, "clear");
  assert.match(a.reason, /not proof/);
});

test("license result depends on the planned use", async () => {
  const table = { MIT: "pass pass pass pass", "LGPL-3.0": "review pass pass pass", "GPL-3.0": "block review pass review", "AGPL-3.0": "block block review review", NOASSERTION: "review review review review", "Odd-1.0": "review review review review" };
  for (const [license, expected] of Object.entries(table)) {
    const r = await run({ "a.js": "" }, { license });
    assert.equal(["closed", "hosted", "internal", "open"].map(use => status(assess(r, use, NOW), "license")).join(" "), expected, license);
  }
  assert.equal(assess(await run({ "a.js": "" }, { license: undefined }), "open", NOW).verdict, "block");
});

test("findings in tests and tooling are listed but do not change the verdict", async () => {
  const files = { "a.py": "x = 1", "tests/t.py": "eval(x)", "test_b.py": "eval(x)", ".github/workflows/c.yml": "on: pull_request_target", "src/FooTest.java": "Runtime.getRuntime().exec(c);" };
  const r = await run(files);
  assert.equal(r.findings.length, 4);
  assert.ok(r.findings.every(f => f.context === "other"));
  assert.equal(assess(r, "closed", NOW).verdict, "clear");
  assert.equal(assess(await run({ "latest.py": "eval(x)" }), "closed", NOW).verdict, "review");
});

test("vulnerable dependencies", async () => {
  const lock = dev => ({ "package-lock.json": JSON.stringify({ packages: { "node_modules/a": { version: "1.0.0", dev } } }) });
  const check = async (dev, severity) => status(assess(await run(lock(dev), {}, { fetcher: osv(severity) }), "closed", NOW), "dependencies");
  assert.equal(await check(false, "CRITICAL"), "block");
  assert.equal(await check(false, "LOW"), "review");
  assert.equal(await check(true, "CRITICAL"), "pass");
});

test("anything that could not be checked prevents a clear verdict", async () => {
  const dep = { "requirements.txt": "a==1.0" };
  const cases = [
    await run(dep, {}, { offline: true }),
    await run(dep, {}, { fetcher: async () => ({ ok: false }) }),
    await run({ "package.json": '{"dependencies":{"a":"^1.0.0"}}' }),
    await run({ "a.js": "", "b.js": "" }, {}, { maxFiles: 1 }),
    await run({ "a.js": "x".repeat(2000) }),
    await run({})
  ];
  for (const [i, r] of cases.entries()) assert.equal(assess(r, "closed", NOW).verdict, "review", `case ${i}`);
  assert.equal(assess(await run({ "package.json": '{"devDependencies":{"a":"^1"}}' }), "closed", NOW).verdict, "clear");
});

test("archived and old projects need review", async () => {
  for (const info of [{ archived: true }, { commitDate: "2024-01-01" }]) assert.equal(status(assess(await run({ "a.js": "" }, info), "closed", NOW), "maintenance"), "review");
});

test("development tools in lockfiles do not block", async () => {
  const uv = '[[package]]\nname = "me"\nversion = "1"\nsource = { editable = "." }\ndependencies = [\n  { name = "a" },\n]\n\n[package.dev-dependencies]\ndev = [\n  { name = "tool" },\n]\n\n[[package]]\nname = "a"\nversion = "1.0"\ndependencies = [\n  { name = "b" },\n]\n\n[[package]]\nname = "b"\nversion = "1.0"\n\n[[package]]\nname = "tool"\nversion = "1.0"\n';
  assert.equal(parseDependencies("uv.lock", uv).map(d => `${d.name}:${d.dev}`).join(" "), "a:false b:false tool:true");
  const poetry = '[[package]]\nname = "a"\nversion = "1.0"\ngroups = ["main", "dev"]\n\n[[package]]\nname = "tool"\nversion = "1.0"\ngroups = ["dev"]\n';
  assert.equal(parseDependencies("poetry.lock", poetry).map(d => `${d.name}:${d.dev}`).join(" "), "a:false tool:true");
  const yarn = { "yarn.lock": 'a@^1:\n  version "1.0.0"\n' };
  assert.equal(status(assess(await run(yarn, {}, { fetcher: osv("CRITICAL") }), "closed", NOW), "dependencies"), "review");
  const malicious = async url => ({ ok: true, status: 200, json: async () => url.includes("/vulns/") ? {} : { results: [{ vulns: [{ id: "MAL-1" }] }] } });
  assert.equal(status(assess(await run(yarn, {}, { fetcher: malicious }), "closed", NOW), "dependencies"), "block");
});
