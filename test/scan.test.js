import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { githubSource, parseGitHubUrl, scan, toSarif } from "../src/index.js";

const memory = files => ({ name: "demo", list: async () => Object.keys(files).map(path => ({ path, size: files[path].length })), read: async p => files[p] });
const reply = body => ({ ok: true, status: 200, json: async () => body, text: async () => body });

// Stands in for osv.dev, including a second page of results.
const osv = async (url, options) => {
  if (url.endsWith("/vulns/V1")) return reply({ database_specific: { severity: "MODERATE" }, affected: [{ package: { ecosystem: "PyPI", name: "a" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "1.3" }] }] }] });
  if (url.endsWith("/vulns/V2")) return reply({ database_specific: { severity: "CRITICAL" } });
  const { queries } = JSON.parse(options.body);
  return reply({ results: queries.map(q => q.page_token ? { vulns: [{ id: "V2" }] } : q.package.name === "a" ? { vulns: [{ id: "V1" }], next_page_token: "t" } : {}) });
};

test("scans code and dependencies, worst first", async () => {
  const r = await scan(memory({ "requirements.txt": "a==1.2\nb==1\n", "x.py": "shutil.rmtree(p)", "vendor/y.py": "eval(x)" }), { fetcher: osv });
  assert.deepEqual(r.findings.map(f => [f.rule, f.severity]), [["vulnerable-dependency", "Critical"], ["deletes-files", "Medium"]]);
  assert.equal(r.findings[0].code, "V1, V2");
  assert.match(r.findings[0].fix, /1\.3/);
  assert.equal(r.dependenciesChecked, 2);
  assert.equal(r.complete, true);
});

test("a failed dependency check or skipped file marks the scan incomplete", async () => {
  const files = { "requirements.txt": "a==1.2", "x.py": "" };
  assert.equal((await scan(memory(files), { fetcher: async () => ({ ok: false, status: 500 }) })).complete, false);
  assert.equal((await scan(memory(files), { fetcher: osv, maxFiles: 1 })).complete, false);
});

test("exclude matches whole path parts", async () => {
  const r = await scan(memory({ "test/a.py": "eval(x)", "tests.py": "eval(x)" }), { exclude: ["test"] });
  assert.deepEqual(r.findings.map(f => f.path), ["tests.py"]);
});

test("GitHub URLs", () => {
  assert.deepEqual(parseGitHubUrl("https://github.com/a/b.git"), { owner: "a", repo: "b", ref: undefined });
  assert.deepEqual(parseGitHubUrl("github.com/a/b/tree/feature/x"), { owner: "a", repo: "b", ref: "feature/x" });
  assert.equal(parseGitHubUrl("https://evil.example/github.com/a/b"), null);
  assert.equal(parseGitHubUrl("src"), null);
});

test("the GitHub token only goes to api.github.com", async () => {
  const seen = [];
  const fetcher = async (url, options) => {
    seen.push([new URL(url).host, !!options?.headers?.Authorization]);
    if (url.includes("/git/trees/")) return reply({ tree: [{ type: "blob", path: "a.py", size: 1 }] });
    if (url.includes("/commits/")) return reply({ sha: "abc" });
    return reply(url.includes("raw.") ? "x" : { full_name: "a/b", default_branch: "main" });
  };
  await scan(githubSource({ owner: "a", repo: "b" }, { token: "t", fetcher }), { fetcher });
  assert.deepEqual(new Set(seen.map(String)), new Set(["api.github.com,true", "raw.githubusercontent.com,false"]));
});

test("SARIF output", async () => {
  const run = toSarif(await scan(memory({ "my dir/x.py": "\neval(x)" }))).runs[0];
  assert.equal(run.tool.driver.rules[0].id, "python-eval");
  assert.deepEqual(run.results[0].locations[0].physicalLocation, { artifactLocation: { uri: "my%20dir/x.py" }, region: { startLine: 2 } });
});

test("command line exit codes and terminal safety", () => {
  const dir = mkdtempSync(join(tmpdir(), "maitscan-"));
  writeFileSync(join(dir, "x.py"), "eval(x) \x1b[2J");
  const run = (...args) => spawnSync(process.execPath, [fileURLToPath(new URL("../bin/maitscan.js", import.meta.url)), dir, "--offline", ...args], { encoding: "utf8" });
  assert.equal(run().status, 0);
  assert.ok(!run().stdout.includes("\x1b"));
  assert.equal(run("--fail-on", "high").status, 1);
  assert.equal(run("--fail-on", "critical").status, 0);
  assert.equal(run("--fail-on", "typo").status, 2);
  assert.equal(run("--format", "json", "--exclude", "x.py").stdout.includes('"findings": []'), true);
});
