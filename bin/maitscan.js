#!/usr/bin/env node
import { appendFile, readFile, writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { RULES, SEVERITIES, USES, assess, githubSource, localSource, parseGitHubUrl, scan, toSarif } from "../src/index.js";
import { toSummary } from "../src/summary.js";

const HELP = `Usage: maitscan [folder or GitHub URL] [options]

Scans the current folder when no target is given. Scanned code is never run.

  --format <text|json|sarif>   Report format (default: text)
  --output <file>              Write the report to a file
  --summary <file>             Also add a short Markdown report to a file
  --fail-on <severity|none>    Exit 1 on findings at or above critical, high,
                               medium or low (default: none). Exits 2 if the
                               scan was incomplete.
  --exclude <path>             Skip a file or folder; can be repeated
  --use <closed|hosted|internal|open>
                               How you plan to use a GitHub project, for its
                               license check (default: closed)
  --offline                    Skip the dependency check (nothing is sent out)
  --rules                      List all rules
  --version                    Show the version
  --help                       Show this help

Set GITHUB_TOKEN to raise GitHub's rate limit when scanning a URL.`;

// Repo content is untrusted: strip control characters so it cannot drive the terminal.
const clean = text => String(text).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, " ");

function toText(r) {
  const count = s => r.findings.filter(f => f.severity === s).length;
  const lines = [`MaitScan: ${clean(r.name)}`, ""];
  if (r.assessment) {
    lines.push(`${r.assessment.title}. ${r.assessment.reason}`, `Planned use: ${USES[r.assessment.use]}`, "");
    for (const c of r.assessment.checks) lines.push(`  ${c.status.padEnd(8)} ${c.label}: ${clean(c.summary)}`);
    lines.push("");
  }
  if (r.connections.length) lines.push(`Outside servers named in the code: ${r.connections.map(c => clean(c.host)).join(", ")}`, "");
  for (const f of r.findings) lines.push(
    `[${f.severity}] ${clean(f.title)} (${f.rule})${f.context === "other" ? " [tests, docs or tooling]" : ""}`,
    `  at ${clean(f.path)}${f.line ? ":" + f.line : ""}`,
    `  > ${clean(f.code)}`,
    `  Fix: ${clean(f.fix)}`, "");
  lines.push(r.findings.length
    ? `${r.findings.length} findings to review: ${SEVERITIES.map(s => `${count(s)} ${s.toLowerCase()}`).join(", ")}`
    : "No issues matched these checks.");
  lines.push(`${r.filesScanned} files and ${r.dependenciesChecked} dependencies checked. This does not prove the code is secure, and some findings may be false alarms.`);
  for (const n of r.notes) lines.push(`Note: ${clean(n)}`);
  return lines.join("\n");
}

async function main() {
  const { values: opt, positionals } = parseArgs({ allowPositionals: true, options: {
    format: { type: "string", default: "text" }, output: { type: "string" }, summary: { type: "string" },
    "fail-on": { type: "string", default: "none" }, exclude: { type: "string", multiple: true, default: [] },
    use: { type: "string", default: "closed" }, offline: { type: "boolean" }, rules: { type: "boolean" }, version: { type: "boolean" }, help: { type: "boolean", short: "h" }
  } });
  if (opt.help) return console.log(HELP);
  if (opt.version) return console.log(JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8")).version);
  if (opt.rules) return RULES.forEach(r => console.log(`${r.id.padEnd(26)} ${r.severity.padEnd(9)} ${r.title}`));
  if (positionals.length > 1) throw new Error("Give one folder or GitHub URL.");
  if (!["text", "json", "sarif"].includes(opt.format)) throw new Error("--format must be text, json or sarif.");
  if (!Object.hasOwn(USES, opt.use)) throw new Error("--use must be closed, hosted, internal or open.");
  const threshold = SEVERITIES.findIndex(s => s.toLowerCase() === opt["fail-on"].toLowerCase());
  if (threshold < 0 && opt["fail-on"] !== "none") throw new Error("--fail-on must be critical, high, medium, low or none.");

  const target = positionals[0] || ".";
  const remote = parseGitHubUrl(target);
  if (!remote && /^https?:/i.test(target)) throw new Error("Only GitHub URLs are supported. Clone the repo and scan the folder instead.");
  const result = await scan(remote ? githubSource(remote, { token: process.env.GITHUB_TOKEN }) : localSource(target), {
    offline: opt.offline,
    exclude: opt.exclude.map(e => e.replace(/^\.\//, "")),
    // Someone else's repo must not be able to silence its own findings.
    allowIgnore: !remote,
    onProgress: process.stderr.isTTY ? t => process.stderr.write(`\r\x1b[K${t}`) : undefined
  });
  if (process.stderr.isTTY) process.stderr.write("\r\x1b[K");

  if (result.info) result.assessment = assess(result, opt.use);

  const report = opt.format === "text" ? toText(result) : JSON.stringify(opt.format === "sarif" ? toSarif(result) : result, null, 2);
  if (opt.output) { await writeFile(opt.output, report + "\n"); console.log(`Report written to ${opt.output} (${result.findings.length} findings).`); }
  else console.log(report);

  if (opt.summary) await appendFile(opt.summary, toSummary(result));

  if (threshold >= 0) {
    if (result.findings.some(f => SEVERITIES.indexOf(f.severity) <= threshold)) process.exitCode = 1;
    else if (!result.complete) { console.error("Scan incomplete, so it cannot pass: " + clean(result.notes.join(" "))); process.exitCode = 2; }
  }
}

main().catch(err => { console.error("maitscan: " + clean(err.message)); process.exitCode = 2; });
