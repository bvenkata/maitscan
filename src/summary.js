// A short Markdown report for the GitHub Actions run page.
import { SEVERITIES } from "./scan.js";

// Repo content is untrusted: every character that could start Markdown or HTML becomes an entity.
const plain = text => String(text).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, " ")
  .replace(/[^\p{L}\p{N} .,/-]/gu, c => `&#${c.codePointAt(0)};`);

export function toSummary(result, limit = 50) {
  const count = s => result.findings.filter(f => f.severity === s).length;
  const lines = ["## MaitScan", "", `| ${SEVERITIES.join(" | ")} |`, `|${" --- |".repeat(SEVERITIES.length)}`, `| ${SEVERITIES.map(count).join(" | ")} |`, ""];
  if (result.findings.length) {
    lines.push("| Severity | Issue | Where | Fix |", "| --- | --- | --- | --- |");
    for (const f of result.findings.slice(0, limit)) lines.push(
      `| ${f.severity} | ${plain(f.title)} | ${plain(f.path)}${f.line ? ":" + f.line : ""} | ${plain(f.fix)} |`);
    if (result.findings.length > limit) lines.push("", `${result.findings.length - limit} more in the full report.`);
  } else lines.push("No issues matched these checks.");
  lines.push("", `${result.filesScanned} files and ${result.dependenciesChecked} dependencies checked. Some findings may be false alarms, and a clean report does not prove the code is secure.`);
  for (const n of result.notes) lines.push("", `Note: ${plain(n)}`);
  return lines.join("\n") + "\n";
}
