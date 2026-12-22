// Turns scan results into an answer to "can I use this project?".
// The rules are fixed and explained on the page; there is no hidden score.
// Each check is pass, review, block or unknown (could not be checked).
// Overall: any block wins, then any review or unknown, otherwise clear.

export const USES = {
  closed: "In a closed-source product I distribute",
  hosted: "In a hosted service or website",
  internal: "Inside my organization only",
  open: "In an open-source project"
};

const LICENSE_KINDS = [
  ["permissive", /^(MIT(-0)?|Apache-2\.0|BSD-[\w-]+|0BSD|ISC|Zlib|Unlicense|CC0-1\.0|BSL-1\.0|PostgreSQL|NCSA|WTFPL|Python-2\.0|PSF-2\.0|BlueOak-1\.0\.0|UPL-1\.0|MulanPSL-2\.0)$/],
  ["network", /^(AGPL-|OSL-|EUPL-)/],
  ["weak", /^(LGPL-|MPL-|EPL-|CDDL-|MS-RL)/],
  ["strong", /^GPL-/],
  ["restricted", /^(BUSL-|SSPL-|Elastic-|PolyForm-|CC-BY-NC)/]
];

function licenseCheck(info, use) {
  const id = info.license;
  const make = (status, summary, action) => ({ id: "license", label: "License", status, summary, action });
  if (!id) return make("block", "No license was detected. Without one, you generally have no right to use, copy or change the code.", "Look for license terms in the repo, or ask the owner to add a license.");
  if (id === "NOASSERTION") return make("review", "There is a license file, but GitHub could not match it to a standard license.", "Read the license file and confirm it allows your use.");
  const kind = LICENSE_KINDS.find(([, re]) => re.test(id))?.[0];
  if (kind === "permissive") return make("pass", `${id} is a permissive license that generally allows this use. Follow its terms, such as keeping the copyright notice where required.`);
  if (kind === "restricted") return make("review", `${id} limits some uses and is not a standard open-source license.`, `Confirm that ${id} allows your use, especially commercial use.`);
  if (kind === "weak") return use === "closed"
    ? make("review", `${id} generally allows this, but changes to the licensed code must be shared, and other conditions can apply.`, `Check the ${id} conditions for how you link to, change and distribute the code.`)
    : make("pass", `${id} generally allows this use. If you distribute changed versions of its code, you must share those changes.`);
  if (kind === "strong") return {
    closed: () => make("block", `${id} generally requires a product that includes this code to be released under the same license.`, "Choose an alternative, ask the owner for a commercial license, or get legal advice."),
    hosted: () => make("review", `${id} is generally not triggered by hosting alone, but it is by sending the code to users, such as in browser scripts or apps.`, `Confirm that no ${id} code is sent to your users.`),
    internal: () => make("pass", `${id} generally allows internal use. Its sharing terms apply if you distribute the code outside your organization.`),
    open: () => make("review", `${id} generally requires your combined project to use a compatible license.`, `Check that your project's license is compatible with ${id}.`)
  }[use]();
  if (kind === "network") return use === "closed" || use === "hosted"
    ? make("block", `${id} generally requires sharing your source code, even when users only reach the software over a network.`, "Choose an alternative, ask the owner for a commercial license, or get legal advice.")
    : make("review", `${id} has sharing terms that can apply even to network use.`, `Check the ${id} terms against your plans.`);
  return make("review", `${id} is not a license this tool knows.`, `Read ${id} and confirm it allows your use.`);
}

const plural = (n, one, many = one + "s") => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;

function maintenanceCheck(info, now) {
  const make = (status, summary, action) => ({ id: "maintenance", label: "Maintenance", status, summary, action });
  if (info.archived) return make("review", "The owner has archived this repo, so no fixes should be expected.", "Look for a maintained fork or alternative, or plan to maintain it yourself.");
  if (!info.commitDate) return make("unknown", "The date of the last commit is not available.", "Check the commit history on GitHub.");
  const days = Math.max(0, Math.floor((now - new Date(info.commitDate)) / 86400000));
  const ago = days === 0 ? "today" : days < 60 ? `${plural(days, "day")} ago` : days < 730 ? `${Math.floor(days / 30.4)} months ago` : `${Math.floor(days / 365)} years ago`;
  return days > 365
    ? make("review", `The last commit was ${ago}. It may be finished, or it may be abandoned.`, "Check open issues to see whether anyone still responds.")
    : make("pass", `The last commit was ${ago}.`);
}

function dependencyCheck(result) {
  const make = (status, summary, action) => ({ id: "dependencies", label: "Known vulnerabilities", status, summary, action });
  const all = result.findings.filter(f => f.rule === "vulnerable-dependency");
  const main = all.filter(f => f.context === "project");
  const other = all.length > main.length ? ` ${plural(all.length - main.length, "more affects", "more affect")} only development, tests or tooling.` : "";
  // Block only when the dependency is known to ship, or was published to do harm.
  const harmful = main.find(f => f.advisories.some(a => a.id.startsWith("MAL-")));
  const critical = main.filter(f => f.severity === "Critical" && f.dev === false).length;
  const unsure = main.some(f => f.dev === null) ? " The lockfile does not say which of these only developers install." : "";
  const high = main.filter(f => f.severity === "High" || f.severity === "Critical").length;
  const { dependencies } = result;
  if (harmful) return make("block", `It depends on ${harmful.package} ${harmful.version}, a version reported as malicious.${main.length > 1 ? ` ${plural(main.length - 1, "other dependency has", "other dependencies have")} known vulnerabilities.` : ""}${other}`, `Do not install this project until ${harmful.package} is updated or removed.`);
  if (critical) return make("block", `${plural(critical, "dependency has a critical vulnerability", "dependencies have critical vulnerabilities")}, out of ${plural(main.length, "affected dependency", "affected dependencies")}.${other}`, "Update the affected dependencies, or confirm that the vulnerable parts are never used.");
  if (main.length) return make("review", `${plural(main.length, "dependency has", "dependencies have")} known vulnerabilities, ${high} rated high or critical.${unsure}${other}`, "Update the affected dependencies, or confirm that the vulnerable parts are never used.");
  if (dependencies.status !== "checked" && dependencies.status !== "none") return make("unknown", dependencies.status === "failed" ? "The vulnerability lookup did not finish." : "Dependencies were not looked up.", "Run the scan again to check dependencies.");
  if (dependencies.unpinned.length) return make("unknown", `${dependencies.unpinned[0]}${dependencies.unpinned.length > 1 ? ` and ${plural(dependencies.unpinned.length - 1, "other file")}` : ""} may list dependencies without exact versions, so those could not be checked.${other}`, "Install the project in a test folder and run your package manager's audit command.");
  if (dependencies.status === "none") return make("pass", "No dependency files were found.");
  return make("pass", `No known vulnerabilities in the project's own dependencies (${plural(result.dependenciesChecked, "version")} checked in total).${other}`);
}

function findingCheck(result, id, label, wanted, words, action) {
  const all = result.findings.filter(f => f.rule !== "vulnerable-dependency" && f.rule.startsWith("secret-") === wanted);
  const main = all.filter(f => f.context === "project");
  const serious = main.filter(f => f.severity === "Critical" || f.severity === "High" || wanted).length;
  const other = all.length > main.length ? ` ${all.length - main.length} more in tests, docs or tooling.` : "";
  return serious
    ? { id, label, status: "review", summary: `${plural(serious, ...words)} in the project's own code.${other}`, action }
    : { id, label, status: "pass", summary: `${main.length ? `Nothing rated high. ${plural(main.length, "lower-rated match", "lower-rated matches")} to be aware of.` : "Nothing matched in the project's own code."}${other}` };
}

function coverageCheck({ coverage }) {
  const make = (status, summary, action) => ({ id: "coverage", label: "Scan coverage", status, summary, action });
  const skipped = coverage.thirdParty ? ` ${plural(coverage.thirdParty, "file")} in third-party or build folders not checked.` : "";
  const read = `${plural(coverage.scanned, "file")} read out of ${coverage.eligible.toLocaleString("en-US")} that could be checked.${skipped}`;
  if (!coverage.scanned) return make("unknown", "No files could be checked.", "Review the code yourself.");
  if (coverage.truncated || coverage.missedProject) return make("unknown", `${read} Part of the project's own code was missed.`, "Clone the repo and run the MaitScan command-line tool, which has no file limit.");
  if (coverage.longLineFiles) return make("unknown", `${read} ${plural(coverage.longLineFiles, "project file has", "project files have")} very long lines that were not checked.`, "Look at the files with very long lines, which are often minified or generated.");
  return make("pass", read);
}

export function assess(result, use = "closed", now = Date.now()) {
  const checks = [
    licenseCheck(result.info, use),
    dependencyCheck(result),
    findingCheck(result, "code", "Risky code", false, ["high-rated pattern", "high-rated patterns"], "Open the high-rated code findings and check whether outside input can reach them."),
    findingCheck(result, "secrets", "Leaked secrets", true, ["possible secret", "possible secrets"], "Check whether the possible secrets are real. If so, tell the owner privately and never rely on them."),
    maintenanceCheck(result.info, now),
    coverageCheck(result)
  ];
  const has = s => checks.some(c => c.status === s);
  const verdict = has("block") ? "block" : has("review") || has("unknown") ? "review" : "clear";
  const title = { block: "Not recommended as it stands", review: "Review before you use it", clear: "No blockers found" }[verdict];
  const names = s => checks.filter(c => c.status === s).map(c => c.label.toLowerCase());
  const list = items => items.length > 1 ? `${items.slice(0, -1).join(", ")} and ${items.at(-1)}` : items[0];
  const open = [...names("review"), ...names("unknown")];
  const reason = verdict === "block" ? `Resolve this first: ${list(names("block"))}.`
    : verdict === "review" ? `Nothing here rules it out, but these need a closer look: ${list(open)}.`
    : "All six checks passed. This is a good starting point, not proof that the project is safe.";
  return { use, verdict, title, reason, checks, actions: checks.filter(c => c.action).sort((a, b) => (b.status === "block") - (a.status === "block")).map(c => c.action) };
}
