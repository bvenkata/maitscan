// Turns scan results into a message for the project's owner: what to fix and how.
import { oneLine, quoted } from "./prompt.js";

const SHOWN = 5;

export function ownerFeedback(result) {
  const { info, name } = result, main = result.findings.filter(f => f.context === "project");
  const groups = new Map();
  for (const f of main) groups.set(f.rule, [...(groups.get(f.rule) || []), f]);
  const more = (items, what) => items.length > SHOWN ? [`- and ${items.length - SHOWN} more ${what}`] : [];
  const place = f => `${info.url}/blob/${info.commit}/${f.path.split("/").map(encodeURIComponent).join("/")}#L${f.line}`;
  const sections = [...groups].flatMap(([rule, items]) => rule === "vulnerable-dependency"
    ? [`### Dependencies with known vulnerabilities (${items.length})`, "", "Suggested fix: update them.", "",
      ...items.slice(0, SHOWN).map(f => `- ${quoted(`${f.package} ${f.version}`)}: ${f.severity.toLowerCase()}, ${f.fixed.length ? `fixed in ${f.fixed.slice(0, 4).map(quoted).join(", ")}` : "no fixed version listed"}`), ...more(items, "packages"), ""]
    : [`### ${items[0].title} (${items.length})`, "", `Suggested fix: ${items[0].fix}`, "", ...items.slice(0, SHOWN).map(f => `- [${oneLine(`${f.path}:${f.line}`).replace(/[\\[\]`<>*_]/g, "\\$&")}](${place(f)})`), ...more(items, "places"), ""]);
  return [
    "# Before you send this", "",
    "- Open each link and remove anything that is a false alarm.",
    `- These are security problems, so send them privately: ${info.url}/security/advisories/new, or the contact in the project's security policy. Use a public issue only if the owner asks for one.`,
    "- Copy the message below this line.", "", "---", "",
    `**Subject: Security feedback for ${oneLine(name)}**`, "",
    `Hello, thank you for ${quoted(name)}. I checked commit ${quoted(info.commit.slice(0, 7))} with MaitScan, an automated scanner, before using the project. ${main.length ? "These points may be worth fixing. Some could be false alarms, so please judge them yourself." : "It found nothing to fix in the project's own code."}`, "",
    ...sections, "Thank you for your work on this project.", ""
  ].join("\n");
}
