import { RULES } from "./rules.js";
import { SKIP_PATH, isComment, isSource, languagesOf } from "./languages.js";
import { isDependencyFile, parseDependencies } from "./dependencies.js";
import { checkDependencies, eachLimit } from "./osv.js";

export const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const MAX_LINE = 1000;
const MAX_SOURCE_SIZE = 500000, MAX_DEPENDENCY_SIZE = 10000000;

export function scanText(path, text, { allowIgnore = false } = {}) {
  const languages = languagesOf(path);
  const rules = RULES.filter(r => r.languages === "*" || r.languages.some(l => languages.includes(l)));
  const findings = [];
  let longLines = 0;
  text.split(/\r?\n/).forEach((line, i) => {
    if (line.length > MAX_LINE) { longLines++; return; }
    const comment = isComment(line, languages);
    const hits = rules.filter(r => (r.secret || !comment) && r.pattern.test(line));
    if (!hits.length) return;
    // A secret on the line hides the line for every rule that matched it.
    const hide = hits.some(r => r.secret);
    for (const r of hits) {
      if (allowIgnore && line.includes(`maitscan-ignore: ${r.id}`)) continue;
      findings.push({ rule: r.id, severity: r.severity, title: r.title, path, line: i + 1,
        code: hide ? "(line hidden, it may contain a secret)" : line.trim().slice(0, 160), fix: r.fix });
    }
  });
  return { findings, longLines };
}

/**
 * Scans a source: { name, list(): [{ path, size }], read(path): text, notes?, info? }.
 * complete is false when something that should have been checked was not.
 */
export async function scan(source, { maxFiles = Infinity, offline = false, allowIgnore = false, exclude = [], fetcher = fetch, onProgress = () => {} } = {}) {
  onProgress("Reading file list…");
  const listed = await source.list();
  const eligible = listed.filter(f => !SKIP_PATH.test(f.path)
    && !exclude.some(e => f.path === e || f.path.startsWith(e.replace(/\/*$/, "/")))
    && (languagesOf(f.path).length || isDependencyFile(f.path)));
  // Dependency files and code first, so the file limit drops the least useful ones.
  const rank = f => isDependencyFile(f.path) ? 0 : isSource(f.path) ? 1 : 2;
  const sized = eligible.filter(f => f.size <= (isDependencyFile(f.path) ? MAX_DEPENDENCY_SIZE : MAX_SOURCE_SIZE))
    .sort((a, b) => rank(a) - rank(b) || (a.path < b.path ? -1 : 1));
  const files = sized.slice(0, maxFiles);

  const findings = [], deps = [], notes = [...(source.notes || [])], languages = {};
  let complete = !notes.length, filesScanned = 0, longLineFiles = 0;
  const unread = [], unparsed = [];
  await eachLimit(files, 8, async f => {
    let text;
    try { text = await source.read(f.path); } catch { unread.push(f.path); return; }
    const result = scanText(f.path, text, { allowIgnore });
    findings.push(...result.findings);
    if (result.longLines) longLineFiles++;
    if (isDependencyFile(f.path)) {
      try { deps.push(...parseDependencies(f.path, text)); } catch { unparsed.push(f.path); }
    }
    for (const l of languagesOf(f.path)) languages[l] = (languages[l] || 0) + 1;
    filesScanned++;
    if (filesScanned % 10 === 0) onProgress(`Scanning files… ${filesScanned} of ${files.length}`);
  });

  const problem = text => { notes.push(text); complete = false; };
  if (unread.length) problem(`${unread.length} file(s) could not be read, such as ${unread[0]}.`);
  if (unparsed.length) problem(`${unparsed.length} dependency file(s) could not be parsed, such as ${unparsed[0]}.`);
  if (eligible.length > files.length) problem(`${eligible.length - files.length} file(s) skipped because of size or the file limit.`);
  if (longLineFiles) notes.push(`${longLineFiles} file(s) have lines over ${MAX_LINE} characters. Those lines were not checked.`);

  let dependenciesChecked = 0;
  if (!deps.length) notes.push("No exact dependency versions found, so no dependencies were checked.");
  else if (offline) notes.push("Offline: dependencies were not checked.");
  else {
    onProgress("Checking dependencies…");
    try {
      const result = await checkDependencies(deps, fetcher);
      findings.push(...result.findings);
      dependenciesChecked = result.checked;
      if (result.missingDetails) notes.push(`Details are missing for ${result.missingDetails} advisories, so some severities are assumed to be High.`);
    } catch { problem("The dependency check failed, so dependencies are not fully checked."); }
  }

  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
    || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0) || (a.line || 0) - (b.line || 0));
  return { name: source.name, info: source.info, findings, notes, complete, filesScanned, dependenciesChecked, languages };
}
