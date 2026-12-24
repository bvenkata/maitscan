import { RULES } from "./rules.js";
import { SKIP_PATH, isComment, isSource, isSupportFile, languagesOf } from "./languages.js";
import { isDependencyFile, manifestEcosystem, parseDependencies } from "./dependencies.js";
import { connectionIn, docstringLines, hostIn } from "./connections.js";
import { checkDependencies, eachLimit } from "./osv.js";

export const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const MAX_LINE = 1000;
const MAX_SOURCE_SIZE = 500000, MAX_DEPENDENCY_SIZE = 10000000;

export function scanText(path, text, { allowIgnore = false } = {}) {
  const languages = languagesOf(path);
  const rules = RULES.filter(r => r.languages === "*" || r.languages.some(l => languages.includes(l)));
  const findings = [], connections = [], code = isSource(path);
  const docs = languages.includes("python") ? docstringLines(text) : new Set();
  let longLines = 0;
  text.split(/\r?\n/).forEach((line, i) => {
    if (line.length > MAX_LINE) { longLines++; return; }
    const comment = isComment(line, languages);
    const host = code && !comment && !docs.has(i) && connectionIn(line);
    if (host) connections.push({ host, path, line: i + 1 });
    const hits = rules.filter(r => (r.secret || !comment) && r.pattern.test(line) && !r.unless?.test(line));
    if (!hits.length) return;
    // An open door already says what the general rule for the same line would.
    if (hits.some(r => r.id.startsWith("door-"))) for (let j = hits.length; j--;) if (/-(eval|shell|sql|deserialize)$/.test(hits[j].id) && !hits[j].id.startsWith("door-")) hits.splice(j, 1);
    // A secret on the line hides the line for every rule that matched it.
    const hide = hits.some(r => r.secret);
    for (const r of hits) {
      if (allowIgnore && line.includes(`maitscan-ignore: ${r.id}`)) continue;
      findings.push({ rule: r.id, severity: r.severity, title: r.title, path, line: i + 1,
        code: hide ? "(line hidden, it may contain a secret)" : line.trim().slice(0, 160), fix: r.fix,
        ...(r.id.startsWith("data-") && hostIn(line) && { host: hostIn(line) }) });
    }
  });
  return { findings, connections, longLines };
}

// Good-practice files. Shown for information; they do not affect the verdict.
function signalsOf(files) {
  const any = re => files.some(f => re.test(f.path));
  return {
    "security policy": any(/^(\.github\/|docs\/)?SECURITY(\.\w+)?$/i),
    "automated tests": any(/(^|\/)(tests?|__tests__|specs?)\/|[._-](test|spec)\.\w+$|(^|\/)test_[^/]*\.py$|Test\.(java|kt|cs)$/),
    "CI pipeline": any(/^(\.github\/workflows\/.+\.ya?ml|\.gitlab-ci\.yml|\.circleci\/config\.yml|\.travis\.yml|Jenkinsfile|azure-pipelines\.yml)$/),
    "contributor guide": any(/^(\.github\/|docs\/)?CONTRIBUTING(\.\w+)?$/i)
  };
}

/**
 * Scans a source: { name, list(): [{ path, size }], read(path): text, notes?, info? }.
 * complete is false when something that should have been checked was not.
 */
export async function scan(source, { maxFiles = Infinity, offline = false, allowIgnore = false, exclude = [], fetcher = fetch, onProgress = () => {} } = {}) {
  onProgress("Reading file list…");
  const listed = await source.list();
  const thirdParty = listed.filter(f => SKIP_PATH.test(f.path)).length;
  const eligible = listed.filter(f => !SKIP_PATH.test(f.path)
    && !exclude.some(e => f.path === e || f.path.startsWith(e.replace(/\/*$/, "/")))
    && (languagesOf(f.path).length || isDependencyFile(f.path) || manifestEcosystem(f.path)));
  // Dependency files, then the project's own code first, so the file limit drops the least useful ones.
  const rank = f => isDependencyFile(f.path) || manifestEcosystem(f.path) ? 0 : (isSource(f.path) ? 1 : 2) + (isSupportFile(f.path) ? 2 : 0);
  const sized = eligible.filter(f => f.size <= (isDependencyFile(f.path) ? MAX_DEPENDENCY_SIZE : MAX_SOURCE_SIZE))
    .sort((a, b) => rank(a) - rank(b) || (a.path < b.path ? -1 : 1));
  const files = sized.slice(0, maxFiles);

  const findings = [], found = [], deps = [], notes = [...(source.notes || [])], languages = {};
  let complete = !notes.length, filesScanned = 0, longLineFiles = 0;
  const unread = [], unparsed = [], manifests = [], project = path => !isSupportFile(path);
  let longLineProject = 0;
  await eachLimit(files, 8, async f => {
    let text;
    try { text = await source.read(f.path); } catch { unread.push(f.path); return; }
    const result = scanText(f.path, text, { allowIgnore });
    findings.push(...result.findings);
    if (project(f.path)) found.push(...result.connections);
    if (result.longLines) { longLineFiles++; if (project(f.path) && isSource(f.path)) longLineProject++; }
    const ecosystem = project(f.path) && manifestEcosystem(f.path, text);
    if (ecosystem) manifests.push({ path: f.path, ecosystem });
    if (isDependencyFile(f.path)) {
      try { deps.push(...parseDependencies(f.path, text).map(d => ({ ...d, dev: !project(f.path) || d.dev }))); } catch { unparsed.push(f.path); }
    }
    for (const l of languagesOf(f.path)) languages[l] = (languages[l] || 0) + 1;
    filesScanned++;
    if (filesScanned % 10 === 0) onProgress(`Scanning files… ${filesScanned} of ${files.length}`, filesScanned / files.length);
  });

  const problem = text => { notes.push(text); complete = false; };
  if (unread.length) problem(`${unread.length} file(s) could not be read, such as ${unread[0]}.`);
  if (unparsed.length) problem(`${unparsed.length} dependency file(s) could not be parsed, such as ${unparsed[0]}.`);
  if (eligible.length > files.length) problem(`${eligible.length - files.length} file(s) skipped because of size or the file limit.`);
  if (longLineFiles) notes.push(`${longLineFiles} file(s) have lines over ${MAX_LINE} characters. Those lines were not checked.`);

  let dependenciesChecked = 0, status = deps.length ? "checked" : "none";
  if (!deps.length) notes.push("No exact dependency versions found, so no dependencies were checked.");
  else if (offline) { notes.push("Offline: dependencies were not checked."); status = "skipped"; }
  else {
    onProgress("Checking dependencies…", 1);
    try {
      const result = await checkDependencies(deps, fetcher);
      findings.push(...result.findings);
      dependenciesChecked = result.checked;
      if (result.missingDetails) notes.push(`Details are missing for ${result.missingDetails} advisories, so some severities are assumed to be High.`);
    } catch { status = "failed"; problem("The dependency check failed, so dependencies are not fully checked."); }
  }

  // "other" covers tests, docs, examples, tooling and development-only dependencies.
  for (const f of findings) f.context = f.dev || (f.dev === undefined && !project(f.path)) ? "other" : "project";
  // A manifest is covered by exact versions in its own folder or a parent folder.
  const folder = path => path.slice(0, path.lastIndexOf("/") + 1);
  const unpinned = manifests.filter(m => !deps.some(d => d.ecosystem === m.ecosystem && folder(m.path).startsWith(folder(d.path)))).map(m => m.path);
  const read = new Set(files.map(f => f.path).filter(p => !unread.includes(p)));
  const coverage = {
    eligible: eligible.length, scanned: filesScanned, thirdParty, truncated: !!source.truncated, longLineFiles: longLineProject,
    missedProject: eligible.filter(f => project(f.path) && !read.has(f.path)).length + unparsed.filter(project).length
  };

  // One entry for each server, with the first place that names it.
  found.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0) || a.line - b.line);
  const connections = [...new Set(found.map(c => c.host))].map(host => {
    const places = found.filter(c => c.host === host);
    return { ...places[0], places: places.length };
  });

  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
    || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0) || (a.line || 0) - (b.line || 0));
  return { name: source.name, info: source.info, findings, connections, notes, complete, filesScanned, dependenciesChecked, languages, coverage,
    dependencies: { status, unpinned }, signals: signalsOf(listed) };
}
