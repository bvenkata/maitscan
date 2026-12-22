// Looks up known vulnerabilities at https://osv.dev.
import { request } from "./http.js";

const OSV = "https://api.osv.dev/v1";
const MAX_DETAILS = 300;
const LEVEL = { CRITICAL: "Critical", HIGH: "High", MODERATE: "Medium", MEDIUM: "Medium", LOW: "Low" };
const WEIGHT = ["Low", "Medium", "High", "Critical"];

const osvJson = (fetcher, url, body) => request(fetcher, url, body && { method: "POST", body: JSON.stringify(body) }, async r => {
  if (!r.ok) throw new Error("OSV returned status " + r.status);
  return r.json();
}, { timeout: 20000, attempts: 2 });

export async function eachLimit(items, limit, work) {
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) await work(items[next++]);
  }));
}

export async function checkDependencies(deps, fetcher = fetch) {
  // Later entries win, so a dependency used by the project itself beats a development-only copy.
  const ordered = [...deps].sort((a, b) => b.dev - a.dev);
  const unique = [...new Map(ordered.map(d => [[d.ecosystem, d.name, d.version].join("|"), d])).values()];
  const ids = new Map(unique.map(d => [d, new Set()]));

  for (let i = 0; i < unique.length; i += 500) {
    let pending = unique.slice(i, i + 500).map(dep => ({ dep }));
    while (pending.length) {
      const { results } = await osvJson(fetcher, `${OSV}/querybatch`, {
        queries: pending.map(({ dep, token }) => ({
          package: { name: dep.name, ecosystem: dep.ecosystem }, version: dep.version, ...(token && { page_token: token })
        }))
      });
      const more = [];
      results.forEach((res, j) => {
        (res.vulns || []).forEach(v => ids.get(pending[j].dep).add(v.id));
        if (res.next_page_token) more.push({ dep: pending[j].dep, token: res.next_page_token });
      });
      pending = more;
    }
  }

  // Severity and fixed versions need one request per advisory.
  const all = [...new Set([...ids.values()].flatMap(s => [...s]))];
  const details = new Map();
  await eachLimit(all.slice(0, MAX_DETAILS), 8, async id => {
    try { details.set(id, { ...await osvJson(fetcher, `${OSV}/vulns/${encodeURIComponent(id)}`), id }); } catch { /* counted below */ }
  });

  const findings = [];
  for (const [dep, set] of ids) {
    if (!set.size) continue;
    const found = [...set].map(id => details.get(id)).filter(Boolean);
    // MAL- advisories mark packages published to do harm.
    const level = v => v.id.startsWith("MAL-") ? "Critical" : LEVEL[v.database_specific?.severity];
    const levels = [...set].map(id => level(details.get(id) || { id })).filter(Boolean);
    // The same issue is often listed by several databases; keep one entry for each.
    const advisories = [];
    for (const id of set) {
      const v = details.get(id) || { id };
      const names = [id, ...(v.aliases || [])];
      if (!advisories.some(a => a.names.some(n => names.includes(n)))) advisories.push({ id, summary: v.summary || "", severity: level(v), names });
    }
    // With no published rating, assume High so it is not overlooked.
    const severity = levels.sort((a, b) => WEIGHT.indexOf(b) - WEIGHT.indexOf(a))[0] || "High";
    const fixed = new Set(found.flatMap(v => v.affected || [])
      .filter(a => a.package?.ecosystem === dep.ecosystem && a.package.name.toLowerCase() === dep.name.toLowerCase())
      .flatMap(a => a.ranges || []).filter(r => r.type !== "GIT").flatMap(r => r.events).map(e => e.fixed).filter(Boolean));
    findings.push({
      rule: "vulnerable-dependency", severity, title: `Known vulnerability: ${dep.name} ${dep.version}`, path: dep.path,
      package: dep.name, version: dep.version, ecosystem: dep.ecosystem, dev: dep.dev, fixed: [...fixed],
      advisories: advisories.map(({ id, summary, severity }) => ({ id, summary, severity })),
      code: [...set].join(", "),
      fix: fixed.size ? `Upgrade. Fixes were released in: ${[...fixed].slice(0, 8).join(", ")}${fixed.size > 8 ? ", …" : ""}` : "No fixed version is listed. Consider a replacement."
    });
  }
  return { findings, checked: unique.length, missingDetails: all.length - details.size };
}
