import { SEVERITIES, scan } from "../src/scan.js";
import { USES, assess } from "../src/assess.js";
import { githubSource, parseGitHubUrl } from "../src/github.js";
import { toSarif } from "../src/sarif.js";
import { fixPrompt } from "../src/prompt.js";
import { ownerFeedback } from "../src/feedback.js";

const MAX_FILES = 600, MAX_PLACES = 25;
const STATES = { pass: "OK", review: "Review", block: "Blocker", unknown: "Not checked" };
const TONES = { Critical: "block", High: "block", Medium: "review", Low: "unknown" };
const ICONS = {
  pass: "M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0M8 12.3l2.8 2.8L16 9.5",
  review: "M12 3.5 2.5 20h19zM12 10v4.5M12 17.2v.1",
  block: "M8.3 3h7.4L21 8.3v7.4L15.7 21H8.3L3 15.7V8.3zM12 7.5v5.5M12 16.2v.1",
  unknown: "M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0M8 12h8"
};
const $ = id => document.getElementById(id);
let current = null;

// Repo content is untrusted, so it is only ever inserted as text.
function h(tag, attributes, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attributes || {})) {
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (value === true) node.setAttribute(key, "");
    else if (value !== false && value != null) node.setAttribute(key, value);
  }
  node.append(...children.flat(Infinity).filter(c => c != null && c !== false));
  return node;
}

function shape(tag, attributes, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  node.append(...children);
  return node;
}

const icon = name => shape("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" },
  shape("path", { fill: "none", stroke: "currentColor", "stroke-width": 1.5, "stroke-linecap": "round", "stroke-linejoin": "round", d: ICONS[name] }));

// Every address starts with a fixed, trusted host.
const link = (href, ...children) => h("a", { href, target: "_blank", rel: "noopener noreferrer" }, ...children);
const count = (n, one, many = one + "s") => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
const day = iso => new Date(iso).toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric" });
const fileUrl = (info, path, line) => `${info.url}/blob/${info.commit}/${path.split("/").map(encodeURIComponent).join("/")}${line ? `#L${line}` : ""}`;

function download(name, text, type = "application/json") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copy(button, text) {
  const label = button.textContent;
  try { await navigator.clipboard.writeText(text); button.textContent = "Copied"; } catch { button.textContent = "Could not copy"; }
  setTimeout(() => { button.textContent = label; }, 1800);
}

function shareUrl() {
  const p = new URLSearchParams({ repo: current.result.name, use: $("use").value });
  if (current.target.ref) p.set("ref", current.target.ref);
  return location.href.split("#")[0] + "#" + p;
}

function summaryText() {
  const { result } = current, a = assess(result, $("use").value);
  const plain = s => s.replace(/[\\`*_[\]<>|]/g, "\\$&");
  return [`## ${plain(result.name)}: ${a.title}`, "", plain(a.reason), "", `Planned use: ${USES[a.use]}`, `Commit checked: ${result.info.commit}`, "",
    ...a.checks.map(c => `- **${c.label} (${STATES[c.status]}):** ${plain(c.summary)}`), "",
    `Checked with MaitScan on ${day(current.time)}. An automated check is not proof that a project is safe.`].join("\n");
}

function header({ info, name }) {
  const button = (label, onclick) => h("button", { type: "button", onclick }, label);
  const file = name.replace("/", "-");
  return [
    h("div", { class: "repo" },
      h("div", null,
        h("h2", { id: "report-title", tabindex: "-1" }, link(info.url, name)),
        h("p", { class: "facts" },
          h("span", null, info.stars.toLocaleString("en-US"), " stars"),
          h("span", null, "Commit ", link(`${info.url}/tree/${info.commit}`, info.commit.slice(0, 7))),
          current.saved && h("span", null, `Saved ${Math.max(1, Math.round((Date.now() - current.time) / 60000))} min ago `, h("button", { type: "button", class: "again", onclick: () => start(current.target, true) }, "Scan again"))),
        info.movedFrom && h("p", { class: "about" }, `This project moved here from ${info.movedFrom}.`)),
      h("div", { class: "tools" },
        button("Copy link", e => copy(e.currentTarget, shareUrl())),
        h("details", { class: "export" }, h("summary", null, "Export"), h("div", null,
          button("HTML report", () => download(`${file}-report.html`, reportHtml(), "text/html")),
          button("Fix prompt (.md)", () => download(`${file}-fix.md`, fixPrompt(current.result, assess(current.result, $("use").value)), "text/markdown")),
          button("Owner feedback (.md)", () => download(`${file}-feedback.md`, ownerFeedback(current.result), "text/markdown")),
          button("Copy summary", e => copy(e.currentTarget, summaryText())),
          button("Print or save PDF", () => print()),
          button("JSON", () => download(`${file}.json`, JSON.stringify({ ...current.result, assessment: assess(current.result, $("use").value) }, null, 2))),
          button("SARIF", () => download(`${file}.sarif`, JSON.stringify(toSarif(current.result), null, 2)))))))
  ];
}

function filterBy(severity, word = "") {
  document.querySelector('input[name="scope"][value="project"]').click();
  $("severity").value = severity;
  $("search").value = word;
  $("severity").dispatchEvent(new Event("change"));
  $("issues").scrollIntoView();
}

// A bar split by severity. Its length is relative to the largest bar in the chart.
function bar(findings, most) {
  const box = h("span", { class: "bar", "aria-hidden": "true" });
  for (const name of SEVERITIES) {
    const n = findings.filter(f => f.severity === name).length;
    if (!n) continue;
    const part = h("i", { class: name.toLowerCase(), title: `${name}: ${n}` });
    part.style.width = `${n / most * 100}%`;
    box.append(part);
  }
  return box;
}

const chart = (title, ...body) => h("section", { class: "chart" }, h("h3", null, title), ...body);

function typeChart(groups) {
  const most = Math.max(1, ...groups.map(g => g.items.length));
  return chart("By type", h("ul", { class: "bars" }, groups.map(({ label, items, unknown }) => h("li", null,
    h("span", { class: "name" }, label), h("b", null, unknown && !items.length ? "Not checked" : items.length.toLocaleString("en-US")), bar(items, most)))));
}

// Where data can go: attack signs and tracking first, then the plain connections.
const DATA_KINDS = { "data-tracking": "Tracking", "data-watches-user": "Watches user", "data-install-script": "Runs on install", "data-bare-ip": "Unknown server", "data-drop-point": "Suspicious", "data-reads-credentials": "Reads passwords" };
const DATA_MOST = 9;
function dataMap(findings, connections, unread) {
  const { info } = current.result, spots = new Map();
  for (const f of findings) {
    const kind = f.severity === "Critical" ? "Attack sign" : DATA_KINDS[f.rule], name = f.host || f.title;
    const spot = spots.get(kind + name);
    if (spot) spot.n++; else spots.set(kind + name, { name, kind, f, n: 1, tone: TONES[f.severity] });
  }
  const flagged = new Set(findings.map(f => f.host));
  for (const c of connections) if (!flagged.has(c.host)) spots.set(c.host, { name: c.host, kind: "Connects", f: c, n: c.places, tone: "unknown" });
  const rows = [...spots.values()].map(({ name, kind, f, n, tone }) => h("li", null,
    h("span", { class: `sev ${tone}` }, kind),
    h("span", { class: "name path", title: name }, link(fileUrl(info, f.path, f.line), name)), n > 1 && h("b", null, `×${n}`)));
  const list = h("ul", { class: "flows" }, rows.slice(0, DATA_MOST)), rest = rows.slice(DATA_MOST);
  return h("section", { class: "chart data" }, h("h3", null, "Where your data can go"),
    rows.length ? list : h("p", { class: "muted" }, unread ? "Not fully checked." : "No outside servers, tracking or attack signs found."),
    rest.length > 0 && h("button", { type: "button", class: "more", onclick: e => { e.currentTarget.remove(); list.append(...rest); } }, `Show ${rest.length} more`));
}

function fileChart(own) {
  const byFile = new Map();
  for (const f of own) byFile.set(f.path, [...(byFile.get(f.path) || []), f]);
  const top = [...byFile].sort((a, b) => b[1].length - a[1].length).slice(0, 4);
  return chart("Top files", top.length ? h("ul", { class: "bars" }, top.map(([path, items]) => h("li", null,
    h("button", { type: "button", title: path, onclick: () => filterBy("", path) },
      h("span", { class: "name path" }, path.split("/").slice(-2).join("/")), h("b", null, items.length.toLocaleString("en-US")), bar(items, top[0][1].length)))))
    : h("p", { class: "muted" }, "None"));
}

// Issues in the project's own code and dependencies, split by severity.
function donut(findings) {
  const main = findings.filter(f => f.context === "project"), total = main.length, elsewhere = findings.length - total;
  const parts = SEVERITIES.map(name => ({ name, n: main.filter(f => f.severity === name).length }));
  const R = 64, around = 2 * Math.PI * R;
  const ring = { cx: 80, cy: 80, r: R, fill: "none", "stroke-width": 22 };
  const number = h("strong"), word = h("span");
  const say = (n, text) => { number.textContent = n.toLocaleString("en-US"); word.textContent = text; };
  const reset = () => say(total, total === 1 ? "issue" : "issues");
  reset();
  let at = 0;
  const slices = parts.filter(p => p.n).map(({ name, n }) => {
    const length = n / total * around, drawn = n === total ? around : Math.max(length - 2, 1.5);
    const slice = shape("circle", { ...ring, class: `slice ${name.toLowerCase()}`, "stroke-dasharray": `${drawn} ${around - drawn}`, "stroke-dashoffset": -at });
    slice.addEventListener("pointerenter", () => say(n, name));
    slice.addEventListener("pointerleave", reset);
    slice.addEventListener("click", () => filterBy(name));
    at += length;
    return slice;
  });
  return chart("By severity", h("div", { class: "risk" },
    h("div", { class: "donut" },
      shape("svg", { viewBox: "0 0 160 160", "aria-hidden": "true" },
        shape("circle", { ...ring, class: "track" }), shape("g", { transform: "rotate(-90 80 80)" }, ...slices)),
      h("div", { class: "middle" }, number, word)),
    h("div", null,
      h("ul", { class: "legend", "aria-label": "Issues by severity" }, parts.map(({ name, n }) => h("li", null,
        h("button", { type: "button", disabled: !n, onclick: () => filterBy(name) },
          h("i", { class: name.toLowerCase() }), name, h("b", null, n.toLocaleString("en-US")))))),
      elsewhere > 0 && h("p", { class: "muted" }, `+${elsewhere.toLocaleString("en-US")} in tests and tooling`))));
}

function decision() {
  const { result } = current, a = assess(result, $("use").value);
  const tone = a.verdict === "clear" ? "pass" : a.verdict;
  const own = result.findings.filter(f => f.context === "project");
  const isData = f => f.rule.startsWith("data-"), isDependency = f => f.rule === "vulnerable-dependency", isSecret = f => f.rule.startsWith("secret-");
  const found = {
    dependencies: own.filter(isDependency),
    code: own.filter(f => !isDependency(f) && !isSecret(f) && !isData(f)),
    secrets: own.filter(isSecret),
    data: own.filter(isData)
  };
  const unknown = id => a.checks.some(c => c.id === id && c.status === "unknown");
  return [
    h("div", { class: `answer ${tone}` }, h("h3", null, icon(tone), a.title), h("p", null, a.reason)),
    dataMap(found.data, result.connections || [], unknown("coverage")),
    h("div", { class: "charts" },
      donut(result.findings),
      typeChart([
        { label: "Data and tracking", items: found.data, unknown: unknown("coverage") },
        { label: "Dependencies", items: found.dependencies, unknown: unknown("dependencies") },
        { label: "Risky code", items: found.code, unknown: unknown("coverage") },
        { label: "Secrets", items: found.secrets, unknown: unknown("coverage") }]),
      fileChart(own)),
    h("div", { class: "checks" }, a.checks.map(c => h("details", { class: c.status },
      h("summary", null, icon(c.status), h("strong", null, c.label),
        h("span", { class: "state" }, STATES[c.status] + (found[c.id]?.length ? ` · ${found[c.id].length.toLocaleString("en-US")}` : ""))),
      h("div", { class: "inside" }, h("p", null, c.summary), c.action && h("p", { class: "next" }, c.action)))))
  ];
}

const severityTag = s => h("span", { class: `sev ${TONES[s]}` }, s);

function dependencyTable(findings, most = 4) {
  return h("div", { class: "scroll", tabindex: "0", role: "region", "aria-label": "Vulnerable dependencies" }, h("table", { class: "deps" },
    h("thead", null, h("tr", null, ["Severity", "Package", "Version", "Fixed in", "Advisories"].map(t => h("th", { scope: "col" }, t)))),
    h("tbody", null, findings.map(f => h("tr", null,
      h("td", null, severityTag(f.severity)),
      h("td", null, f.package, h("div", { class: "path" }, link(fileUrl(current.result.info, f.path), f.path))),
      h("td", null, f.version),
      h("td", null, f.fixed.length ? f.fixed.slice(0, most).join(", ") + (f.fixed.length > most ? ", …" : "") : "None listed"),
      h("td", null, f.advisories.slice(0, most).map(v => h("div", { class: "advisory" },
        link(`https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`, v.id), v.summary && h("div", { class: "muted" }, v.summary))),
        f.advisories.length > most && h("div", { class: "muted" }, `and ${f.advisories.length - most} more`)))))));
}

function placeList(findings, most = MAX_PLACES) {
  const list = h("ul", { class: "places" });
  const add = items => list.append(...items.map(f => h("li", null,
    h("span", { class: "path" }, link(fileUrl(current.result.info, f.path, f.line), `${f.path}:${f.line}`)), h("code", null, f.code))));
  add(findings.slice(0, most));
  const rest = findings.slice(most);
  return [list, rest.length > 0 && h("button", { type: "button", class: "more", onclick: e => { e.currentTarget.remove(); add(rest); } }, `Show ${count(rest.length, "more match", "more matches")}`)];
}

// One row per kind of issue. In full, everything is open and nothing is shortened.
function issueRows(findings, full = false) {
  const byRule = new Map(), most = full ? Infinity : undefined;
  for (const f of findings) byRule.set(f.rule, [...(byRule.get(f.rule) || []), f]);
  return [...byRule].map(([rule, items]) => h("details", { open: full },
    h("summary", null, severityTag(items[0].severity), rule === "vulnerable-dependency" ? "Dependencies with known vulnerabilities" : items[0].title,
      h("span", { class: "count" }, count(items.length, rule === "vulnerable-dependency" ? "package" : "place"))),
    h("div", { class: "inside" }, rule === "vulnerable-dependency" ? dependencyTable(items, most)
      : [h("p", { class: "fix" }, "For the maintainers: " + items[0].fix), placeList(items, most)])));
}

// A copy of the results that opens anywhere, runs no scripts and loads nothing.
function reportHtml() {
  const { result, time } = current, { info, name, notes } = result, use = $("use").value;
  const again = `https://bvenkata.github.io/maitscan/#${new URLSearchParams({ repo: name, use, ref: info.commit })}`;
  const issues = (title, scope) => {
    const items = result.findings.filter(f => f.context === scope);
    return h("section", { class: "section" }, h("h2", null, `${title} (${items.length})`),
      h("div", { class: "groups" }, items.length ? issueRows(items, true) : h("p", { class: "empty" }, "Nothing was found here.")));
  };
  const body = h("main", { class: "wrap static" },
    h("div", { class: "brand" }, [...document.querySelectorAll(".brand svg")].map(svg => svg.cloneNode(true))),
    h("h1", null, link(info.url, name)),
    h("p", { class: "facts" },
      h("span", null, "Commit ", link(`${info.url}/tree/${info.commit}`, info.commit)),
      h("span", null, `Checked ${new Date(time).toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" })} UTC`),
      h("span", null, `Use: ${USES[use]}`),
      h("span", null, link(again, "Scan this commit again"))),
    decision(), issues("Project issues", "project"), issues("Tests and tooling", "other"),
    notes.length > 0 && h("section", { class: "section" }, h("h2", null, "Scan notes"), h("ul", null, notes.map(n => h("li", null, n)))),
    h("p", { class: "section muted" }, "An automated check is not proof that a project is safe."));
  body.querySelectorAll("details").forEach(d => d.setAttribute("open", ""));
  body.querySelectorAll("button").forEach(b => b.replaceWith(h("div", { class: "button" }, ...b.childNodes)));
  const page = document.implementation.createHTMLDocument(`${name}: MaitScan report`);
  page.documentElement.lang = "en";
  page.head.prepend(h("meta", { charset: "utf-8" }),
    h("meta", { "http-equiv": "Content-Security-Policy", content: "default-src 'none'; style-src 'unsafe-inline'" }),
    h("meta", { name: "viewport", content: "width=device-width, initial-scale=1" }),
    h("meta", { name: "referrer", content: "no-referrer" }));
  page.head.append(h("style", null, document.querySelector("style").textContent));
  page.body.append(body);
  return "<!DOCTYPE html>\n" + page.documentElement.outerHTML;
}

function evidence() {
  const { result } = current, all = result.findings;
  const inScope = s => all.filter(f => f.context === s);
  let scope = inScope("project").length || !all.length ? "project" : "other";
  const groups = h("div", { class: "groups" }), said = h("p", { class: "muted", role: "status" });
  const severity = h("select", { id: "severity", onchange: draw }, h("option", { value: "" }, "All"), SEVERITIES.map(s => h("option", null, s)));
  const search = h("input", { type: "search", id: "search", placeholder: "File, package or issue", oninput: draw });
  const choice = (value, label) => h("label", null,
    h("input", { type: "radio", name: "scope", value, checked: scope === value, onchange: () => { scope = value; draw(); } }), `${label} (${inScope(value).length})`);

  function draw() {
    const word = search.value.trim().toLowerCase();
    const visible = inScope(scope).filter(f => (!severity.value || f.severity === severity.value) && `${f.path} ${f.title} ${f.rule} ${f.code} ${f.host || ""}`.toLowerCase().includes(word));
    said.textContent = word || severity.value ? `${count(visible.length, "finding")} shown` : "";
    groups.replaceChildren(...issueRows(visible));
    if (!visible.length) groups.append(h("p", { class: "empty" }, inScope(scope).length ? "Nothing matches these filters." : "Nothing was found here."));
  }
  draw();
  return h("section", { class: "section", id: "issues" },
    h("h2", null, "Issues"),
    all.length ? h("div", { class: "filters" },
      h("fieldset", { class: "scope", "aria-label": "Where the finding is" }, choice("project", "Project"), choice("other", "Tests and tooling")),
      h("div", { class: "field" }, h("label", { for: "severity" }, "Severity"), severity),
      h("div", { class: "field" }, h("label", { for: "search" }, "Search"), search)) : null,
    said, groups,
    result.notes.length > 0 && h("details", { class: "notes" }, h("summary", null, "Scan notes", h("span", { class: "count" }, result.notes.length)),
      h("ul", null, result.notes.map(n => h("li", null, n)))));
}

function showReport() {
  const box = h("div", { id: "decision" }, decision());
  $("report").replaceChildren(...header(current.result), box, evidence());
  $("report").hidden = false;
  document.body.classList.add("reported");
  document.title = `${current.result.name}: MaitScan`;
  $("report-title").focus({ preventScroll: true });
}

function fail(text) {
  $("error").textContent = text;
  $("error").hidden = !text;
}

async function start(target, fresh = false) {
  if ($("go").disabled) return;
  fail("");
  $("go").disabled = true;
  const shield = openShield();
  try {
    const saved = !fresh && cached(target);
    let next = saved && { result: saved.result, target, time: saved.time, saved: true };
    if (!next) {
      current = null;
      $("report").hidden = true;
      const result = await scan(githubSource(target), { maxFiles: MAX_FILES, onProgress: shield.progress });
      next = { result, target, time: Date.now() };
      cacheSave(target, result, next.time);
    }
    await shield.complete();
    current = next;
    showReport();
    const { verdict, title } = assess(current.result, $("use").value);
    shield.answer(verdict === "clear" ? "pass" : verdict, title);
    history.replaceState(null, "", shareUrl());
  } catch (err) {
    shield.close();
    fail(err instanceof TypeError ? "Could not reach GitHub. Check your connection, ad blocker, VPN or firewall, then try again." : err.message);
  } finally {
    $("go").disabled = false;
  }
}

function openLink() {
  const p = new URLSearchParams(location.hash.slice(1));
  const target = p.get("repo") && parseGitHubUrl("https://github.com/" + p.get("repo"));
  if (!target) return;
  if (Object.hasOwn(USES, p.get("use") || "")) $("use").value = p.get("use");
  target.ref = p.get("ref") || undefined;
  $("url").value = `https://github.com/${target.owner}/${target.repo}${target.ref ? `/tree/${target.ref}` : ""}`;
  start(target);
}

$("use").append(...Object.entries(USES).map(([value, label]) => h("option", { value }, label)));
$("use").addEventListener("change", () => {
  if (!current) return;
  $("decision").replaceChildren(...decision());
  history.replaceState(null, "", shareUrl());
});
$("form").addEventListener("submit", e => {
  e.preventDefault();
  const target = parseGitHubUrl($("url").value) || parseGitHubUrl("https://github.com/" + $("url").value.trim());
  if (target) start(target); else fail("Enter a GitHub project, such as https://github.com/owner/repo");
});
$("examples").addEventListener("click", e => {
  const repo = e.target.dataset.repo;
  if (repo) { $("url").value = "https://github.com/" + repo; start(parseGitHubUrl($("url").value)); }
});
addEventListener("hashchange", openLink);
addEventListener("beforeprint", () => document.querySelectorAll("details").forEach(d => { d.open = true; }));
openLink();
