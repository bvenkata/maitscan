import { SEVERITIES, scan } from "../src/scan.js";
import { githubSource, parseGitHubUrl } from "../src/github.js";
import { toSarif } from "../src/sarif.js";

const MAX_FILES = 400, MAX_SHOWN = 300;
const $ = id => document.getElementById(id);

// Repo content is untrusted, so it is only ever inserted as text.
function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}

function download(name, data) {
  const link = el("a");
  link.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function render(result) {
  const { info, findings, notes } = result, out = $("out");
  const count = s => findings.filter(f => f.severity === s).length;
  out.append(el("h2", result.name));
  if (info.description) out.append(el("p", info.description));
  out.append(el("p", `${info.language || "Unknown language"} · ${info.stars} stars · License: ${info.license || "none detected"}`));
  out.append(el("h3", findings.length ? `${findings.length} findings to review` : "No issues matched these checks"));
  out.append(el("p", `${result.filesScanned} files and ${result.dependenciesChecked} dependencies checked on ${new Date().toLocaleDateString()}. This does not prove the repo is secure, and some findings may be false alarms.`));
  notes.forEach(n => out.append(el("p", "⚠ " + n)));

  const bar = el("div", "", "bar"), list = el("div"), shown = new Set(SEVERITIES);
  const filter = el("input");
  filter.type = "text";
  filter.placeholder = "Filter by file or issue";
  filter.setAttribute("aria-label", filter.placeholder);
  filter.addEventListener("input", draw);
  for (const s of SEVERITIES) {
    const label = el("label"), box = el("input");
    box.type = "checkbox";
    box.checked = true;
    box.addEventListener("change", () => { box.checked ? shown.add(s) : shown.delete(s); draw(); });
    label.append(box, ` ${s} (${count(s)})`);
    bar.append(label);
  }
  bar.append(filter);
  const file = result.name.replace("/", "-");
  for (const [text, name, make] of [["Save JSON", `${file}.json`, () => result], ["Save SARIF", `${file}.sarif`, () => toSarif(result)]]) {
    const button = el("button", text);
    button.addEventListener("click", () => download(name, make()));
    bar.append(button);
  }
  if (findings.length) out.append(bar);
  out.append(list);

  function draw() {
    const word = filter.value.trim().toLowerCase();
    const visible = findings.filter(f => shown.has(f.severity) && `${f.path} ${f.title} ${f.rule}`.toLowerCase().includes(word));
    list.textContent = "";
    visible.slice(0, MAX_SHOWN).forEach(f => {
      const card = el("div", "", "card " + f.severity);
      card.append(el("strong", `${f.severity}: ${f.title}`), el("br"),
        el("small", f.path + (f.line ? `, line ${f.line}` : "")), el("code", f.code), el("div", f.fix));
      list.append(card);
    });
    if (visible.length > MAX_SHOWN) list.append(el("p", `Showing ${MAX_SHOWN} of ${visible.length}. Use the filter, or save the full report.`));
    if (findings.length && !visible.length) list.append(el("p", "Nothing matches this filter."));
  }
  draw();
}

$("form").addEventListener("submit", async e => {
  e.preventDefault();
  const target = parseGitHubUrl($("url").value);
  const say = t => $("status").textContent = t;
  $("out").textContent = "";
  if (!target) return say("Enter a URL like https://github.com/owner/repo");
  $("go").disabled = true;
  try {
    const result = await scan(githubSource(target), { maxFiles: MAX_FILES, onProgress: say });
    say("");
    render(result);
  } catch (err) {
    say(err instanceof TypeError
      ? "Could not reach GitHub. Check your connection, ad blocker, VPN or office firewall. Details: " + err.message
      : err.message);
  } finally {
    $("go").disabled = false;
  }
});
