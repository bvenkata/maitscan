// Joins the engine and the page into one file, docs/index.html, that opens
// without a server. Modules share one scope there, so top-level names must be
// unique across the files listed below.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const root = new URL("../", import.meta.url);
const read = path => readFileSync(new URL(path, root), "utf8");
const FILES = ["src/languages.js", "src/rules.js", "src/dependencies.js", "src/http.js", "src/osv.js", "src/connections.js", "src/scan.js", "src/assess.js", "src/github.js", "src/sarif.js", "src/prompt.js", "src/feedback.js", "web/cache.js", "web/reveal.js", "web/app.js"];

const script = "\n" + FILES.map(path => `// ${path}\n` + read(path)
  .replace(/^import [^;]*;\n/gm, "")
  .replace(/^export (?=(async )?function|const)/gm, "")).join("\n");
const style = "\n" + read("web/style.css") + read("web/reveal.css");
if (/<\/(script|style)|<!--/i.test(script + style)) throw new Error("Text would break out of its element.");
new Function(script); // Syntax check only; also catches duplicate names.

// The page may run only this exact script and contact only these hosts.
const hash = text => `'sha256-${createHash("sha256").update(text).digest("base64")}'`;
const policy = ["default-src 'none'", `script-src ${hash(script)}`, `style-src ${hash(style)}`,
  "img-src data:", "connect-src https://api.github.com https://raw.githubusercontent.com https://api.osv.dev", "base-uri 'none'", "form-action 'none'"].join("; ");

// The logo files are used as they are, one for each color scheme.
const logo = ["light", "dark"].map(name => read(`web/logo/maitscan-behind-logo-${name}.svg`).trim()
  .replace("<svg ", `<svg class="${name}" aria-hidden="true" `)).join("");
// The tab icon is the shield with bolder lines, so it stays clear at 16 pixels.
const icon = "data:image/svg+xml;base64," + Buffer.from(read("web/logo/favicon.svg")).toString("base64");

const page = read("web/template.html").replace("<!-- LOGO -->", () => logo).replace("/* ICON */", () => icon).replace("/* CSP */", () => policy).replace("/* STYLE */", () => style).replace("/* SCRIPT */", () => script);
if (process.argv.includes("--check")) {
  if (read("docs/index.html") !== page) { console.error("docs/index.html is out of date. Run: npm run build"); process.exit(1); }
} else writeFileSync(new URL("docs/index.html", root), page);
