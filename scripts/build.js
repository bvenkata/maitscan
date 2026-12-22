// Joins the engine and the page into one file, docs/index.html, that opens
// without a server. Modules share one scope there, so top-level names must be
// unique across the files listed below.
import { readFileSync, writeFileSync } from "node:fs";

const root = new URL("../", import.meta.url);
const read = path => readFileSync(new URL(path, root), "utf8");
const FILES = ["src/languages.js", "src/rules.js", "src/dependencies.js", "src/osv.js", "src/scan.js", "src/github.js", "src/sarif.js", "web/app.js"];

const script = FILES.map(path => `// ${path}\n` + read(path)
  .replace(/^import [^;]*;\n/gm, "")
  .replace(/^export (?=(async )?function|const)/gm, "")).join("\n");
if (/<\/script|<!--/i.test(script)) throw new Error("Script text would break out of the page.");
new Function(script); // Syntax check only; also catches duplicate names.

const page = read("web/template.html").replace("/* SCRIPT */", () => script.trim());
if (process.argv.includes("--check")) {
  if (read("docs/index.html") !== page) { console.error("docs/index.html is out of date. Run: npm run build"); process.exit(1); }
} else writeFileSync(new URL("docs/index.html", root), page);
