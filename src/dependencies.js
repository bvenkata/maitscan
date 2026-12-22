// Reads exact dependency versions out of lockfiles and manifests.
// Version ranges are not guessed at. To add a format, add an entry to PARSERS:
// [path pattern, OSV ecosystem name, text => [[name, version, developmentOnly], ...]]

const matches = (text, re) => [...text.matchAll(re)].map(m => [m[1], m[2]]);

function npmLock(text) {
  const lock = JSON.parse(text), out = [];
  for (const [key, v] of Object.entries(lock.packages || {}))
    if (key.includes("node_modules/") && !v.link) out.push([v.name || key.split("node_modules/").pop(), v.version, !!(v.dev || v.devOptional)]);
  if (!lock.packages) (function walk(deps) {
    for (const [name, v] of Object.entries(deps || {})) { out.push([name, v.version, !!v.dev]); walk(v.dependencies); }
  })(lock.dependencies);
  return out;
}

function yarnLock(text) {
  const out = [];
  let name = null;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S.*:$/.test(line)) {
      const spec = line.replace(/^"/, "");
      // Workspaces and local paths are the repo's own code, not dependencies.
      name = /@(workspace|file|link|portal):/.test(spec) ? null
        : (spec.match(/@npm:(@?[^@,"\s]+)@/) || spec.match(/^(@?[^@,"\s]+)@/) || [])[1];
    } else {
      const v = line.match(/^ {2}version:? "?([^"\s]+)"?$/);
      if (v && name) { out.push([name, v[1]]); name = null; }
    }
  }
  return out;
}

// [[package]] tables: Cargo.lock, pdm.lock
function tomlPackages(text, keep = () => true) {
  return text.split(/^\[\[package\]\]\s*$/m).slice(1).filter(keep).map(block => [
    (block.match(/^name = "([^"]+)"/m) || [])[1],
    (block.match(/^version = "([^"]+)"/m) || [])[1]
  ]);
}

// uv.lock lists everything together, so follow the project's own runtime
// dependencies to tell what ships from what only its developers install.
function uvLock(text) {
  const local = b => /^source = \{ (virtual|editable|directory)/m.test(b);
  const packages = text.split(/^\[\[package\]\]\s*$/m).slice(1).map(block => ({
    name: (block.match(/^name = "([^"]+)"/m) || [])[1],
    version: (block.match(/^version = "([^"]+)"/m) || [])[1],
    local: local(block),
    // Optional extras count as shipped; [package.dev-dependencies] does not.
    needs: [...block.split(/^\[package\.(?:dev-dependencies|metadata)/m)[0].matchAll(/\{ name = "([^"]+)"/g)].map(m => m[1])
  }));
  const shipped = new Set(), queue = packages.filter(p => p.local).map(p => p.name);
  const known = queue.length > 0;
  while (queue.length) {
    const name = queue.pop();
    if (shipped.has(name)) continue;
    shipped.add(name);
    for (const p of packages) if (p.name === name) queue.push(...p.needs);
  }
  return packages.filter(p => !p.local).map(p => [p.name, p.version, known ? !shipped.has(p.name) : null]);
}

function poetryLock(text) {
  return text.split(/^\[\[package\]\]\s*$/m).slice(1).map(block => {
    const groups = (block.match(/^(?:groups|category) = (.+)$/m) || [])[1];
    return [(block.match(/^name = "([^"]+)"/m) || [])[1], (block.match(/^version = "([^"]+)"/m) || [])[1], groups ? !groups.includes('"main"') : null];
  });
}

function pipfileLock(text) {
  const lock = JSON.parse(text);
  return [lock.default, lock.develop].flatMap((group, i) =>
    Object.entries(group || {}).map(([name, v]) => [name, (v.version || "").replace(/^==/, ""), i === 1]));
}

function goMod(text) {
  const blocks = [...text.matchAll(/^require\s*\(([\s\S]*?)^\)/gm)].map(m => m[1]).join("\n");
  const single = [...text.matchAll(/^require\s+([^\s(]+\s+v\S+)/gm)].map(m => m[1]).join("\n");
  return matches(blocks + "\n" + single, /^\s*([^\s/]\S*)\s+v(\S+)/gm);
}

function pom(text) {
  const xml = text.replace(/<\!--[\s\S]*?-->/g, "");
  const tag = (s, name) => (s.match(new RegExp(`<${name}>\\s*([^<]*?)\\s*</${name}>`)) || [])[1];
  return [...xml.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)].map(([, dep]) => {
    const raw = tag(dep.replace(/<exclusions>[\s\S]*?<\/exclusions>/, ""), "version") || "";
    const version = raw.replace(/\$\{([\w.-]+)\}/g, (all, key) => tag(xml, key.replace(/\./g, "\\.")) || all);
    return [`${tag(dep, "groupId")}:${tag(dep, "artifactId")}`, version];
  });
}

const gradle = text => [
  ...matches(text, /["']([\w.-]+:[\w.-]+):(\d[\w.+-]*)["']/g),
  ...[...text.matchAll(/group\s*[:=]\s*["']([^"']+)["']\s*,\s*name\s*[:=]\s*["']([^"']+)["']\s*,\s*version\s*[:=]\s*["']([^"']+)["']/g)]
    .map(m => [`${m[1]}:${m[2]}`, m[3]])
];

function gradleCatalog(text) {
  const versions = Object.fromEntries(matches(text, /^\s*([\w.-]+)\s*=\s*["']([^"']+)["']\s*$/gm));
  return [
    ...matches(text, /=\s*["']([\w.-]+:[\w.-]+):(\d[^"']*)["']/g),
    ...[...text.matchAll(/^.*\{(.*)\}/gm)].map(([, body]) => {
      const get = key => (body.match(new RegExp(`(?:^|[\\s,])${key}\\s*=\\s*["']([^"']+)["']`)) || [])[1];
      return [get("module") || `${get("group")}:${get("name")}`, get("version") || versions[get("version\\.ref")]];
    })
  ];
}

function gemLock(text) {
  // Only the GEM section: PATH and GIT sections are not rubygems.org releases.
  return [...text.matchAll(/^GEM\r?\n([\s\S]*?)(?=^\S|(?![\s\S]))/gm)]
    .flatMap(m => matches(m[1], /^ {4}([\w.-]+) \(([\w.]+)(?:-[\w.-]+)?\)/gm));
}

function composerLock(text) {
  const lock = JSON.parse(text);
  return [lock.packages, lock["packages-dev"]].flatMap((group, i) =>
    (group || []).map(p => [p.name, (p.version || "").replace(/^v/, ""), i === 1]));
}

function nugetProject(text) {
  const attr = (s, name) => (s.match(new RegExp(`\\b${name}\\s*=\\s*"([^"]+)"`, "i")) || [])[1];
  return [...text.matchAll(/<Package(?:Reference|Version)\s([^>]*?)(?:\/>|>([\s\S]*?)<\/Package(?:Reference|Version)>)/gi)]
    .map(([, attrs, body = ""]) => [attr(attrs, "Include"), attr(attrs, "Version") || (body.match(/<Version>([^<]+)</i) || [])[1]]);
}

const nugetLock = text => Object.values(JSON.parse(text).dependencies || {}).flatMap(group =>
  Object.entries(group).filter(([, v]) => v.type !== "Project").map(([name, v]) => [name, v.resolved]));

function pubLock(text) {
  return text.split(/^ {2}(?=\S)/m).slice(1).filter(b => /source: hosted/.test(b))
    .map(b => [b.match(/^([^:\s]+):/)?.[1], b.match(/^ {4}version: "?([^"\s]+)/m)?.[1]]);
}

const renvLock = text => Object.values(JSON.parse(text).Packages || {})
  .filter(p => p.Source === "Repository").map(p => [p.Package, p.Version]);

function swiftResolved(text) {
  const data = JSON.parse(text);
  return (data.pins || data.object?.pins || []).map(p => [
    (p.location || p.repositoryURL || "").replace(/^(https?:\/\/|git@)/, "").replace(/\.git$/, "").replace(/^([^/:]+):/, "$1/"),
    p.state?.version
  ]);
}

const PARSERS = [
  [/(^|\/)(package-lock|npm-shrinkwrap)\.json$/, "npm", npmLock],
  [/(^|\/)yarn\.lock$/, "npm", yarnLock],
  [/(^|\/)pnpm-lock\.yaml$/, "npm", t => matches(t, /^ {2}['"]?\/?((?:@[^@/\s]+\/)?[^@/\s'"]+)[@/](\d[^\s('":_]*)/gm)],
  [/(^|\/)requirements([^/]*|\/[^/]+)\.txt$|(^|\/)pyproject\.toml$/, "PyPI",
    t => matches(t, /^\s*(?:[\w-]+\s*=\s*\[\s*)?["']?([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*==\s*([0-9][\w.+!-]*)(?!\.?\*)/gm)],
  [/(^|\/)poetry\.lock$/, "PyPI", poetryLock],
  [/(^|\/)pdm\.lock$/, "PyPI", t => tomlPackages(t)],
  [/(^|\/)uv\.lock$/, "PyPI", uvLock],
  [/(^|\/)Pipfile\.lock$/, "PyPI", pipfileLock],
  [/(^|\/)go\.mod$/, "Go", goMod],
  [/(^|\/)pom\.xml$/, "Maven", pom],
  [/(^|\/)[^/]*\.gradle(\.kts)?$/, "Maven", gradle],
  [/(^|\/)gradle\.lockfile$/, "Maven", t => matches(t, /^([\w.-]+:[\w.-]+):([^=\s]+)=/gm)],
  [/(^|\/)[^/]*\.versions\.toml$/, "Maven", gradleCatalog],
  [/(^|\/)(Gemfile|gems)\.lock(ed)?$/, "RubyGems", gemLock],
  [/(^|\/)composer\.lock$/, "Packagist", composerLock],
  [/(^|\/)Cargo\.lock$/, "crates.io", t => tomlPackages(t, b => /^source = "registry/m.test(b))],
  [/\.(cs|fs|vb)proj$|(^|\/)Directory\.Packages\.props$/, "NuGet", nugetProject],
  [/(^|\/)packages\.config$/, "NuGet", t => matches(t, /<package\s+id="([^"]+)"\s+version="([^"]+)"/g)],
  [/(^|\/)packages\.lock\.json$/, "NuGet", nugetLock],
  [/(^|\/)pubspec\.lock$/, "Pub", pubLock],
  [/(^|\/)mix\.lock$/, "Hex", t => matches(t, /\{:hex, :"?([\w.]+)"?, "([^"]+)"/g)],
  [/(^|\/)renv\.lock$/, "CRAN", renvLock],
  [/(^|\/)Package\.resolved$/, "SwiftURL", swiftResolved]
];

// Files that declare dependencies, usually as version ranges.
const MANIFESTS = [
  [/(^|\/)package\.json$/, "npm"],
  [/(^|\/)(pyproject\.toml|setup\.(py|cfg)|Pipfile|requirements[^/]*\.txt)$/, "PyPI"],
  [/(^|\/)(pom\.xml|build\.gradle(\.kts)?|build\.sbt)$/, "Maven"],
  [/(^|\/)Gemfile$|\.gemspec$/, "RubyGems"],
  [/(^|\/)composer\.json$/, "Packagist"],
  [/(^|\/)Cargo\.toml$/, "crates.io"],
  [/\.(cs|fs|vb)proj$/, "NuGet"],
  [/(^|\/)pubspec\.yaml$/, "Pub"],
  [/(^|\/)mix\.exs$/, "Hex"],
  [/(^|\/)Package\.swift$/, "SwiftURL"]
];

export function manifestEcosystem(path, text) {
  const found = MANIFESTS.find(([re]) => re.test(path))?.[1];
  if (found !== "npm") return found;
  try { return Object.keys(JSON.parse(text).dependencies || {}).length ? found : undefined; } catch { return found; }
}

export const isDependencyFile = path => PARSERS.some(([re]) => re.test(path));

// These list development tools without marking them, so dev is null (not known).
const MIXED = /(^|\/)(yarn\.lock|pnpm-lock\.yaml|pdm\.lock|gradle\.lockfile|gems\.locked|Gemfile\.lock|Cargo\.lock|packages\.lock\.json|pubspec\.lock|mix\.lock|renv\.lock|Package\.resolved)$/;

export function parseDependencies(path, text) {
  const parser = PARSERS.find(([re]) => re.test(path));
  if (!parser) return [];
  return parser[2](text)
    .filter(([name, version]) => name && /^\d/.test(version || "") && !/[*,]|:\/\//.test(version))
    .map(([name, version, dev = MIXED.test(path) ? null : false]) => ({ name, version, ecosystem: parser[1], path, dev }));
}
