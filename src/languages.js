// Which language a file is written in, decided by its path alone.
// To add a language: add a line here, then rules for it in rules.js.
export const LANGUAGES = {
  python: /\.pyw?$/i,
  javascript: /\.(js|jsx|ts|tsx|mjs|cjs|mts|cts|vue|svelte)$/i,
  java: /\.java$/i,
  kotlin: /\.kts?$/i,
  scala: /\.(scala|sc)$/i,
  go: /\.go$/i,
  ruby: /\.(rb|rake|gemspec)$|(^|\/)(Gemfile|Rakefile)$/i,
  php: /\.(php|phtml)$/i,
  csharp: /\.(cs|cshtml|razor)$/i,
  c: /\.(c|h|cc|cpp|cxx|hh|hpp|hxx)$/i,
  rust: /\.rs$/i,
  swift: /\.swift$/i,
  dart: /\.dart$/i,
  elixir: /\.exs?$/i,
  perl: /\.(pl|pm)$/i,
  r: /\.r$/i,
  lua: /\.lua$/i,
  solidity: /\.sol$/i,
  shell: /\.(sh|bash|zsh|ksh)$/i,
  powershell: /\.(ps1|psm1)$/i,
  html: /\.html?$/i,
  docker: /(^|\/)(Dockerfile|Containerfile)[^/]*$|\.dockerfile$/i,
  terraform: /\.(tf|tfvars)$/i,
  workflow: /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$|(^|\/)action\.ya?ml$/i,
  yaml: /\.ya?ml$/i,
  dotenv: /(^|\/)\.env[^/]*$/i,
  config: /\.(json|toml|ini|cfg|conf|properties|xml|gradle|txt|pem|key|sql|ipynb)$/i
};

const HASH = new Set(["python", "ruby", "elixir", "perl", "r", "shell", "powershell", "docker", "terraform", "workflow", "yaml", "dotenv"]);
const SLASH = new Set(["javascript", "java", "kotlin", "scala", "go", "php", "csharp", "c", "rust", "swift", "dart", "solidity"]);
const NOT_SOURCE = new Set(["config", "yaml", "dotenv", "html"]);

export const SKIP_PATH = /(^|\/)(node_modules|bower_components|vendor|third_party|dist|build|target|\.git|\.venv|venv|__pycache__|\.tox|Pods|\.gradle|\.terraform)\/|\.min\.js$/;

export function languagesOf(path) {
  return Object.keys(LANGUAGES).filter(name => LANGUAGES[name].test(path));
}

export function isSource(path) {
  return languagesOf(path).some(l => !NOT_SOURCE.has(l));
}

// True when the whole line is a comment. Block comments that do not start each
// line with "*" are not recognised, so those can still cause false alarms.
export function isComment(line, languages) {
  const text = line.trim();
  if (languages.some(l => HASH.has(l)) && text.startsWith("#")) return true;
  if (languages.some(l => SLASH.has(l)) && /^(\/\/|\/\*(?!.*\*\/.)|\*\s)/.test(text)) return true;
  return languages.includes("lua") && text.startsWith("--");
}
