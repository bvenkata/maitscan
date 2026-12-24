// Lists the outside servers that code names as a place to connect to. These are facts, not
// problems. An address that is built while the program runs cannot be seen this way.
const CALL = /\b(fetch|axios|got|request|requests|httpx|aiohttp|session|urlopen|urlretrieve|Request|http|https|client|HttpClient|WebClient|RestTemplate|URI|URL|Uri|curl|wget|curl_init|file_get_contents|sendBeacon|WebSocket|EventSource|XMLHttpRequest|open|reqwest|Net::HTTP|HTTParty|Faraday|Invoke-WebRequest|Invoke-RestMethod|download\w*|upload\w*|post|connect)\b[^"'`]{0,60}["'`]?$/i;
const SETTING = /\b\w*(api|base|endpoint|server|host|webhook|collector|ingest|upload|backend|remote|registry)\w*["']?\s*(:\s*\w+\s*)?[:=]{1,2}>?\s*["'`]?$/i;
const CONSTANT = /(^|[^\w.])[A-Z][A-Z0-9_]+\s*=\s*["'`]?$/;
const ADDRESS = /\b(?:https?|wss?):\/\/(?:[^\s/@"'`]*@)?([a-z0-9][a-z0-9.-]*\.[a-z0-9-]*[a-z0-9])/i;
const NOT_OUTSIDE = /(^|\.)(localhost|local|internal|test|invalid|example|example\.(com|org|net))$|^(0|10|127)\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.|^(www\.)?w3\.org$|^schemas?\./i;

export const hostIn = line => line.match(ADDRESS)?.[1].toLowerCase();

export function connectionIn(line) {
  const match = line.match(ADDRESS), host = match?.[1].toLowerCase();
  if (!host || NOT_OUTSIDE.test(host)) return;
  const before = line.slice(Math.max(0, match.index - 120), match.index);
  return CALL.test(before) || SETTING.test(before) || CONSTANT.test(before) ? host : undefined;
}

// The lines of a Python file that belong to docstrings, where addresses are only examples.
// Text that is assigned, passed to a call or used in any other way is not a docstring.
export function docstringLines(text) {
  const lines = new Set();
  let line = 0, start = 0, last = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "\n") { line++; start = i + 1; }
    else if (c === "#") { while (i + 1 < text.length && text[i + 1] !== "\n") i++; }
    else if (c === '"' || c === "'") {
      const triple = text[i + 1] === c && text[i + 2] === c, size = triple ? 3 : 1;
      const alone = triple && /^\s*[ru]?$/i.test(text.slice(Math.max(start, i - 200), i)) && !/[([{,=+%\\"'.]/.test(last);
      const first = line;
      let j = i + size;
      while (j < text.length && !(text[j] === c && (!triple || (text[j + 1] === c && text[j + 2] === c)))) {
        if (text[j] === "\\") j++;
        else if (text[j] === "\n" && !triple) break;
        if (text[j] === "\n") { line++; start = j + 1; }
        j++;
      }
      if (j >= text.length) break;
      if (text[j] === "\n") { i = j - 1; continue; }
      i = j + size - 1;
      if (alone && /^[ \t\r]*(#|\n|$)/.test(text.slice(i + 1, i + 200))) for (let n = first; n <= line; n++) lines.add(n);
      last = c;
    } else if (!/\s/.test(c) && !(/[ru]/i.test(c) && /["']/.test(text[i + 1]))) last = c;
  }
  return lines;
}
