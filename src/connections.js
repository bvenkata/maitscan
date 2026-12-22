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
