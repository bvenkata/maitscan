// Keeps recent results in this browser, so opening the same project again is instant.
// Results expire quickly because new vulnerabilities are published every day.
const CACHE_KEY = "maitscan-results-2", CACHE_FOR = 60 * 60 * 1000, CACHE_MOST = 8;
const cacheName = t => `${t.owner}/${t.repo}@${t.ref || ""}`.toLowerCase();

function cacheRead() {
  try {
    const list = JSON.parse(localStorage.getItem(CACHE_KEY)), now = Date.now();
    return Array.isArray(list) ? list.filter(e => e?.result?.info && e.time <= now && now - e.time < CACHE_FOR) : [];
  } catch { return []; }
}

const cached = target => cacheRead().find(e => e.name === cacheName(target));

function cacheSave(target, result, time) {
  // A result cut short by a network problem should be tried again, not kept.
  if (result.dependencies.status === "failed" || result.notes.some(n => n.includes("could not be read"))) return;
  const name = cacheName(target);
  let list = [{ name, time, result }, ...cacheRead().filter(e => e.name !== name)].slice(0, CACHE_MOST);
  // Storage is limited, so drop the oldest results until the rest fit.
  while (list.length) try { localStorage.setItem(CACHE_KEY, JSON.stringify(list)); return; } catch { list = list.slice(0, -1); }
}
