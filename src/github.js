import { request } from "./http.js";

export function parseGitHubUrl(value) {
  const m = value.trim().match(/^(?:https?:\/\/)?(?:(?:www\.)?github\.com\/|api\.github\.com\/repos\/)([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/tree\/([^?#]+?))?\/?(?:[?#].*)?$/i);
  return m && { owner: m[1], repo: m[2], ref: m[3] && decodeURIComponent(m[3]) };
}

const githubJson = (fetcher, url, token) => request(fetcher, url, token ? { headers: { Authorization: `Bearer ${token}` } } : undefined, async r => {
  if (r.status === 401) throw new Error("GitHub rejected the token.");
  if (r.status === 403 || r.status === 429) {
    const reset = r.headers?.get("x-ratelimit-remaining") === "0" && Number(r.headers.get("x-ratelimit-reset"));
    throw new Error("GitHub's hourly request limit has most likely been reached. " + (reset
      ? `Try again after ${new Date(reset * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}.` : "Try again later."));
  }
  if (r.status === 404) throw new Error("Repo or branch not found, or the repo is private.");
  if (!r.ok) throw new Error("GitHub returned status " + r.status);
  return r.json();
});

// Reads a public repo at one fixed commit. The token is only sent to api.github.com.
export function githubSource({ owner, repo, ref }, { token, fetcher = fetch } = {}) {
  const source = {
    name: `${owner}/${repo}`, notes: [],
    async list() {
      const info = await githubJson(fetcher, `https://api.github.com/repos/${owner}/${repo}`, token);
      // A renamed or transferred repo answers under its new name.
      source.name = info.full_name;
      const api = `https://api.github.com/repos/${info.full_name}`;
      const branch = ref || info.default_branch;
      const [commit, release] = await Promise.all([
        githubJson(fetcher, `${api}/commits/${encodeURIComponent(branch)}`, token),
        githubJson(fetcher, `${api}/releases/latest`, token).catch(() => null)
      ]);
      source.info = {
        description: info.description, language: info.language, stars: info.stargazers_count, forks: info.forks_count,
        license: info.license?.spdx_id, url: `https://github.com/${info.full_name}`, archived: !!info.archived,
        movedFrom: info.full_name.toLowerCase() === `${owner}/${repo}`.toLowerCase() ? undefined : `${owner}/${repo}`,
        branch, commit: commit.sha, commitDate: commit.commit?.committer?.date,
        release: release && { name: release.tag_name, date: release.published_at }
      };
      const tree = await githubJson(fetcher, `${api}/git/trees/${commit.sha}?recursive=1`, token);
      if (tree.truncated) { source.truncated = true; source.notes.push("GitHub truncated the file list, so part of the repo was not seen."); }
      // Mode 120000 is a symbolic link.
      return tree.tree.filter(f => f.type === "blob" && f.mode !== "120000").map(f => ({ path: f.path, size: f.size }));
    },
    async read(path) {
      const encoded = path.split("/").map(encodeURIComponent).join("/");
      return request(fetcher, `https://raw.githubusercontent.com/${source.name}/${source.info.commit}/${encoded}`, undefined, async r => {
        if (!r.ok) throw new Error("Status " + r.status);
        return r.text();
      });
    }
  };
  return source;
}
