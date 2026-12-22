export function parseGitHubUrl(value) {
  const m = value.trim().match(/^(?:https?:\/\/)?(?:(?:www\.)?github\.com\/|api\.github\.com\/repos\/)([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/tree\/([^?#]+?))?\/?(?:[?#].*)?$/i);
  return m && { owner: m[1], repo: m[2], ref: m[3] && decodeURIComponent(m[3]) };
}

async function githubJson(fetcher, url, token) {
  const r = await fetcher(url, token ? { headers: { Authorization: `Bearer ${token}` } } : undefined);
  if (r.status === 401) throw new Error("GitHub rejected the token.");
  if (r.status === 403 || r.status === 429) throw new Error("GitHub refused the request, most likely its rate limit (60 requests an hour without a token). Try again later.");
  if (r.status === 404) throw new Error("Repo or branch not found, or the repo is private.");
  if (!r.ok) throw new Error("GitHub returned status " + r.status);
  return r.json();
}

// Reads a public repo. The token is only sent to api.github.com.
export function githubSource({ owner, repo, ref }, { token, fetcher = fetch } = {}) {
  const api = `https://api.github.com/repos/${owner}/${repo}`;
  const source = {
    name: `${owner}/${repo}`, notes: [],
    async list() {
      const info = await githubJson(fetcher, api, token);
      source.name = info.full_name;
      source.info = { description: info.description, language: info.language, stars: info.stargazers_count, license: info.license?.spdx_id, url: info.html_url };
      ref = ref || info.default_branch;
      const tree = await githubJson(fetcher, `${api}/git/trees/${encodeURIComponent(ref)}?recursive=1`, token);
      if (tree.truncated) source.notes.push("GitHub truncated the file list, so part of the repo was not seen.");
      // Mode 120000 is a symbolic link.
      return tree.tree.filter(f => f.type === "blob" && f.mode !== "120000").map(f => ({ path: f.path, size: f.size }));
    },
    async read(path) {
      const encode = s => s.split("/").map(encodeURIComponent).join("/");
      const r = await fetcher(`https://raw.githubusercontent.com/${owner}/${repo}/${encode(ref)}/${encode(path)}`);
      if (!r.ok) throw new Error("Status " + r.status);
      return r.text();
    }
  };
  return source;
}
