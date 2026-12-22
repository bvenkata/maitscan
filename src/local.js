import { readdir, readFile, stat } from "node:fs/promises";
import { basename, join, resolve } from "node:path";
import { SKIP_PATH } from "./languages.js";

// Reads a folder on disk. Symbolic links are not followed.
export function localSource(folder) {
  const root = resolve(folder);
  const source = {
    name: basename(root), notes: [],
    async list() {
      const files = [];
      async function walk(prefix) {
        let entries;
        try { entries = await readdir(join(root, prefix), { withFileTypes: true }); }
        catch (err) {
          if (!prefix) throw err;
          source.notes.push(`Folder could not be read: ${prefix}`);
          return;
        }
        for (const e of entries) {
          const path = prefix + e.name;
          if (e.isDirectory()) { if (!SKIP_PATH.test(path + "/")) await walk(path + "/"); }
          else if (e.isFile()) files.push({ path, size: (await stat(join(root, path))).size });
        }
      }
      await walk("");
      return files;
    },
    read: path => readFile(join(root, path), "utf8")
  };
  return source;
}
