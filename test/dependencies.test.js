import test from "node:test";
import assert from "node:assert/strict";
import { parseDependencies } from "../src/index.js";

const CASES = {
  "package-lock.json": ["npm", '{"packages":{"":{"version":"1.0.0"},"node_modules/a":{"version":"1.2.3"},"node_modules/x/node_modules/@s/b":{"version":"2.0.0"},"node_modules/w":{"link":true}}}', "a@1.2.3 @s/b@2.0.0"],
  "old/package-lock.json": ["npm", '{"dependencies":{"a":{"version":"1.2.3","dependencies":{"b":{"version":"2.0.0"}}}}}', "a@1.2.3 b@2.0.0"],
  "yarn.lock": ["npm", 'a@^1.0.0, a@^1.2.0:\n  version "1.2.3"\n\n"@s/b@^2":\n  version "2.0.0"\n', "a@1.2.3 @s/b@2.0.0"],
  "berry/yarn.lock": ["npm", '__metadata:\n  version: 8\n\n"@s/b@npm:^2":\n  version: 2.0.0\n\n"me@workspace:.":\n  version: 0.0.0\n\n"alias@npm:real@^1":\n  version: 1.0.0\n', "@s/b@2.0.0 real@1.0.0"],
  "pnpm-lock.yaml": ["npm", "packages:\n\n  a@1.2.3:\n    resolution: {}\n  '@s/b@2.0.0(a@1.2.3)':\n    dev: true\n  /c@3.0.0:\n    dev: true\n  /d/4.0.0:\n    dev: true\n", "a@1.2.3 @s/b@2.0.0 c@3.0.0 d@4.0.0"],
  "requirements-dev.txt": ["PyPI", "a==1.2.3 # x\nb[extra] == 2.0\nc>=3\nd==1.*\n", "a@1.2.3 b@2.0"],
  "pyproject.toml": ["PyPI", 'dependencies = ["a==1.2.3"]\n', "a@1.2.3"],
  "poetry.lock": ["PyPI", '[[package]]\nname = "a"\nversion = "1.2.3"\n\n[[package]]\nname = "b"\nversion = "2.0"\n', "a@1.2.3 b@2.0"],
  "uv.lock": ["PyPI", '[[package]]\nname = "a"\nversion = "1.2.3"\nsource = { registry = "x" }\n\n[[package]]\nname = "me"\nversion = "0.1"\nsource = { editable = "." }\n', "a@1.2.3"],
  "Pipfile.lock": ["PyPI", '{"default":{"a":{"version":"==1.2.3"}},"develop":{}}', "a@1.2.3"],
  "go.mod": ["Go", "module me\n\ngo 1.22\n\nrequire x.io/a v1.2.3\nrequire (\n\tx.io/b v2.0.0 // indirect\n\t// x.io/c v3.0.0\n)\n", "x.io/b@2.0.0 x.io/a@1.2.3"],
  "pom.xml": ["Maven", "<project><properties><b.v>2.0</b.v></properties><!-- <dependency><groupId>z</groupId></dependency> --><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.2.3</version></dependency><dependency><groupId>g</groupId><artifactId>b</artifactId><version>${b.v}</version></dependency><dependency><groupId>g</groupId><artifactId>c</artifactId></dependency></project>", "g:a@1.2.3 g:b@2.0"],
  "build.gradle.kts": ["Maven", 'implementation("g:a:1.2.3")\nimplementation group: "g", name: "b", version: "2.0"\nimplementation("g:c:$v")', "g:a@1.2.3 g:b@2.0"],
  "gradle.lockfile": ["Maven", "# x\ng:a:1.2.3=compileClasspath\nempty=\n", "g:a@1.2.3"],
  "gradle/libs.versions.toml": ["Maven", '[versions]\nbv = "2.0"\n[libraries]\na = "g:a:1.2.3"\nb = { module = "g:b", version.ref = "bv" }\nc = { group = "g", name = "c", version = "3.0" }\n', "g:a@1.2.3 g:b@2.0 g:c@3.0"],
  "Gemfile.lock": ["RubyGems", "PATH\n  remote: .\n  specs:\n    me (0.1)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    a (1.2.3)\n      b (>= 1)\n    b (2.0-x86_64-linux)\n\nPLATFORMS\n  ruby\n", "a@1.2.3 b@2.0"],
  "composer.lock": ["Packagist", '{"packages":[{"name":"v/a","version":"v1.2.3"}],"packages-dev":[{"name":"v/b","version":"dev-main"}]}', "v/a@1.2.3"],
  "Cargo.lock": ["crates.io", '[[package]]\nname = "me"\nversion = "0.1.0"\n\n[[package]]\nname = "a"\nversion = "1.2.3"\nsource = "registry+https://x"\n', "a@1.2.3"],
  "App.csproj": ["NuGet", '<PackageReference Include="A" Version="1.2.3" />\n<PackageReference Include="B"><Version>2.0.0</Version></PackageReference>\n<PackageReference Include="C" />', "A@1.2.3 B@2.0.0"],
  "packages.config": ["NuGet", '<package id="A" version="1.2.3" targetFramework="net48" />', "A@1.2.3"],
  "packages.lock.json": ["NuGet", '{"dependencies":{"net8.0":{"A":{"type":"Direct","resolved":"1.2.3"},"me":{"type":"Project"}}}}', "A@1.2.3"],
  "pubspec.lock": ["Pub", 'packages:\n  a:\n    dependency: "direct main"\n    description:\n      name: a\n    source: hosted\n    version: "1.2.3"\n  flutter:\n    source: sdk\n    version: "0.0.0"\n', "a@1.2.3"],
  "mix.lock": ["Hex", '%{\n  "a": {:hex, :a, "1.2.3", "hash", [:mix], [], "hexpm", "x"},\n}', "a@1.2.3"],
  "renv.lock": ["CRAN", '{"Packages":{"A":{"Package":"A","Version":"1.2.3","Source":"Repository"}}}', "A@1.2.3"],
  "Package.resolved": ["SwiftURL", '{"pins":[{"location":"https://github.com/x/a.git","state":{"version":"1.2.3"}},{"location":"https://github.com/x/b","state":{"branch":"main"}}]}', "github.com/x/a@1.2.3"]
};

for (const [path, [ecosystem, text, expected]] of Object.entries(CASES)) test(`reads ${path}`, () => {
  const deps = parseDependencies(path, text);
  assert.equal(deps.map(d => `${d.name}@${d.version}`).join(" "), expected);
  assert.ok(deps.every(d => d.ecosystem === ecosystem));
});
