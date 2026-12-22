# MaitScan

MaitScan checks source code for risky patterns, leaked secrets and dependencies with known vulnerabilities. It covers over 20 languages and 12 package ecosystems. It uses no AI, has no dependencies of its own, and never runs the code it scans.

Use it as a web page, a command-line tool or a GitHub Action.

## Quick start

**Web page:** open **[bvenkata.github.io/maitscan](https://bvenkata.github.io/maitscan/)** and enter a public GitHub repo URL. There is nothing to install. The scan runs in your browser. You can also download [`docs/index.html`](docs/index.html) and open it from your computer.

**Command line** (Node.js 20 or newer):

```sh
git clone https://github.com/bvenkata/maitscan
node maitscan/bin/maitscan.js path/to/your/project
node maitscan/bin/maitscan.js https://github.com/owner/repo
```

**GitHub Action:**

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@v4
  - uses: bvenkata/maitscan@main   # better: pin a commit SHA
    with:
      fail-on: high
```

## What it checks

| Area | Coverage |
| --- | --- |
| Languages | Python, JavaScript, TypeScript, Vue, Svelte, HTML, Java, Kotlin, Scala, Go, Ruby, PHP, C#, C, C++, Rust, Swift, Dart, Elixir, Perl, R, Lua, Solidity, shell, PowerShell |
| Infrastructure | Dockerfile, Terraform, Kubernetes YAML, GitHub Actions workflows |
| Secrets | AWS, GitHub, GitLab, Slack, Stripe, Google, Anthropic, OpenAI, npm, PyPI, SendGrid, private keys, connection URLs, `.env` files, hardcoded passwords |

Depth varies. Python, JavaScript and PHP have the most rules, while Swift, Dart and Kotlin have only a few. Run `maitscan --rules` for the full list.

Dependencies are looked up in the [OSV](https://osv.dev) database:

| Ecosystem | Files read |
| --- | --- |
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` |
| PyPI | `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock` |
| Go | `go.mod` |
| Maven | `pom.xml`, `*.gradle`, `*.gradle.kts`, `gradle.lockfile`, `*.versions.toml` |
| RubyGems | `Gemfile.lock` |
| Packagist | `composer.lock` |
| crates.io | `Cargo.lock` |
| NuGet | `*.csproj`, `*.fsproj`, `*.vbproj`, `Directory.Packages.props`, `packages.config`, `packages.lock.json` |
| Pub, Hex, CRAN, Swift | `pubspec.lock`, `mix.lock`, `renv.lock`, `Package.resolved` |

Only exact versions are checked. Version ranges are ignored, so commit a lockfile for full coverage.

## Command-line options

| Option | Effect |
| --- | --- |
| `--format text\|json\|sarif` | Report format. SARIF works with GitHub code scanning. |
| `--output <file>` | Write the report to a file |
| `--fail-on <severity>` | Exit 1 on findings at or above `critical`, `high`, `medium` or `low` |
| `--exclude <path>` | Skip a file or folder. Can be repeated. |
| `--offline` | Skip the dependency lookup |

With `--fail-on`, an incomplete scan exits 2 so that it cannot pass by accident. Set `GITHUB_TOKEN` to raise GitHub's rate limit when scanning a URL.

To accept a finding in your own code, add a comment with its rule id to that line:

```python
eval(expression)  # maitscan-ignore: python-eval
```

These comments have no effect when scanning a URL, so a repo cannot hide its own findings.

## Limits

MaitScan matches patterns one line at a time. It does not follow data through a program, so expect false alarms and missed issues. **A clean report does not prove that code is safe.**

It skips folders that usually hold third-party or generated code (such as `node_modules`, `vendor`, `dist` and `build`), very large files, and lines over 1,000 characters. The web page reads up to 400 files per repo. It does not look at git history, where old secrets may remain.

## Privacy

Code is scanned on your own machine. Dependency names and versions are sent to osv.dev unless you use `--offline`. Scanning a URL also contacts GitHub. Nothing else is sent, and suspected secrets are never shown in reports.

## Contributing

New rules and languages are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
