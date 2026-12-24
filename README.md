<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/bvenkata/maitscan/main/web/logo/maitscan-behind-logo-dark.svg">
  <img src="https://raw.githubusercontent.com/bvenkata/maitscan/main/web/logo/maitscan-behind-logo-light.svg" alt="MaitScan logo" width="360">
</picture>

# MaitScan

**Check an open-source project before you use it.**

[Try it in your browser](https://bvenkata.github.io/maitscan/) · [Command line](#command-line) · [GitHub Action](#github-action) · [Contribute](CONTRIBUTING.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/bvenkata/maitscan/main/docs/images/example-dark.png">
  <img src="https://raw.githubusercontent.com/bvenkata/maitscan/main/docs/images/example-light.png" alt="MaitScan result for OWASP/NodeGoat: not recommended as it stands, with 55 issues shown by severity, type and file, and seven checks below" width="800">
</picture>

<sub>A real scan of <a href="https://github.com/OWASP/NodeGoat">OWASP/NodeGoat</a>, a project made vulnerable on purpose for security training.</sub>

</div>

MaitScan helps you decide whether to use an open-source project. It shows where your data can go, and checks the license against your planned use, dependencies with known vulnerabilities, risky code, leaked secrets and maintenance, then gives a plain answer with the evidence behind it.

It covers over 20 languages and 12 package ecosystems. It uses no AI, has no dependencies of its own, and never runs the code it scans.

Use it as a web page, a command-line tool or a GitHub Action.

## Quick start

### Web page

Open **[bvenkata.github.io/maitscan](https://bvenkata.github.io/maitscan/)** and enter a public GitHub repo URL. There is nothing to install. The scan runs in your browser. Under **Export**, you can download the results as an HTML report, as a Markdown prompt that a coding agent can use to fix the issues, or as feedback to send to the project's owner. You can also download [`docs/index.html`](docs/index.html) and open it from your computer.

### Command line

Needs Node.js 20 or newer.

```sh
git clone https://github.com/bvenkata/maitscan
node maitscan/bin/maitscan.js path/to/your/project
node maitscan/bin/maitscan.js https://github.com/owner/repo
```

### GitHub Action

Save this as `.github/workflows/maitscan.yml` to check every pull request. The results appear on the run page.

```yaml
name: MaitScan
on: [pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: bvenkata/maitscan@v0.1.0
        with:
          fail-on: high
```

| Input | Default | Effect |
| --- | --- | --- |
| `fail-on` | `high` | Fail at or above `critical`, `high`, `medium` or `low`. `none` only reports. |
| `path` | `.` | Folder to scan |
| `exclude` | | Files or folders to skip, one per line |
| `offline` | `false` | `true` skips the dependency lookup |
| `format`, `output` | `text` | Write a `text`, `json` or `sarif` report to a file |

The Action uses the Node.js already on GitHub's runners. On your own runner, install Node.js 20 or newer.

## How it decides

There is no AI and no hidden score. Seven checks each get a result, and the most serious one sets the answer:

| Answer | When |
| --- | --- |
| **Not recommended as it stands** | No license, a license that conflicts with your planned use, a dependency that ships with the project and is malicious or has a critical vulnerability, code that sends data to a tracking service, signs of an attack, or a visitor's input going straight to code or the database |
| **Review before you use it** | Something needs a person to look at it, or a check could not be completed |
| **No blockers found** | All seven checks passed |

Findings in tests, docs and developer tools are listed separately and do not change the answer. When a lockfile does not say which packages only developers install, critical vulnerabilities lead to "Review" instead. The rules are in [`src/assess.js`](src/assess.js). License results are general information, not legal advice.

## What it checks

| Area | Coverage |
| --- | --- |
| Languages | Python, JavaScript, TypeScript, Vue, Svelte, HTML, Java, Kotlin, Scala, Go, Ruby, PHP, C#, C, C++, Rust, Swift, Dart, Elixir, Perl, R, Lua, Solidity, shell, PowerShell |
| Infrastructure | Dockerfile, Terraform, Kubernetes YAML, GitHub Actions workflows |
| Data and connections | Outside servers named in the code, analytics and telemetry, access to keys, screen, camera or saved passwords, install scripts, and attack signs: hidden code that runs itself, remote shells, crypto miners, environment variables sent out |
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
| `--summary <file>` | Also add a short Markdown report to a file |
| `--fail-on <severity>` | Exit 1 on findings at or above `critical`, `high`, `medium` or `low` |
| `--exclude <path>` | Skip a file or folder. Can be repeated. |
| `--use <plan>` | For GitHub URLs, how you plan to use the project: `closed` (default), `hosted`, `internal` or `open` |
| `--offline` | Skip the dependency lookup |

With `--fail-on`, an incomplete scan exits 2 so that it cannot pass by accident. Set `GITHUB_TOKEN` to raise GitHub's rate limit when scanning a URL.

To accept a finding in your own code, add a comment with its rule id to that line:

```python
eval(expression)  # maitscan-ignore: python-eval
```

These comments have no effect when scanning a URL, so a repo cannot hide its own findings.

## Limits

MaitScan matches patterns one line at a time. It does not follow data through a program, so expect false alarms and missed issues. **A clean report does not prove that code is safe.**

It skips folders that usually hold third-party or generated code (such as `node_modules`, `vendor`, `dist` and `build`), very large files, and lines over 1,000 characters. The web page reads up to 600 files per repo. It does not look at git history, where old secrets may remain.

## Privacy

Code is scanned on your own machine. Dependency names and versions are sent to osv.dev unless you use `--offline`. Scanning a URL also contacts GitHub. Nothing else is sent, and suspected secrets are never shown in reports.

## Contributing

New rules and languages are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
