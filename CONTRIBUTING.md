# Contributing

You need Node.js 20 or newer. There is nothing to install.

```sh
npm run build   # rebuild docs/index.html
npm run check   # confirm the page is up to date and run the tests
```

Do not edit `docs/index.html` by hand. It is built from `src/` and `web/`.

## What to work on

Language support is the best place to help. A language pull request should change only these files:

- `src/rules.js` and `src/languages.js`
- `test/examples.js`
- `docs/index.html`, by running `npm run build`

Please do not change the core logic: how files are scanned, how the answer is decided, or the page itself. If a language needs a change there, open an issue first. Rules whose id starts with `data-` or `door-` can turn a project red, so leave those to the maintainer too.

## Add a rule

1. Add an entry to `src/rules.js`. The comment at the top explains each field.
2. Add one line that must match and one that must not to `test/examples.js`. The tests fail without them.
3. Run `npm run build`, then `npm run check`.

Prefer a narrow pattern: a rule that raises too many false alarms gets ignored. Never commit a real secret, not even an old one. Assemble fake ones from pieces, as the existing examples do.

## Add a language

Add its file pattern to `src/languages.js` and its comment style to `HASH` or `SLASH`, then add rules.

## Add a dependency format

Add a parser to `PARSERS` in `src/dependencies.js` and a sample to `test/dependencies.test.js`. The ecosystem name must be one that [OSV supports](https://ossf.github.io/osv-schema/#defined-ecosystems).

## Where things are

| Path | Purpose |
| --- | --- |
| `src/scan.js` | Picks files, runs rules, collects results |
| `src/assess.js` | Turns results into an answer |
| `src/osv.js` | Vulnerability lookup |
| `src/github.js`, `src/local.js` | Where files come from |
| `bin/maitscan.js` | Command-line tool |
| `web/` | Page source |
| `action.yml` | GitHub Action |
