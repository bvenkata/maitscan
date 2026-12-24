import test from "node:test";
import assert from "node:assert/strict";
import { toSummary } from "../src/summary.js";

const finding = { severity: "High", title: "Risky call", path: "src/a.js", line: 3, fix: "Remove it.", rule: "x", code: "" };
const result = findings => ({ findings, filesScanned: 2, dependenciesChecked: 1, notes: [] });

test("summary counts findings and lists where they are", () => {
  const text = toSummary(result([finding]));
  assert.match(text, /\| 0 \| 1 \| 0 \| 0 \|/);
  assert.match(text, /\| High \| Risky call \| src\/a\.js:3 \| Remove it\. \|/);
});

test("summary neutralises Markdown and HTML from file names", () => {
  const text = toSummary(result([{ ...finding, path: "a|b\n<img src=x>[c](http://evil)`.js" }]));
  assert.doesNotMatch(text, /<img|\[c\]|a\|b|`/);
  assert.equal(text.split("\n").filter(l => l.startsWith("| High")).length, 1);
});

test("summary shortens long lists and says when nothing matched", () => {
  assert.match(toSummary(result([finding, finding, finding]), 2), /1 more in the full report/);
  assert.match(toSummary(result([])), /No issues matched/);
});
