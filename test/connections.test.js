import test from "node:test";
import assert from "node:assert/strict";
import { docstringLines } from "../src/connections.js";
import { scanText } from "../src/scan.js";

const hosts = text => scanText("a.py", text).connections.map(c => c.host);
const call = 'requests.get("https://real.acme.io")';

test("addresses in Python docstrings are not connections", () => {
  assert.deepEqual(hosts(`"""Module.\n${call}\n"""\n`), []);
  assert.deepEqual(hosts(`def f():\n    r'''Usage::\n\n    ${call}\n    '''\n    ${call}\n`), ["real.acme.io"]);
  assert.deepEqual([...docstringLines('def f():\r\n    """a\r\n    b"""\r\n    x = 1\r\n')], [1, 2]);
});

test("text that the program uses still counts", () => {
  for (const code of [`x = """\n${call}\n"""`, `run(\n"""\n${call}\n""")`, `x = [\n"a",\n"""\n${call}\n"""]`, `"""\n${call}\n""".strip()`])
    assert.deepEqual(hosts(code), ["real.acme.io"], code);
});

test("quotes in strings and comments do not hide the code after them", () => {
  for (const before of [`x = """\ntext\n"""`, `# """`, `x = '"""'`, `x = "\\""`, `"""a \\""" b"""`, `it = "open`, `"""never closed`])
    assert.deepEqual(hosts(`${before}\n${call}\n`), ["real.acme.io"], before);
});

test("docstrings do not hide findings, and hostile text stays fast", () => {
  assert.equal(scanText("a.py", '"""\neval(input())\n"""').findings.length, 1);
  const began = Date.now();
  for (const s of ['"""\\', '"', '"""', "'''\"", " ", '\\"""']) docstringLines(s.repeat(500000 / s.length));
  assert.ok(Date.now() - began < 3000);
});
