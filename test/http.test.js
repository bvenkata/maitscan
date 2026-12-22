import test from "node:test";
import assert from "node:assert/strict";
import { request } from "../src/http.js";

const stall = (url, { signal }) => new Promise((_, reject) => {
  const keepAlive = setTimeout(() => {}, 5000);
  signal.addEventListener("abort", () => { clearTimeout(keepAlive); reject(signal.reason); });
});

test("a stalled request is retried, then reported", async () => {
  let calls = 0;
  const once = (url, o) => ++calls === 1 ? stall(url, o) : Promise.resolve("ok");
  assert.equal(await request(once, "https://x.test/", {}, r => r, { timeout: 20 }), "ok");
  await assert.rejects(request(stall, "https://x.test/", {}, r => r, { timeout: 20, attempts: 2 }), /No answer from x\.test/);
});

test("an answer from the server is not retried", async () => {
  let calls = 0;
  await assert.rejects(request(async () => { calls++; return {}; }, "https://x.test/", {}, () => { throw new Error("404"); }), /404/);
  assert.equal(calls, 1);
});
