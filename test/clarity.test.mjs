// Microsoft Clarity runs on the public pages only (legal.html#privacy). Run: node --test test/clarity.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SITE = readFileSync(ROOT + "site.js", "utf8");

// site.js on a page at `host` + `path`; returns the script addresses it inserted.
function run(host, path, nav = {}) {
  const added = [];
  const el = () => ({ classList: { toggle() {}, add() {}, remove() {} }, addEventListener() {}, setAttribute() {}, style: {} });
  const first = { parentNode: { insertBefore: (n) => added.push(n.src) } };
  const document = {
    documentElement: el(), addEventListener() {}, querySelector: () => null, querySelectorAll: () => [], getElementById: () => null,
    getElementsByTagName: () => [first], createElement: () => ({}),
  };
  vm.runInNewContext(SITE, { document, location: { hostname: host, pathname: path }, navigator: nav, window: {}, setTimeout() {}, fetch() {} });
  return added;
}

test("loads on the public pages of pregen.org", () => {
  for (const p of ["/homepage", "/", "/docs/sdk", "/tog/1.0", "/legal"])
    assert.deepEqual(run("www.pregen.org", p), ["https://www.clarity.ms/tag/ztkizx3q2w"], p);
});

test("not on a preview or a local copy", () => {
  for (const h of ["localhost", "127.0.0.1", "pregen-abc.vercel.app"]) assert.deepEqual(run(h, "/homepage"), [], h);
});

test("not where a person's answers or files are handled", () => {
  for (const p of ["/quiz", "/quiz.html", "/check-file", "/demo/callback", "/tog/create", "/tog/document"])
    assert.deepEqual(run("www.pregen.org", p), [], p);
});

test("not when the browser sends Global Privacy Control or Do Not Track", () => {
  assert.deepEqual(run("www.pregen.org", "/homepage", { globalPrivacyControl: true }), []);
  assert.deepEqual(run("www.pregen.org", "/homepage", { doNotTrack: "1" }), []);
});

test("the page CSP lets Clarity in, the file check and the PDFs keep theirs; the privacy text names it", () => {
  const rules = JSON.parse(readFileSync(ROOT + "vercel.json", "utf8")).headers;
  const csp = (src) => rules.find((r) => r.source === src).headers.find((h) => h.key === "Content-Security-Policy").value;
  assert.match(csp("/(.*)"), /script-src 'self' https:\/\/www\.clarity\.ms https:\/\/scripts\.clarity\.ms;/);
  assert.match(csp("/(.*)"), /connect-src 'self' https:\/\/\*\.clarity\.ms https:\/\/c\.bing\.com;/);
  assert.doesNotMatch(csp("/check-file"), /clarity/);
  assert.doesNotMatch(csp("/spec/:file*.pdf"), /clarity/);
  assert.match(readFileSync(ROOT + "legal.html", "utf8"), /Microsoft Clarity/);
});
