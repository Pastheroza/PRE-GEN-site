// /quiz keeps legal.html's promise: nothing stored, nothing sent, no tracker. Run: node --test test/quiz.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { level, points, CATS, RESULT } from "../quiz.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const js = readFileSync(ROOT + "quiz.js", "utf8");
const html = readFileSync(ROOT + "quiz.html", "utf8");

const ask = CATS.filter((c) => !c.ask);

test("three levels from the points; the lowest and highest answers land on the ends, in every category", () => {
  assert.deepEqual([0, 2, 3, 5, 6, 9].map(level), [0, 0, 1, 1, 2, 2]);
  assert.equal(ask.length, 8);
  for (const c of ask) {
    assert.equal(level(points(c, [0, 0, 1])), 0);   // "I would rather not say" / "Not that I know of" score nothing
    assert.equal(level(points(c, [3, 3, 0])), 2);   // top two answers and a seen fake
  }
});

test("every category has a pick, a ToG sentence and a result for each level", () => {
  assert.equal(CATS.length, 9);
  for (const c of CATS) { assert.ok(c.pick && c.does, c.id); assert.ok(c.ask || (c.the && c.next !== undefined), c.id); }
  assert.equal(RESULT.length, 3);
  for (const c of ask) for (const [, text] of RESULT) assert.ok(text(c.the).length > 40);
});

test("nothing leaves the page and nothing is stored", () => {
  assert.doesNotMatch(js, /localStorage|sessionStorage|indexedDB|document\.cookie|fetch\(|XMLHttpRequest|sendBeacon|WebSocket|gtag|fbq/);
  assert.doesNotMatch(html, /<script(?![^>]*(\bsrc=|ld\+json))[^>]*>|\son[a-z]+=|<img[^>]*src="https?:/);   // CSP: no inline script, no third party
});

test("the link to prampta.com adds only a fixed tile label, and a child's adds none", () => {
  const tiles = Object.fromEntries(CATS.map((c) => [c.id, c.tile]));
  assert.deepEqual(tiles, { face: "me", child: undefined, brand: "company", character: "work", work: "work", product: "product", ai: "product", team: "company", provider: undefined });
  assert.match(js, /`\$\{REGISTER\}&for=\$\{cat\.tile\}`/);
});

test("no style attribute is written (CSP style-src 'self')", () => {
  assert.doesNotMatch(js, /style:\s*["'`]|setAttribute\(\s*["']style|\.cssText/);
});

test("the doors out carry no answers", () => {
  const links = [...js.matchAll(/const (REGISTER|OTHERS|ORGS|CONNECT) = "([^"]+)"/g)].map((m) => m[2]);
  assert.deepEqual(links, ["https://www.prampta.com/start?path=tog&src=quiz", "/tog/create", "/organizations", "/connect"]);
  assert.doesNotMatch(js, /href[^;]*(kind|picks|lv|name)\b.*\+|\?[a-z]+=\$\{/);
});

test("the page does not promise what a ToG cannot", () => {
  assert.match(js, /does not stop a service that never asks/);
  assert.match(js, /does not remove fakes that already exist/);
  assert.doesNotMatch(js, /ToG Protocol|your face has been|you have been/i);
});

test("no promise the legal notes forbid (08-NO-CAMPAIGN 7.1)", () => {
  assert.doesNotMatch(js, /protected forever|guarantee|\bblock|100 ?%|courts accept|we will remove|we monitor/i);
});
