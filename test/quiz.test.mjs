// /quiz keeps legal.html's promise: nothing stored, nothing sent, no tracker. Run: node --test test/quiz.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { score, band, shareText, canShare, CATS, RESULT } from "../quiz.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const js = readFileSync(ROOT + "quiz.js", "utf8");
const html = readFileSync(ROOT + "quiz.html", "utf8");

const ask = CATS.filter((c) => !c.ask);

test("the score runs from 1 to 8 and every value can be reached, in every category", () => {
  assert.equal(ask.length, 8);
  for (const c of ask) {
    const all = new Set();
    for (let a = 0; a < 4; a++) for (let m = 0; m < 4; m++) for (let f = 0; f < 3; f++) all.add(score(c, [a, m, f]));
    assert.deepEqual([...all].sort(), [1, 2, 3, 4, 5, 6, 7, 8]);
    assert.equal(score(c, [0, 0, 1]), 1);   // "No" and "Prefer not to say" score nothing
    assert.equal(score(c, [0, 0, 2]), 1);
    assert.equal(score(c, [3, 3, 0]), 8);
  }
  assert.deepEqual([1, 2, 3, 4, 5, 6, 7, 8].map(band), [0, 0, 1, 1, 2, 2, 3, 3]);
});

test("Share passes on the score and the quiz address only, and is not offered for a child", () => {
  assert.equal(shareText(4), "My ToG Score: 4/8\n\u{1F7E6}\u{1F7E6}\u{1F7E6}\u{1F7E6}\u2B1C\u2B1C\u2B1C\u2B1C\nHow easily can AI fake yours? https://www.pregen.org/quiz");
  assert.deepEqual(CATS.filter((c) => !canShare(c)).map((c) => c.id), ["child", "provider"]);
});

test("every category has a pick, a ToG sentence and a verdict for each score", () => {
  assert.equal(CATS.length, 9);
  for (const c of CATS) { assert.ok(c.pick && c.does, c.id); assert.ok(c.ask || (c.the && c.asks.length === 3), c.id); }
  assert.equal(RESULT.length, 4);
  for (const c of ask) for (let n = 1; n <= 8; n++) { const r = RESULT[band(n)]; assert.ok(r.label && r.text(c.the).includes(c.the), c.id); }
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
  assert.match(js, /works only where AI services ask/);
  assert.match(js, /does not remove fakes already made/);
  assert.doesNotMatch(js, /ToG Protocol|your face has been|you have been/i);
});

test("no promise the legal notes forbid (08-NO-CAMPAIGN 7.1)", () => {
  assert.doesNotMatch(js, /protected forever|guarantee|\bblock|100 ?%|courts accept|we will remove|we monitor/i);
});
