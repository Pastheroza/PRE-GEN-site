// /quiz keeps legal.html's promise: nothing stored, nothing sent, no tracker. Run: node --test test/quiz.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { score, band, why, verdict, limits, shareText, canShare, CATS, VERDICT } from "../quiz.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const js = readFileSync(ROOT + "quiz.js", "utf8");
const html = readFileSync(ROOT + "quiz.html", "utf8");

const ask = CATS.filter((c) => !c.ask);

test("the score is 1 plus the ticks, so it runs from 1 to 8 in every category", () => {
  assert.equal(ask.length, 8);
  for (const c of ask) {
    assert.equal(c.ticks.length, 7, c.id);
    const all = c.ticks.map((_, i) => i);
    for (let k = 0; k <= 7; k++) assert.equal(score(all.slice(0, k)), k + 1);
  }
  assert.deepEqual([1, 2, 3, 4, 5, 6, 7, 8].map(band), [0, 0, 1, 1, 1, 2, 2, 2]);
});

test("Share passes on the score and the quiz address only, and is not offered for a child", () => {
  assert.equal(shareText(4), "My ToG Score: 4/8\n\u{1F7E6}\u{1F7E6}\u{1F7E6}\u{1F7E6}\u2B1C\u2B1C\u2B1C\u2B1C\nHow easily can AI fake yours? https://www.pregen.org/quiz");
  assert.deepEqual(CATS.filter((c) => !canShare(c)).map((c) => c.id), ["child", "provider"]);
});

test("every category has a pick, a ToG sentence, and a verdict and a reason for each score", () => {
  assert.equal(CATS.length, 9);
  for (const c of CATS) assert.ok(c.pick && c.does && (c.ask || (c.about && ["fake", "copy"].includes(c.noun))), c.id);
  assert.equal(VERDICT.length, 3);
  for (const c of ask) for (let n = 1; n <= 8; n++) {
    assert.ok(VERDICT[band(n)](c.noun).includes(c.noun), c.id);
    assert.match(why(c, c.ticks.map((_, i) => i).slice(0, n - 1)), /^Any(one can be faked|thing can be copied)/, c.id);
  }
  assert.match(why(ask[0], [0, 1, 2, 3, 4]), /add 5: photos online, voice online, open profile and 2 more\.$/);
  assert.equal(why(ask[0], []), "Anyone can be faked. That is your one square.");
  assert.equal(why(ask[0], [1]), "Anyone can be faked: 1 square. Your ticks add 1: voice online.");
  assert.equal(why(ask[0], [0, 1, 2, 3]), "Anyone can be faked: 1 square. Your ticks add 4: photos online, voice online, open profile, a voice family trusts.");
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
  const [person, brand] = [CATS[0], CATS[2]];
  assert.equal(limits(person, []), "Free at prampta.com. It works only where AI services ask.");
  assert.match(limits(person, [6]), /does not remove fakes already made\.$/);
  assert.match(limits(brand, [6]), /does not remove copies already made\.$/);
  assert.equal(verdict(person, [0]), "A fake is less likely");
  assert.equal(verdict(person, [6]), "A fake could happen");
  assert.equal(verdict(brand, [0, 1, 2, 3, 6]), "A copy is likely");
  assert.doesNotMatch(js, /ToG Protocol|your face has been|you have been/i);
});

test("no promise the legal notes forbid (08-NO-CAMPAIGN 7.1)", () => {
  assert.doesNotMatch(js, /protected forever|guarantee|\bblock|100 ?%|courts accept|we will remove|we monitor/i);
});
