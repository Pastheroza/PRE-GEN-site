// /quiz keeps legal.html's promise: nothing stored, nothing sent, no tracker. Run: node --test test/quiz.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { score, band, parts, history, steps, verdict, limits, shareText, canShare, CATS, VERDICT } from "../quiz.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const js = readFileSync(ROOT + "quiz.js", "utf8");
const html = readFileSync(ROOT + "quiz.html", "utf8");

const ask = CATS.filter((c) => !c.ask);

const answers = (all, past = 0) => [all, all, all, all, all, all, past];

test("seven questions of three answers give a score from 1 to 8 in every category", () => {
  assert.equal(ask.length, 8);
  for (const c of ask) {
    assert.equal(c.qs.length, 7, c.id);
    for (const x of c.qs) assert.ok(x.a.length === 3 && x.a[1][1] && x.a[2][1], x.title);
    assert.deepEqual(c.qs.map((x) => x.d).indexOf("past"), 6, c.id);   // the floor reads the seventh answer
  }
  assert.equal(score(answers(0)), 1);
  assert.equal(score(answers(1)), 4);
  assert.equal(score(answers(2, 2)), 8);
  assert.equal(score(answers(0, 2)), 6);   // it has happened: never below 6
  assert.equal(score(answers(0, 1)), 2);
  assert.deepEqual([1, 2, 3, 4, 5, 6, 7, 8].map(band), [0, 0, 1, 1, 1, 2, 2, 2]);
});

test("Share passes on the score and the quiz address only, and is not offered for a child", () => {
  assert.equal(shareText(4), "PRE-GEN ToG Score: 4/8. An AI fake or copy could happen.\nhttps://www.pregen.org/quiz");
  assert.match(shareText(1), /1\/8\. An AI fake or copy is less likely\./);
  assert.match(shareText(8), /8\/8\. An AI fake or copy is likely\./);
  assert.deepEqual(CATS.filter((c) => !canShare(c)).map((c) => c.id), ["child", "provider"]);
});

test("every category has a pick, a ToG sentence, and steps that cost nothing", () => {
  assert.equal(CATS.length, 9);
  for (const c of CATS) assert.ok(c.pick && c.does && (c.ask || (c.about && ["fake", "copy"].includes(c.noun))), c.id);
  assert.equal(VERDICT.length, 3);
  for (const c of ask) {
    assert.ok(verdict(c, answers(2, 2)).includes(c.noun), c.id);
    assert.ok(steps(c, answers(0)).length >= 1, c.id);
  }
  assert.equal(steps(ask[0], answers(0)).length, 1);
  assert.equal(steps(ask[0], answers(2)).length, 2);
});

test("the result shows the person's own answers back", () => {
  const [copy, reason] = parts(CATS[0], [2, 1, 0, 0, 0, 0, 0]);
  assert.deepEqual([copy.word, copy.named], ["Some", ["many public photos", "short voice clips"]]);
  assert.deepEqual([reason.word, reason.named], ["Weak", []]);
  assert.deepEqual(parts(CATS[0], answers(2)).map((r) => r.word), ["A lot", "Strong"]);
  assert.equal(history(CATS[0], answers(0, 2)).note, "It has happened once, so the score is at least 6.");
  assert.deepEqual([history(CATS[2], answers(0)).title, history(CATS[2], answers(0)).note], ["Copied before", ""]);
});

test("nothing leaves the page and nothing is stored", () => {
  assert.doesNotMatch(js, /localStorage|sessionStorage|indexedDB|document\.cookie|fetch\(|XMLHttpRequest|sendBeacon|WebSocket|gtag|fbq/);
  assert.doesNotMatch(html, /<script(?![^>]*(\bsrc=|ld\+json))[^>]*>|\son[a-z]+=|<img[^>]*src="https?:/);   // CSP: no inline script, no third party
});

test("no style attribute is written (CSP style-src 'self')", () => {
  assert.doesNotMatch(js, /style:\s*["'`]|setAttribute\(\s*["']style|\.cssText/);
});

test("the doors out carry no answers and name no registry", () => {
  const links = [...js.matchAll(/const (CREATE|REGISTRIES|CONNECT) = "([^"]+)"/g)].map((m) => m[2]);
  assert.deepEqual(links, ["/tog/create", "/registries", "/connect"]);
  assert.doesNotMatch(js, /href[^;]*(kind|picks|ticked|name)\b.*\+|\?[a-z]+=\$\{/);
  assert.doesNotMatch(js + html, /prampta|https?:\/\/(?!www\.pregen\.org|schema\.org|chatgpt\.com|claude\.ai|github\.com)/i);
});

test("the page does not promise what a ToG cannot", () => {
  const [person, brand] = [CATS[0], CATS[2]];
  assert.equal(limits(person, answers(0)), "The line is free and needs no account. Registration needs one. Neither can stop someone who ignores it.");
  assert.equal(limits(brand, answers(0)), "The line is free and needs no account. It cannot stop someone who ignores it.");
  assert.deepEqual(CATS.filter((c) => c.also).map((c) => c.id), ["face", "child"]);
  assert.match(limits(person, answers(0, 2)), /does not remove fakes already made\.$/);
  assert.match(limits(brand, answers(0, 2)), /does not remove copies already made\.$/);
  assert.equal(verdict(person, answers(0)), "A fake is less likely");
  assert.equal(verdict(person, answers(0, 2)), "A fake is likely");
  assert.equal(verdict(brand, answers(1)), "A copy could happen");
  assert.doesNotMatch(js, /ToG Protocol|your face has been|you have been/i);
});

test("no promise the legal notes forbid (08-NO-CAMPAIGN 7.1)", () => {
  assert.doesNotMatch(js, /protected forever|guarantee|\bblock|100 ?%|courts accept|we will remove|we monitor/i);
});
