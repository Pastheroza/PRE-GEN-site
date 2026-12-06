// /quiz keeps legal.html's promise: nothing stored, nothing sent, no tracker. Run: node --test test/quiz.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { level, points } from "../quiz.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const js = readFileSync(ROOT + "quiz.js", "utf8");
const html = readFileSync(ROOT + "quiz.html", "utf8");

test("three levels from the points; the lowest and highest answers land on the ends", () => {
  assert.deepEqual([0, 2, 3, 5, 6, 9].map(level), [0, 0, 1, 1, 2, 2]);
  for (const kind of ["person", "company"]) {
    assert.equal(level(points(kind, [0, 0, 1])), 0);   // "I would rather not say" / "Not that I know of" score nothing
    assert.equal(level(points(kind, [3, 3, 0])), 2);   // top two answers and a seen fake
  }
});

test("nothing leaves the page and nothing is stored", () => {
  assert.doesNotMatch(js, /localStorage|sessionStorage|indexedDB|document\.cookie|fetch\(|XMLHttpRequest|sendBeacon|WebSocket|gtag|fbq/);
  assert.doesNotMatch(html, /<script(?![^>]*(\bsrc=|ld\+json))[^>]*>|\son[a-z]+=|<img[^>]*src="https?:/);   // CSP: no inline script, no third party
});

test("no style attribute is written (CSP style-src 'self')", () => {
  assert.doesNotMatch(js, /style:\s*["'`]|setAttribute\(\s*["']style|\.cssText/);
});

test("the doors out carry no answers", () => {
  const links = [...js.matchAll(/const (REGISTER|OTHERS) = "([^"]+)"/g)].map((m) => m[2]);
  assert.deepEqual(links, ["https://www.prampta.com/start?path=tog&src=quiz", "/tog/create"]);
  assert.doesNotMatch(js, /href[^;]*(kind|picks|lv|name)\b.*\+|\?[a-z]+=\$\{/);
});

test("the page does not promise what a ToG cannot", () => {
  assert.match(js, /does not stop a service that never asks/);
  assert.match(js, /does not remove fakes that already exist/);
  assert.doesNotMatch(js, /ToG Protocol|your face has been|you have been/i);
});
