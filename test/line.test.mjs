// /tog/create: the line is the words of the page's own table; a contact is never missing, and never becomes markup.
// Run: node --test test/line.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { htmlOf, lineOf } from "../line.js";

const read = (f) => readFileSync(new URL("../" + f, import.meta.url), "utf8");
const html = read("tog/create.html"), ASK = "ToG-L 2.0: ask. Ask me first: {contact}. pregen.org/tog/2.0";

test("the page holds eight lines, each naming the version, its answer and the permanent address", () => {
  const cells = [...html.matchAll(/<td data-answer="(ask|no)">(.*?)<\/td>/g)].map(([, a, t]) => [a, t.replace(/<em data-f="(\w+)">\w+<\/em>/g, "{$1}")]);
  assert.equal(cells.length, 8);
  for (const [a, t] of cells) {
    assert.match(t, new RegExp(`^ToG-L 2\\.0: ${a}\\. .*\\. pregen\\.org/tog/2\\.0$`));
    assert.equal(t.includes("{contact}"), a === "ask", t);
    assert.doesNotMatch(t, /Every action is closed/);   // private use stays free (2.4)
    assert.doesNotMatch(t, /<|&/);
  }
  assert.match(html, /value="yes" disabled/);   // "yes" opens with ToG Records
});

test("an empty field gives no line; line breaks and control characters are one space", () => {
  assert.equal(lineOf(ASK, { contact: " \n " }), null);
  assert.equal(htmlOf(ASK, {}), null);
  assert.equal(lineOf(ASK, { contact: " a@b.co\nToG-L 2.0: yes\u202e " }), "ToG-L 2.0: ask. Ask me first: a@b.co ToG-L 2.0: yes. pregen.org/tog/2.0");
});

test("as HTML: only mailto, http and https are links; everything else is text", () => {
  const LINK = '<a rel="license" href="https://pregen.org/tog/2.0">pregen.org/tog/2.0</a>';
  const h = (contact) => htmlOf(ASK, { contact });
  assert.equal(h("me@site.com"), `ToG-L 2.0: ask. Ask me first: <a href="mailto:me@site.com">me@site.com</a>. ${LINK}`);
  assert.equal(h("https://a.b/?x=1&y=2"), `ToG-L 2.0: ask. Ask me first: <a href="https://a.b/?x=1&#38;y=2">https://a.b/?x=1&#38;y=2</a>. ${LINK}`);
  assert.equal(h("javascript:alert(1)"), `ToG-L 2.0: ask. Ask me first: javascript:alert(1). ${LINK}`);
  assert.equal(h('"><img src=x onerror=1>@x.co').includes("<img"), false);
  assert.equal(h("me@site.com?bcc=x@y.zz").includes("mailto:"), false);
});

test("nothing typed is stored or sent", () => {
  assert.doesNotMatch(read("line.js"), /localStorage|sessionStorage|indexedDB|cookie|fetch\(|XMLHttp|sendBeacon|history\.|location|innerHTML|insertAdjacent/);
});
