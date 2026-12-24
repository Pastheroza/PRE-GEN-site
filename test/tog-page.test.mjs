// /register and /tog/document (spec/drafts/tog-funnel.md): one module that imports only the ToG library, the CSP kept, the
// date of birth and the answers never anywhere but the fragment, only the one common legal text named (ToG-L 1.0 public
// draft 3, with its hash and link), /register public and /tog/document never indexed, and the same menu on every
// page. The cards: packages/verify-js/test/tog.test.js; the screens: test/tog-flow.test.mjs.
// Run: node --test test/tog-page.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";

const read = (f) => readFileSync(new URL("../" + f, import.meta.url), "utf8");
const exists = (f) => existsSync(new URL("../" + f, import.meta.url));
const html = read("register.html"), licence = read("tog.html"), doc = read("tog/document.html"), js = read("tog.js");

test("both pages load only their module, which imports only the ToG library; no inline script or style", () => {
  for (const page of [html, doc]) {
    assert.deepEqual(page.match(/<script[^>]*>/g), ['<script src="/theme.js">', '<script src="/site.js" defer>', '<script type="module" src="/tog.js">']);
    assert.doesNotMatch(page, /\sstyle=|<style|tog\.css/);   // the site's own styles.css, not the legal pages' paper
  }
  assert.deepEqual([...js.matchAll(/^import[^;]*from "([^"]+)"/gms)].map((m) => m[1]), ["/packages/verify-js/tog.js", "/tog-copy.js"]);
  assert.doesNotMatch(js, /innerHTML|insertAdjacentHTML|\.style\b|"style"|eval\(|new Function/);
  assert.match(read("vercel.json"), /style-src 'self';/);
});

test("/register is public, /tog/document is never indexed and sends no referrer", () => {
  assert.doesNotMatch(html, /noindex|DRAFT|[Nn]ot public/);
  assert.match(doc, /<meta name="robots" content="noindex">/);
  assert.match(doc, /<meta name="referrer" content="no-referrer">/);
  for (const url of ["/tog", "/tog/create", "/register", "/tog/1.0", "/tog/1.0/deed"]) assert.match(read("sitemap.xml"), new RegExp(`pregen\\.org${url}<`));
  assert.doesNotMatch(read("sitemap.xml"), /tog\/document/);
});

test("nothing is stored, and only the fragment carries answers", () => {
  assert.doesNotMatch(js, /localStorage|sessionStorage|indexedDB|document\.cookie|history\.|location\.(search|href\s*=)|URLSearchParams|\?tog=/);
  // The one link out: the registry's start URL with ?path=tog, never an answer, a date, a name or a domain; the answers are asked there.
  assert.deepEqual([...js.matchAll(/searchParams\.set\(("[^"]+"), ("[^"]+")\)/g)].map((m) => [m[1], m[2]]), [['"path"', '"tog"']]);
  assert.doesNotMatch(js, /encodeAnswers|r\.start \+/);
  // What is fetched: the signed list (or the local stand's), and a code's public status by the code alone.
  assert.deepEqual([...js.matchAll(/fetch\(("[^"]+")/g)].map((m) => m[1]), ['"/tog/1.0/legal-code.txt"', '"/test/tog-local/steward.json"', '"/api/lookup?code="']);
  assert.doesNotMatch(read("tog-copy.js"), /localStorage|sessionStorage|location|fetch\(/);   // the copy builder only builds a string
});

test("one common legal text: the pages name only ToG-L 1.0, link it, and never build a copy of the text", () => {
  // A link to /downloads (the published PDFs) is not a copy; a download attribute or a Blob would be. The one button
  // "Download your ToG-L" prints the Holder's copy (Section 16(g)) from the one text, fetched unchanged.
  for (const text of [html, doc, js]) assert.doesNotMatch(text, /ToG-[LB]-1\.0|prampta-likeness|\bdraft\b|Not in force|UNRELEASED|Blob|download(?!s)(?! your ToG-L)/i);
  assert.doesNotMatch(html, /ToG 1\.0/);
  assert.match(html, /ToG-L 1\.0/);
  assert.match(js, /el\("a", \{ href: "\/downloads" \}, "PDF and examples"\)/);
  assert.match(js, /el\("a", \{ href: "\/tog\/1\.0" \}, "Read the legal code"\)/);
  assert.match(js, /el\("a", \{ href: "\/tog\/1\.0\/deed" \}, "Read it in plain words"\)/);
  for (const f of ["tog/1.0/index.html", "tog/1.0/deed.html", "tog/1.0/legal-code.txt"]) assert.ok(exists(f), f);
  for (const f of ["tog.html", "tog/create.html", "register.html", "tog/document.html", "tog/1.0/index.html", "tog/1.0/deed.html", "homepage.html"]) {
    for (const [, href] of read(f).matchAll(/href="(\/[^"#]*)"/g)) {
      const p = href.slice(1);
      assert.ok([p, p + ".html", p + "/index.html"].some(exists), `${f}: ${href}`);
    }
  }
});

test("every page has the same header and footer, the current page aside", () => {
  const pages = [];
  const walk = (d) => readdirSync(new URL("../" + d, import.meta.url)).forEach((f) => {
    const p = d + f;
    if (["node_modules", "test", ".git", ".claude", "packages", "spec"].includes(f)) return;
    if (statSync(new URL("../" + p, import.meta.url)).isDirectory()) walk(p + "/");
    else if (p.endsWith(".html")) pages.push(p);
  });
  walk("");
  const part = (p, tag) => (read(p).match(new RegExp(`<${tag} class="(top|foot)">[^]*?</${tag}>`)) || [""])[0].replaceAll(' aria-current="page"', "");
  const menu = [...part("404.html", "header").matchAll(/<a href="([^"]+)">([^<]+)<\/a>/g)].map((m) => m[2]);
  assert.deepEqual(menu, ["Licence", "ToG Record", "PRE-GEN", "AFTER-GEN", "Create your ToG"]);
  assert.ok(pages.length >= 30, String(pages.length));
  for (const p of pages) for (const tag of ["header", "footer"]) assert.equal(part(p, tag), part("404.html", tag), `${p}: ${tag}`);
});

// /tog and /tog/2.0 are built from one source by spec/tools/tog_pages.py; test_tog_pages.py compares them word for word.
test("/tog is ToG-L 2.0, its permanent address is /tog/2.0, the homepage links it; no script of their own", () => {
  assert.equal(licence, read("tog/2.0/index.html"));
  assert.match(licence, /Before you release under a "yes"/);
  assert.match(read("homepage.html"), /<p class="lic-card-t">ToG-L 2\.0<small>Terms of Generation Licence<\/small><\/p>\n<p class="lic-card-links"><a href="\/tog">Read online<\/a>/);
  for (const page of [licence, read("homepage.html")]) {
    assert.deepEqual(page.match(/<script(?! type="application\/ld\+json")[^>]*>/g), ['<script src="/theme.js">', '<script src="/site.js" defer>']);
    assert.doesNotMatch(page, /\sstyle=|<style/);
  }
  for (const f of ["tog/1.0/index.html", "tog/1.0/deed.html"]) assert.match(read(f), /<strong>Earlier version\.<\/strong> Statements that cite ToG-L 1\.0 stay valid/);
});

test("the local stand is never deployed nor committed", () => {
  for (const f of [".vercelignore", ".gitignore"]) assert.match(read(f), /^test\/tog-local\/$/m, f);
  assert.doesNotMatch(read(".vercelignore"), /^!/m);
});
