// The site as Vercel serves it (vercel.json, cleanUrls): every internal link and #anchor leads somewhere, the addresses
// that posters, programs and signed statements use still work, and no page keeps what ToG-L 2.0 replaced.
// Run: node --test test/site.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (f) => readFileSync(ROOT + f, "utf8");
const { redirects } = JSON.parse(read("vercel.json"));
const isFile = (f) => existsSync(ROOT + f) && statSync(ROOT + f).isFile();
/** A path -> the file it is served from, after at most one redirect, or null. */
function served(path, hop = 0) {
  const [p, hash] = path.split("#");
  const r = redirects.find((x) => !x.has && x.source === p);
  if (r) return hop ? null : served(r.destination.replace("https://www.pregen.org", ""), 1);
  const f = p.slice(1), file = [f, f + ".html", f + "/index.html"].find(isFile);
  return file ? { file, hash } : null;
}
const anchor = (file, id) => !id || !file.endsWith(".html") || new RegExp(`\\sid="${id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`).test(read(file));
const pages = readdirSync(ROOT, { recursive: true }).map((f) => f.split("\\").join("/"))
  .filter((f) => f.endsWith(".html") && !/(^|\/)(\.git|\.claude|node_modules)\/|^(packages|test|spec|examples)\//.test(f));

test("every internal link and its #anchor leads somewhere", () => {
  for (const f of pages) for (const [, href] of read(f).matchAll(/\shref="((?:\/|#)[^"]*)"/g)) {
    const s = href.startsWith("#") ? { file: f, hash: href.slice(1) } : served(href);
    assert.ok(s, `${f}: ${href}`);
    assert.ok(anchor(s.file, s.hash), `${f}: ${href} (no such section)`);
  }
});

test("the old addresses still work", () => {
  const to = (p) => { const s = served(p); assert.ok(s && anchor(s.file, s.hash), p); return s.file + (s.hash ? "#" + s.hash : ""); };
  for (const p of ["/quiz", "/tog/create", "/lookup", "/tog", "/tog/1.0", "/tog/1.0/deed", "/tog/1.0/legal-code.txt", "/tog/document",
    "/registries.json", "/registries.v3.json", "/docs/pg-code", "/docs/provider.md", "/docs/registry.md", "/connect", "/contact",
    "/tog/agent.md", "/tog/files/ToG-L-1.0.pdf", "/tog/registry-standard", "/ecosystem", "/for-ai", "/for-brands", "/spec/PRE-GEN-v5.pdf"]) to(p);
  assert.deepEqual(["/protect", "/organizations", "/docs/two-layers", "/check-file", "/support", "/map"].map(to),
    ["tog/create.html", "tog/create.html", "docs/index.html#free-check", "after-gen.html#check-file", "contact.html#support", "homepage.html"]);
});

test("the sitemap lists real pages, each under its own address", () => {
  const urls = [...read("sitemap.xml").matchAll(/<loc>https:\/\/www\.pregen\.org([^<]+)<\/loc>/g)].map((m) => m[1]);
  for (const u of urls) {
    assert.ok(!redirects.some((r) => r.source === u), u);
    assert.ok(read(served(u).file).includes(`<link rel="canonical" href="https://www.pregen.org${u}">`), u);
  }
  assert.equal(new Set(urls).size, urls.length);
});

test("no page keeps what ToG-L 2.0 replaced", () => {
  for (const f of [...pages, "tog.js", "quiz.js", "site.js", "llms.txt", "get-started.md", "register/agent.md", "tog/agent.md"]) {
    assert.doesNotMatch(read(f), /Get your line|A No always wins, whatever|"\/(protect|organizations|docs\/two-layers|support|map|check-file)"/, f);
  }
  const human = ["homepage.html", "tog/create.html", "record.html", "after-gen.html", "faq.html"];
  for (const f of human) assert.doesNotMatch(read(f).match(/<main[^]*<\/main>/)[0], /certified|guarantee|prevents? deepfakes?|approved registr/i, f);
});

test("the home page keeps its blocks and their order", () => {
  const h = read("homepage.html").match(/<main[^]*<\/main>/)[0];
  assert.deepEqual([...h.matchAll(/<h[12][^>]*>([^<]+)</g)].map((m) => m[1]), ["Terms of Generation", "What it is for", "Our mission",
    "Four parts", "Where to start", "ToG-Licence Family", "Check a ToG code"]);
});
