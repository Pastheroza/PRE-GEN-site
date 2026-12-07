// /organizations says what a ToG gives an organization and where it stops, and promises nothing the product does not do.
// Run: node --test test/organizations.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const ROOT = new URL("../", import.meta.url).pathname;
const html = readFileSync(ROOT + "organizations.html", "utf8");
const main = html.match(/<main[\s\S]*<\/main>/)[0];

test("it is findable: canonical, title, sitemap, site map", () => {
  assert.match(html, /<link rel="canonical" href="https:\/\/www\.pregen\.org\/organizations">/);
  assert.match(html, /<title>ToG for organizations/);
  assert.ok(readFileSync(ROOT + "sitemap.xml", "utf8").includes("<loc>https://www.pregen.org/organizations</loc>"));
  assert.ok(readFileSync(ROOT + "map.html", "utf8").includes('href="/organizations"'));
});

test("it states the limits and the person's own say", () => {
  assert.match(main, /does not find or remove fakes/);
  assert.match(main, /never asks|that never asks/);
  assert.match(main, /A person's answer stays theirs/);
});

test("it does not promise what is not released", () => {
  assert.doesNotMatch(main, /single sign-on|\bSSO\b|SAML|OpenID|identity provider/i);
  assert.doesNotMatch(main, /certified|guarantee|prevents? deepfakes?|church/i);
});

test("CSP-safe: no inline script, style attribute or third-party asset", () => {
  assert.doesNotMatch(main, /\sstyle=|<script|<img|<iframe/i);
});
