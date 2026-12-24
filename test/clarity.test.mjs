// Microsoft Clarity loads only after "Acknowledge" ("Accept" in Europe, next to "Decline"), on the public pages of pregen.org (legal.html#privacy).
// Run: node --test test/clarity.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SITE = readFileSync(ROOT + "site.js", "utf8");

// Runs site.js on a page at `host` + `path` with a saved choice `saved`. Returns what it did.
function run(host, path, { saved = null, nav = {}, zone = "Europe/Paris" } = {}) {
  const out = { tags: [], banner: null, store: saved === null ? {} : { "pg-analytics": saved }, consents: [], buttons: {} };
  const made = [];
  const el = (tag) => {
    const n = { tag, kids: [], on: {}, classList: { toggle() {}, add() {}, remove() {} }, style: {},
      setAttribute() {}, addEventListener(t, f) { n.on[t] = f; }, appendChild(k) { n.kids.push(k); return k; }, remove() { n.removed = true; } };
    made.push(n);
    return n;
  };
  const first = { parentNode: { insertBefore: (n) => out.tags.push(n.src) } };
  const body = { appendChild(n) { out.banner = n; return n; } };
  const document = {
    documentElement: el("html"), body, addEventListener() {}, querySelector: () => null, querySelectorAll: () => [], getElementById: () => null,
    getElementsByTagName: () => [first], createElement: el,
  };
  const window = {};
  const localStorage = { getItem: (k) => out.store[k] ?? null, setItem: (k, v) => { out.store[k] = v; }, removeItem: (k) => { delete out.store[k]; } };
  vm.runInNewContext(SITE, { document, window, location: { hostname: host, pathname: path }, navigator: nav, localStorage, setTimeout() {}, fetch() {}, Intl: { DateTimeFormat: () => ({ resolvedOptions: () => ({ timeZone: zone }) }) } });
  if (window.clarity) window.clarity.q?.forEach((a) => out.consents.push(a[1].analytics_Storage));
  for (const b of made.filter((n) => n.tag === "button")) out.buttons[b.textContent] = () => {
    b.on.click();
    if (window.clarity?.q) out.consents = [...window.clarity.q].map((a) => a[1].analytics_Storage);
  };
  out.window = window;
  return out;
}
const HOST = "www.pregen.org", TAG = "https://www.clarity.ms/tag/ztkizx3q2w";

test("first visit: the banner asks, nothing loads", () => {
  const r = run(HOST, "/homepage");
  assert.ok(r.banner); assert.deepEqual(r.tags, []); assert.deepEqual(Object.keys(r.buttons).sort(), ["Accept", "Decline"]);
});

test("Accept saves the choice and loads Clarity with analytics granted, ads denied", () => {
  const r = run(HOST, "/homepage");
  r.buttons.Accept();
  assert.equal(r.store["pg-analytics"], "yes"); assert.equal(r.banner.removed, true);
  assert.deepEqual(r.tags, [TAG]); assert.deepEqual(r.consents, ["granted"]);
});

test("outside Europe there is one button, and nothing loads before it is pressed; an unknown zone gets both", () => {
  for (const zone of ["America/Los_Angeles", "Asia/Tokyo"]) {
    const r = run(HOST, "/homepage", { zone });
    assert.deepEqual(Object.keys(r.buttons), ["Acknowledge"]); assert.deepEqual(r.tags, []);
    r.buttons.Acknowledge(); assert.equal(r.store["pg-analytics"], "yes"); assert.deepEqual(r.tags, [TAG]);
  }
  for (const zone of ["Atlantic/Canary", "Asia/Nicosia", "UTC", ""]) {
    assert.deepEqual(Object.keys(run(HOST, "/homepage", { zone }).buttons).sort(), ["Accept", "Decline"], zone);
  }
});

test("Decline saves the choice and loads nothing", () => {
  const r = run(HOST, "/homepage");
  r.buttons.Decline();
  assert.equal(r.store["pg-analytics"], "no"); assert.equal(r.banner.removed, true); assert.deepEqual(r.tags, []);
});

test("a saved yes loads Clarity without asking; a saved no neither asks nor loads", () => {
  const yes = run(HOST, "/docs/sdk", { saved: "yes" });
  assert.deepEqual(yes.tags, [TAG]); assert.equal(yes.banner, null);
  const no = run(HOST, "/docs/sdk", { saved: "no" });
  assert.deepEqual(no.tags, []); assert.equal(no.banner, null);
});

test("not where a person's answers or files are handled: no banner, no Clarity, even after a yes", () => {
  for (const p of ["/quiz", "/quiz.html", "/after-gen", "/register", "/demo/callback", "/tog/create", "/tog/document"]) {
    const r = run(HOST, p, { saved: "yes" });
    assert.deepEqual(r.tags, [], p); assert.equal(r.banner, null, p);
  }
});

test("Global Privacy Control or Do Not Track: no banner, no Clarity, even after a yes", () => {
  for (const nav of [{ globalPrivacyControl: true }, { doNotTrack: "1" }]) {
    const r = run(HOST, "/homepage", { saved: "yes", nav });
    assert.deepEqual(r.tags, []); assert.equal(r.banner, null);
  }
});

test("a preview or a local copy shows the banner but never loads Clarity", () => {
  for (const h of ["localhost", "127.0.0.1", "pregen-abc.vercel.app"]) {
    const r = run(h, "/homepage", { saved: "yes" }); assert.deepEqual(r.tags, [], h);
    const a = run(h, "/homepage"); a.buttons.Accept(); assert.deepEqual(a.tags, [], h);
  }
});

test("the page CSP lets Clarity in, the file check and the PDFs keep theirs; the privacy text and the button exist", () => {
  const rules = JSON.parse(readFileSync(ROOT + "vercel.json", "utf8")).headers;
  const csp = (src) => rules.find((r) => r.source === src).headers.find((h) => h.key === "Content-Security-Policy").value;
  assert.match(csp("/(.*)"), /script-src 'self' https:\/\/www\.clarity\.ms https:\/\/scripts\.clarity\.ms;/);
  assert.match(csp("/(.*)"), /connect-src 'self' https:\/\/\*\.clarity\.ms https:\/\/c\.bing\.com;/);
  assert.doesNotMatch(csp("/after-gen"), /clarity/);
  assert.doesNotMatch(csp("/spec/:file*.pdf"), /clarity/);
  const legal = readFileSync(ROOT + "legal.html", "utf8");
  assert.match(legal, /If you press Acknowledge in the banner \(Accept in Europe\), most pages load Microsoft Clarity/);
  assert.match(legal, /data-cookie-choice/);
});
