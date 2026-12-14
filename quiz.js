// /quiz: what do you want to protect, tick what is true, a score from 1 to 8 for how likely a fake or a copy is, one next step.
// Everything stays in this page: no storage, no network call, no cookie, no counter (legal.html: "no accounts, analytics, tracking
// or advertising ... stores nothing in your browser"; test/quiz.test.mjs checks it). The ticks are held in a variable until the page is closed.
const REGISTER = "https://www.prampta.com/start?path=tog&src=quiz";   // a fixed label so prampta.com can count signups; none of the answers go into the address
const OTHERS = "/tog/create";                                // the signed list of registries
const ORGS = "/organizations";
const CONNECT = "/connect";
// The tile prampta.com highlights on its first question: a fixed label for the kind chosen, never the level, the reach or anything scored.
// A child's choice carries none: it stays on this page.

// Seven things that may be true: [what the person ticks, how the result names it]. One tick is one square of the score.
const PERSON = [["My photos are online", "photos online"], ["My voice is online", "voice online"], ["Strangers can see my profile", "open profile"],
  ["Family trusts my voice on a call", "a voice family trusts"], ["People act on my word at work", "trusted at work"],
  ["I have over 1,000 followers", "1,000+ followers"], ["Someone has faked me before", "faked before"]];
const CHILD = [["Their photos are online", "photos online"], ["Their voice is online", "voice online"], ["Strangers can see their posts", "public posts"],
  ["Their name or school is online", "name or school online"], ["They have their own account", "own account"],
  ["I would trust their voice on a call", "a voice you trust"], ["Someone has faked them before", "faked before"]];
const THING = [["It can be seen online", "seen online"], ["It earns money", "earns money"], ["People know its look or name", "known look or name"],
  ["Anyone can save its pictures", "pictures can be saved"], ["A copy of it would sell", "a copy would sell"],
  ["It has over 1,000 fans or buyers", "1,000+ fans or buyers"], ["It has been copied before", "copied before"]];
const TEAM = [["Our photos are online", "photos online"], ["Our voices are online", "voices online"], ["Our names and faces are public", "public names and faces"],
  ["Clients or fans act on our word", "trusted word"], ["Our word can move money", "can move money"],
  ["We have over 1,000 followers", "1,000+ followers"], ["Someone has posed as us before", "faked before"]];

// Only what a ToG can state today.
const ASKS = "Services that follow PRE-GEN ask before they generate.";
const mine = (what) => `A ToG is your dated, signed \u201cno\u201d to AI, or your terms. ${ASKS} If a ${what} appears, your answer is already on record.`;
export const CATS = [
  { id: "face", tile: "me", pick: "My face and voice", noun: "fake", about: "you", ticks: PERSON,
    does: mine("fake"), tip: "Tip: agree a family code word for urgent calls." },
  { id: "child", pick: "My child\u2019s face and voice", noun: "fake", about: "your child", ticks: CHILD,
    does: `A ToG for a child is a dated, signed \u201cno\u201d from a parent or legal guardian. ${ASKS} If a fake appears, that answer is already on record.`,
    tip: "Tip: agree a family code word for urgent calls." },
  { id: "brand", tile: "company", pick: "My company or brand", noun: "copy", about: "your brand", ticks: THING, does: mine("copy") },
  { id: "character", tile: "work", pick: "A character or mascot", noun: "copy", about: "your character", ticks: THING,
    does: `${mine("copy")} If a company owns the character, pick \u201cMy company or brand\u201d on the next screen.` },
  { id: "work", tile: "work", pick: "Art, music, film or design", noun: "copy", about: "your work", ticks: THING, does: `${mine("copy")} One ToG covers one work.` },
  { id: "product", tile: "product", pick: "A product or 3D design", noun: "copy", about: "your product", ticks: THING, does: mine("copy") },
  { id: "ai", tile: "product", pick: "My AI product or app", noun: "copy", about: "your AI product", ticks: THING, does: mine("copy") },
  { id: "team", tile: "company", pick: "My team, band or agency", noun: "fake", about: "your team", ticks: TEAM,
    does: "Each person\u2019s answer stays theirs. With their consent, your organization can prepare a dated, signed \u201cno\u201d or terms for them.",
    tip: "Tip: agree a team code word for money requests.", primary: ["See how it works", ORGS] },
  { id: "provider", pick: "I run an AI service", hint: "I want to ask before generating", ask: true,
    does: "Your service asks a registry before it generates a real person, character or brand, and gets a signed answer.",
    primary: ["Connect your AI", CONNECT] },
];

const WHO = { title: "What do you want to protect?", choices: CATS.map((c) => [c.pick, c.hint]) };

// The ToG Score: 1, because anyone can be faked and anything copied, plus one for each tick. From the ticks only.
export function score(ticked) { return 1 + ticked.length; }
export function band(n) { return n <= 2 ? 0 : n <= 5 ? 1 : 2; }
// What the number means: how likely, in words, as a rough guide.
export const VERDICT = [(noun) => `A ${noun} is less likely`, (noun) => `A ${noun} could happen`, (noun) => `A ${noun} is likely`];
const SEEN = 6;   // the seventh tick in every list: faked or copied before
// What has happened once is never called less likely.
export function verdict(cat, ticked) { return VERDICT[Math.max(band(score(ticked)), ticked.includes(SEEN) ? 1 : 0)](cat.noun); }
// The line under the button: where a ToG works, and what it cannot undo.
export function limits(cat, ticked) {
  return "Free at prampta.com. It works only where AI services ask."
    + (ticked.includes(SEEN) ? ` It does not remove ${cat.noun === "copy" ? "copies" : "fakes"} already made.` : "");
}
// Why this number: the square everyone has, then the person's own ticks (up to four named, or three and a count).
export function why(cat, ticked) {
  const base = cat.noun === "copy" ? "Anything can be copied" : "Anyone can be faked";
  const k = ticked.length;
  if (!k) return `${base}. That is your one square.`;
  const shown = k > 4 ? 3 : k;   // "and 1 more" would be longer than the one it hides
  const named = ticked.slice(0, shown).map((i) => cat.ticks[i][1]).join(", ");
  return `${base}: 1 square. Your ticks add ${k}: ${named}${k > shown ? ` and ${k - shown} more` : ""}.`;
}
// What Share passes on: the score and the quiz address, none of the answers. A parent's result about a child is never offered.
export function shareText(n) { return `My ToG Score: ${n}/8\n${"\u{1F7E6}".repeat(n)}${"\u2B1C".repeat(8 - n)}\nHow easily can AI fake yours? https://www.pregen.org/quiz`; }
export function canShare(cat) { return !cat.ask && cat.id !== "child"; }

// What the number means, two scores to a step: a short verdict and one sentence.
// The phone's own share menu; where there is none, copy; where copying is refused (some in-app browsers), show the text.
async function share(text, button) {
  if (navigator.share) {
    try { await navigator.share({ text }); return; } catch (e) { if (e.name === "AbortError") return; }
  }
  try { await navigator.clipboard.writeText(text); button.textContent = "Copied"; }
  catch { button.replaceWith(el("p", { class: "qz-share" }, text)); }
}

function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) k === "class" ? (n.className = v) : n.setAttribute(k, v);
  for (const kid of kids) n.append(kid);
  return n;
}

function start(stage) {
  let cat = null; let ticked = [];
  const total = 2;
  let keys = "";

  function show(...nodes) {
    stage.replaceChildren(...nodes);
    stage.querySelector("h2").focus({ preventScroll: true });
    scrollTo(0, 0);   // a long screen must not leave the next one scrolled halfway
  }
  function backLink(onBack) {
    const b = el("button", { class: "tg-back", type: "button" }, "Back");
    b.addEventListener("click", onBack);
    return b;
  }

  // One screen. With q.many any number of boxes can be ticked, none included; otherwise one choice is needed.
  function ask(step, q, chosen, onNext, onBack) {
    const picked = new Set(chosen);
    const name = "qz" + step;
    const title = el("h2", { class: "qz-q", tabindex: "-1" }, q.title);
    const list = el("div", { class: "tg-choices", role: q.many ? "group" : "radiogroup", "aria-labelledby": "qz-t" });
    title.id = "qz-t";
    const next = el("button", { class: "btn primary", type: "button" }, step === total ? "See my score" : "Next");
    const sync = () => { next.disabled = !q.many && !picked.size; };
    q.choices.forEach((c, i) => {
      const input = el("input", { type: q.many ? "checkbox" : "radio", name, value: String(i) });
      input.checked = picked.has(i);
      input.addEventListener("change", () => { if (!q.many) picked.clear(); input.checked ? picked.add(i) : picked.delete(i); sync(); });
      list.append(el("label", { class: "tg-choice" }, input, el("span", { class: "tg-box" }),
        el("span", { class: "tg-text" }, el("b", {}, c[0]), ...(!q.many && c[1] ? [el("small", {}, c[1])] : []))));
    });
    const chosenNow = () => [...picked].sort((a, b) => a - b);
    next.addEventListener("click", () => { if (!next.disabled) onNext(chosenNow()); });
    sync();
    const bar = el("div", { class: "qz-bar", role: "progressbar", "aria-valuemin": "1", "aria-valuemax": String(total), "aria-valuenow": String(step), "aria-label": "Progress" },
      el("span"));   // width set below through the CSSOM: style-src 'self' forbids a style attribute
    bar.firstChild.style.width = `${(step / total) * 100}%`;
    show(...(onBack ? [backLink(() => onBack(chosenNow()))] : []), el("p", { class: "label" }, `${step} of ${total}${q.many ? " \u00b7 tick all that apply" : ""}`),
      bar, title, list, el("div", { class: "qz-next" }, next));
    // The letters A, B, C... choose; Enter goes on.
    keys = "abcdefghi".slice(0, q.choices.length);
    document.onkeydown = (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const i = keys.indexOf(e.key.toLowerCase());
      if (e.key.length === 1 && i >= 0) { list.querySelectorAll("input")[i].click(); }
      else if (e.key === "Enter" && !next.disabled && document.activeElement !== next && !(document.activeElement instanceof HTMLButtonElement)) next.click();
    };
  }

  function who() {
    ask(1, WHO, cat ? [CATS.indexOf(cat)] : [], ([i]) => {
      if (cat !== CATS[i]) ticked = [];
      cat = CATS[i];
      cat.ask ? result() : tick();
    }, null);
  }
  function tick() {
    ask(2, { title: `What is true about ${cat.about}?`, choices: cat.ticks, many: true }, ticked,
      (now) => { ticked = now; result(); }, (now) => { ticked = now; who(); });
  }
  function result() {
    document.onkeydown = null;
    const register = cat.tile ? `${REGISTER}&for=${cat.tile}` : REGISTER;
    const [primaryLabel, primaryHref] = cat.primary || ["Create your ToG", register];
    const doors = el("div", { class: "tg-actions qz-doors" }, el("a", { class: "btn primary", href: primaryHref }, primaryLabel));
    if (cat.primary && !cat.ask) doors.append(el("a", { class: "btn", href: register }, "Create your ToG"));
    const head = [backLink(() => (cat.ask ? who() : tick()))];
    let shareRow = [];
    if (cat.ask) head.push(el("p", { class: "label" }, "For AI services"), el("h2", { class: "qz-q", tabindex: "-1" }, "Ask before you generate"));
    else {
      const n = score(ticked);
      const meter = el("div", { class: "qz-meter", "aria-hidden": "true" });
      for (let i = 1; i <= 8; i++) meter.append(el("span", { class: i <= n ? "on" : "" }));
      head.push(el("p", { class: "label" }, "Your ToG Score"),
        el("h2", { class: "qz-score", tabindex: "-1", "aria-label": `ToG Score ${n} of 8` }, String(n), el("small", {}, "/8")),
        meter, el("p", { class: "qz-verdict" }, verdict(cat, ticked)), el("p", {}, why(cat, ticked)));
      if (canShare(cat)) {
        const b = el("button", { class: "btn", type: "button" }, "Share my score");
        b.addEventListener("click", () => share(shareText(n), b));
        shareRow = [el("div", { class: "qz-row" }, b)];
      }
    }
    const note = cat.ask ? "No account needed. About a day of developer work." : limits(cat, ticked);
    const nextStep = el("div", { class: "qz-row" },
      ...(cat.ask ? [] : [el("h3", {}, cat.primary ? "For your organization" : "Put your answer on record")]),
      el("p", {}, cat.does), doors, el("p", { class: "meta" }, note),
      el("p", { class: "meta" }, el("a", { href: OTHERS }, cat.ask ? "See the registries" : "Other registries")));
    show(...head, nextStep, ...(cat.tip ? [el("p", {}, cat.tip)] : []), ...shareRow, el("p", { class: "meta" }, "Your answers were not sent or saved."));
  }
  who();
}

if (typeof document !== "undefined") {
  const stage = document.getElementById("qz-stage");
  if (stage) start(stage);
}
