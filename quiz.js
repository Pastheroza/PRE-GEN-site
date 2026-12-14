// /quiz: what do you want to protect, three short questions, a score from 1 to 8 with what it means, one next step. Everything stays
// in this page: no storage, no network call, no cookie, no counter (legal.html: "no accounts, analytics, tracking or advertising ...
// stores nothing in your browser"; test/quiz.test.mjs checks it). The answers are held in a variable until the page is closed.
const REGISTER = "https://www.prampta.com/start?path=tog&src=quiz";   // a fixed label so prampta.com can count signups; none of the answers go into the address
const OTHERS = "/tog/create";                                // the signed list of registries
const ORGS = "/organizations";
const CONNECT = "/connect";
// The tile prampta.com highlights on its first question: a fixed label for the kind chosen, never the level, the reach or anything scored.
// A child's choice carries none: it stays on this page.

// Only what a ToG can state today. `the` fills the result sentence; `asks` are the three questions: audience, what is online, a seen fake.
export const CATS = [
  { id: "face", tile: "me", pick: "My face and voice", the: "your face and voice",
    asks: ["How many people see you online?", "How much of your face and voice is online?", "Have you seen an AI fake of you?"],
    does: "A ToG is your public, signed answer to AI services: no, or yes on your terms." },
  { id: "child", pick: "My child\u2019s face and voice", the: "your child\u2019s face and voice",
    asks: ["How many people see your child online?", "How much of your child\u2019s face and voice is online?", "Have you seen an AI fake of your child?"],
    does: "A parent or legal guardian signs a child\u2019s ToG, and it is always a No to AI services." },
  { id: "brand", tile: "company", pick: "My company or brand", the: "your brand",
    asks: ["How many people follow or buy your brand?", "How much of your brand is public?", "Have you seen an AI fake of your brand?"],
    does: "A ToG is your company\u2019s public, signed answer on its name and logo: no, or yes on your terms." },
  { id: "character", tile: "work", pick: "A character or mascot", the: "your character",
    asks: ["How many people know your character?", "How much of your character is public?", "Have you seen an AI copy of your character?"],
    does: "A ToG is your public, signed answer on your character: no, or yes on your terms. If a company owns it, pick \u201cMy company or brand\u201d on the next screen." },
  { id: "work", tile: "work", pick: "Art, music, film or design", the: "your work",
    asks: ["How many people have seen or heard your work?", "How much of your work is published?", "Have you seen an AI copy of your work?"],
    does: "A ToG is your public, signed answer on one work: no, or yes on your terms." },
  { id: "product", tile: "product", pick: "A product or 3D design", the: "your product",
    asks: ["How many people know your product?", "How much of your product is public?", "Have you seen an AI copy of your product?"],
    does: "A ToG is your public, signed answer on your product\u2019s name and look: no, or yes on your terms." },
  { id: "ai", tile: "product", pick: "My AI product or app", the: "your AI product",
    asks: ["How many people use or follow your product?", "How much of your product is public?", "Have you seen an AI copy of your product?"],
    does: "A ToG is your public, signed answer on your product\u2019s name and look: no, or yes on your terms." },
  { id: "team", tile: "company", pick: "My team, band or agency", the: "your team\u2019s faces and voices",
    asks: ["How many people follow your team?", "How much of your team\u2019s faces and voices is online?", "Have you seen an AI fake of your people?"],
    does: "Each person\u2019s answer stays theirs. With their consent, your organization can prepare it for them.",
    primary: ["See how it works", ORGS] },
  { id: "provider", pick: "I run an AI service", hint: "I want to ask before generating", ask: true,
    does: "Your service asks a registry before it generates a real person, character or brand, and gets a signed answer.",
    primary: ["Connect your AI", CONNECT] },
];

const WHO = { title: "What do you want to protect?", choices: CATS.map((c, i) => [c.pick, i, c.hint]) };
const AUDIENCE = ["Under 1,000", "1,000 to 100,000", "100,000 to 1 million", "Over 1 million"];
function ASK(cat) {
  const [audience, online, fake] = cat.asks;
  return [
    { title: audience, choices: AUDIENCE.map((t, i) => [t, i]) },
    { title: online, choices: [["Almost none", 0], ["Some of it", 1], ["Most of it", 2], ["All of it, widely shared", 3]] },
    { title: fake, choices: [["Yes", 1], ["No", 0], ["Prefer not to say", 0]] },
  ];
}

// The ToG Score: 1, plus reach (0 to 3), plus how much is out there (0 to 3), plus a seen fake (0 or 1). From the answers only.
export function score(cat, picks) { return ASK(cat).reduce((sum, q, i) => sum + q.choices[picks[i]][1], 1); }
export function band(n) { return Math.ceil(n / 2) - 1; }
// What Share passes on: the score and the quiz address, none of the answers. A parent's result about a child is never offered.
export function shareText(n) { return `My ToG Score: ${n}/8\n${"\u{1F7E6}".repeat(n)}${"\u2B1C".repeat(8 - n)}\nHow easily can AI fake yours? https://www.pregen.org/quiz`; }
export function canShare(cat) { return !cat.ask && cat.id !== "child"; }

// What the number means, two scores to a step: a short verdict and one sentence.
export const RESULT = [
  { label: "Harder to fake", text: (the) => `AI has little of ${the} to learn from, so a good fake takes more work.` },
  { label: "Can be faked", text: (the) => `AI could make a rough copy of ${the}.` },
  { label: "Easy to fake", text: (the) => `AI could make a believable fake of ${the}.` },
  { label: "Very easy to fake", text: (the) => `AI could make a very realistic fake of ${the}.` },
];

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
  let cat = null; const picks = [];
  const total = 4;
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

  function ask(step, q, chosen, onNext, onBack) {
    let pick = chosen;
    const name = "qz" + step;
    const title = el("h2", { class: "qz-q", tabindex: "-1" }, q.title);
    const list = el("div", { class: "tg-choices", role: "radiogroup", "aria-labelledby": "qz-t" });
    title.id = "qz-t";
    const next = el("button", { class: "btn primary", type: "button" }, step === total ? "See my score" : "Next");
    const sync = () => { next.disabled = pick === undefined || pick === null; };
    q.choices.forEach((c, i) => {
      const input = el("input", { type: "radio", name, value: String(i) });
      if (pick === i) input.checked = true;
      input.addEventListener("change", () => { pick = i; sync(); });
      list.append(el("label", { class: "tg-choice" }, input, el("span", { class: "tg-box" }),
        el("span", { class: "tg-text" }, el("b", {}, c[0]), ...(c[2] ? [el("small", {}, c[2])] : []))));
    });
    next.addEventListener("click", () => { if (pick !== undefined && pick !== null) onNext(pick); });
    sync();
    const bar = el("div", { class: "qz-bar", role: "progressbar", "aria-valuemin": "1", "aria-valuemax": String(total), "aria-valuenow": String(step), "aria-label": "Progress" },
      el("span"));   // width set below through the CSSOM: style-src 'self' forbids a style attribute
    bar.firstChild.style.width = `${(step / total) * 100}%`;
    show(...(onBack ? [backLink(onBack)] : []), el("p", { class: "label" }, `${step} of ${total}`), bar, title, list,
      el("div", { class: "qz-next" }, next));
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
    ask(1, WHO, cat ? CATS.indexOf(cat) : undefined, (i) => {
      if (cat !== CATS[i]) picks.length = 0;
      cat = CATS[i];
      cat.ask ? result() : question(0);
    }, null);
  }
  function question(n) {
    ask(n + 2, ASK(cat)[n], picks[n], (i) => { picks[n] = i; n < 2 ? question(n + 1) : result(); }, () => (n === 0 ? who() : question(n - 1)));
  }
  function result() {
    document.onkeydown = null;
    const register = cat.tile ? `${REGISTER}&for=${cat.tile}` : REGISTER;
    const [primaryLabel, primaryHref] = cat.primary || ["Create your ToG", register];
    const doors = el("div", { class: "tg-actions qz-doors" }, el("a", { class: "btn primary", href: primaryHref }, primaryLabel));
    if (cat.primary && !cat.ask) doors.append(el("a", { class: "btn", href: register }, "Create your ToG"));
    const head = [backLink(() => (cat.ask ? who() : question(2)))];
    let seen = false, shareRow = [];
    if (cat.ask) head.push(el("p", { class: "label" }, "For AI services"), el("h2", { class: "qz-q", tabindex: "-1" }, "Ask before you generate"));
    else {
      const n = score(cat, picks);
      seen = ASK(cat)[2].choices[picks[2]][1] === 1;
      const meter = el("div", { class: "qz-meter", "aria-hidden": "true" });
      for (let i = 1; i <= 8; i++) meter.append(el("span", { class: i <= n ? "on" : "" }));
      const { label, text } = RESULT[band(n)];
      head.push(el("p", { class: "label" }, "Your ToG Score"),
        el("h2", { class: "qz-score", tabindex: "-1", "aria-label": `ToG Score ${n} of 8` }, String(n), el("small", {}, "/8")),
        meter, el("p", { class: "qz-verdict" }, label), el("p", {}, text(cat.the)));
      if (canShare(cat)) {
        const b = el("button", { class: "btn", type: "button" }, "Share my score");
        b.addEventListener("click", () => share(shareText(n), b));
        shareRow = [el("div", { class: "qz-row" }, b)];
      }
    }
    const note = cat.ask ? "No account needed. About a day of developer work."
      : "Free at prampta.com. It works only where AI services ask." + (seen ? " It does not remove fakes already made." : "");
    const nextStep = el("div", { class: "qz-row" },
      ...(cat.ask ? [] : [el("h3", {}, cat.primary ? "For your organization" : "Put your answer on record")]),
      el("p", {}, cat.does), doors, el("p", { class: "meta" }, note),
      el("p", { class: "meta" }, el("a", { href: OTHERS }, cat.ask ? "See the registries" : "Other registries")));
    show(...head, nextStep, ...shareRow, el("p", { class: "meta" }, "Your answers were not sent or saved."));
  }
  who();
}

if (typeof document !== "undefined") {
  const stage = document.getElementById("qz-stage");
  if (stage) start(stage);
}
