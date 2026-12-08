// /quiz: what do you want to protect, three short questions, one level, one door. Everything stays in this page: no
// storage, no network call, no cookie, no counter (legal.html: "no accounts, analytics, tracking or advertising ... stores
// nothing in your browser"; test/quiz.test.mjs checks it). The answers are held in a variable until the page is closed.
const REGISTER = "https://www.prampta.com/start?path=tog&src=quiz";   // a fixed label so prampta.com can count signups; none of the answers go into the address
const OTHERS = "/tog/create";                                // the signed list of registries
const ORGS = "/organizations";
const CONNECT = "/connect";
// The tile prampta.com highlights on its first question: a fixed label for the kind chosen, never the level, the reach or anything scored.
// A child's choice carries none: it stays on this page.

// Only what a ToG can state today. `the` fills the result sentences; `pick` repeats the label of the tile on prampta.com/start.
export const CATS = [
  { id: "face", tile: "me", pick: "My face and voice", reach: "people", the: "your face and voice", copy: "Have you seen or heard a fake of you made with AI, such as a deepfake or a cloned voice?",
    out: "How much of your face and voice is online?",
    does: "A ToG records your answer, no or on your terms, in a registry. AI services that follow PRE-GEN ask the registry before they generate you, and get a signed answer. Registering is free.",
    next: "" },
  { id: "child", pick: "My child\u2019s face and voice", reach: "people", the: "your child\u2019s face and voice", copy: "Have you seen or heard a fake of your child made with AI, such as a deepfake or a cloned voice?",
    out: "How much of your child\u2019s face and voice is online?",
    does: "A parent or legal guardian makes the statement for a child, and it can only be No. AI services that follow PRE-GEN ask the registry before they generate the child, and get a signed answer. Registering is free.",
    next: "A child\u2019s statement is made by a parent or legal guardian." },
  { id: "brand", tile: "company", pick: "My company or brand: name, logo", reach: "fans", the: "your brand", copy: "Have you seen AI copies of your brand or products?",
    out: "How much of your brand is already public?",
    does: "A ToG is your company\u2019s public, signed statement about its name, logo and products. You prove it with a file on your website, and AI services that follow PRE-GEN can read it. Registering is free.",
    next: "" },
  { id: "character", tile: "work", pick: "A character or mascot: drawn, written or AI-made", reach: "fans", the: "your character", copy: "Have you seen AI copies of your character?",
    out: "How much of your character is already public?",
    does: "A ToG is a public, signed statement about the character. AI services that follow PRE-GEN can read it before they generate it. Registering is free.",
    next: "Pick \u201cMy company or brand\u201d on the next screen instead if a company owns it." },
  { id: "work", tile: "work", pick: "A creative work: pictures, songs, films, designs", reach: "buyers", the: "your work", copy: "Have you seen AI copies of your work?",
    out: "How much of your work is already published?",
    does: "A ToG is a public, signed statement about a work, one statement for each work. AI services that follow PRE-GEN can read it before they generate it. Registering is free.",
    next: "" },
  { id: "product", tile: "product", pick: "A product, invention or 3D design: a device, a game, a model", reach: "buyers", the: "your product", copy: "Have you seen AI pictures or models copying your product?",
    out: "How much of your product has been shown in public?",
    does: "A ToG is a public, signed statement about a product, its name and its look. AI services that follow PRE-GEN can read it before they make pictures, video or 3D of it. Registering is free.",
    next: "" },
  { id: "ai", tile: "product", pick: "My AI product or app: its name, look and what it outputs", reach: "buyers", the: "your AI product", copy: "Have you seen AI copies of your product, such as look-alike apps or clones of its output?",
    out: "How much of your AI product is already public?",
    does: "A ToG is a public, signed statement about your product, its name and its look. AI services that follow PRE-GEN can read it before they make pictures, video or 3D of it. Registering is free.",
    next: "" },
  { id: "team", tile: "company", pick: "A team, band, agency or its roster", reach: "fans", the: "your team", copy: "Have you seen AI fakes of your people?",
    out: "How much of your people\u2019s faces and voices is online?",
    does: "Each person\u2019s answer stays theirs. The organization can prepare a No or terms for them, with their consent. Registering is free.",
    next: "", primary: ["See how it works for organizations", ORGS] },
  { id: "provider", pick: "I run an AI service and want to ask before generating", reach: null, the: "", copy: "", out: "", ask: true,
    does: "A service that follows PRE-GEN asks the registry before it generates a named person, character or brand, and gets a signed answer. You need no account at any registry. For a developer it is about a day of work.",
    next: "", primary: ["Connect your AI", CONNECT] },
];

const WHO = { title: "What do you want to protect?", choices: CATS.map((c, i) => [c.pick, i]) };
const REACH = {
  people: ["How many people follow you or see your face online?", "Fewer than 1,000", "1,000 to 100,000", "100,000 to 1 million", "More than 1 million"],
  fans: ["How many customers, fans or followers does it have?", "Fewer than 1,000", "1,000 to 100,000", "100,000 to 1 million", "More than 1 million"],
  buyers: ["How many people see, use or buy it?", "Fewer than 1,000", "1,000 to 100,000", "100,000 to 1 million", "More than 1 million"],
};
function ASK(cat) {
  const r = REACH[cat.reach];
  return [
    { title: r[0], choices: r.slice(1).map((t, i) => [t, i]) },
    { title: cat.out, choices: [["Hardly any: it is not out yet", 0], ["Some of it", 1], ["Most of it", 2], ["All of it, and widely shared", 3]] },
    { title: cat.copy, choices: [["Yes", 2], ["Not that I know of", 0], ["I would rather not say", 0]] },
  ];
}

// 0 to 8 points. Three levels; the number itself is never shown.
export function level(points) { return points <= 2 ? 0 : points <= 5 ? 1 : 2; }
export function points(cat, picks) { return ASK(cat).reduce((sum, q, i) => sum + q.choices[picks[i]][1], 0); }

export const RESULT = [
  ["Low", (the) => `Few people know about ${the}, and there is little for an AI to copy. A copy is less likely, but a few pictures are enough to make one.`],
  ["Medium", (the) => `There is enough of ${the} for an AI to work from. Someone could ask an AI for it today, and the AI has no one to ask.`],
  ["High", (the) => `Plenty of ${the} is out there to copy, and many people would believe a fake.`],
];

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

  function ask(step, q, chosen, onNext, onBack) {
    let pick = chosen;
    const name = "qz" + step;
    const title = el("h2", { class: "qz-q", tabindex: "-1" }, q.title);
    const list = el("div", { class: "tg-choices", role: "radiogroup", "aria-labelledby": "qz-t" });
    title.id = "qz-t";
    const next = el("button", { class: "btn primary", type: "button" }, step === total ? "See my result" : "Next");
    const sync = () => { next.disabled = pick === undefined || pick === null; };
    q.choices.forEach((c, i) => {
      const input = el("input", { type: "radio", name, value: String(i) });
      if (pick === i) input.checked = true;
      input.addEventListener("change", () => { pick = i; sync(); });
      list.append(el("label", { class: "tg-choice" }, input, el("span", { class: "tg-box" }),
        el("span", { class: "tg-text" }, el("b", {}, c[0]))));
    });
    const actions = el("div", { class: "tg-actions" }, next);
    if (onBack) { const back = el("button", { class: "btn", type: "button" }, "Back"); back.addEventListener("click", onBack); actions.append(back); }
    next.addEventListener("click", () => { if (pick !== undefined && pick !== null) onNext(pick); });
    sync();
    const bar = el("div", { class: "qz-bar", role: "progressbar", "aria-valuemin": "1", "aria-valuemax": String(total), "aria-valuenow": String(step), "aria-label": "Progress" },
      el("span"));   // width set below through the CSSOM: style-src 'self' forbids a style attribute
    bar.firstChild.style.width = `${(step / total) * 100}%`;
    stage.replaceChildren(el("p", { class: "label" }, `Question ${step} of ${total}`), bar, title, list, actions);
    title.focus({ preventScroll: true });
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
    const [primaryLabel, primaryHref] = cat.primary || ["Get your ToG, free", register];
    const doors = el("div", { class: "tg-actions" }, el("a", { class: "btn primary", href: primaryHref }, primaryLabel));
    if (cat.ask) doors.append(el("a", { class: "btn", href: OTHERS }, "See the registries"));
    else { if (cat.primary) doors.append(el("a", { class: "btn", href: register }, "Get your ToG, free")); doors.append(el("a", { class: "btn", href: OTHERS }, "Choose another registry")); }
    const fine = el("p", { class: "meta tg-fine" }, "Your answers stayed on this page. Nothing was sent or saved.");
    let head = [];
    if (!cat.ask) {
      const lv = level(points(cat, picks));
      const [name, why] = RESULT[lv];
      const yes = ASK(cat)[2].choices[picks[2]][0] === "Yes";
      const meter = el("div", { class: "qz-meter", role: "img", "aria-label": `Exposure: ${name.toLowerCase()}` });
      for (let i = 0; i < 3; i++) meter.append(el("span", { class: i <= lv ? "on" : "" }));
      head = [el("p", { class: "label" }, "Your result"), meter,
        el("h2", { class: "qz-q", tabindex: "-1" }, `Your exposure: ${name}`), el("p", { class: "lede" }, why(cat.the)),
        ...(yes ? [el("p", {}, "You said you have seen a fake. A ToG does not remove fakes that already exist.")] : [])];
    } else head = [el("p", { class: "label" }, "Your result"), el("h2", { class: "qz-q", tabindex: "-1" }, "Ask first, with no account")];
    stage.replaceChildren(...head,
      el("h3", {}, cat.ask ? "What asking looks like" : "What a ToG does"),
      el("p", {}, cat.does),
      ...(cat.next ? [el("p", {}, cat.next)] : []),
      el("p", { class: "meta" }, "It works where services choose to ask. It does not stop a service that never asks."),
      doors, fine);
    stage.querySelector("h2").focus({ preventScroll: true });
  }
  who();
}

if (typeof document !== "undefined") {
  const stage = document.getElementById("qz-stage");
  if (stage) start(stage);
}
