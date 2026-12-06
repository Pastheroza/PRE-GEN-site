// /quiz: four questions, one level, one door to registration. Everything stays in this page: no storage, no network
// call, no cookie, no counter (legal.html: "no accounts, analytics, tracking or advertising ... stores nothing in your
// browser"; test/quiz.test.mjs checks it). The answers are held in a variable until the page is closed.
const REGISTER = "https://www.prampta.com/start?path=tog&src=quiz";   // a fixed label so prampta.com can count signups; none of the answers go into the address
const OTHERS = "/tog/create";                                // the signed list of registries

const WHO = { title: "Who is this about?", choices: [["Me, a person", "person"], ["My company or brand", "company"]] };
const ASK = {
  person: [
    { title: "How public are you?", choices: [
      ["Private: friends and family know me", 0], ["Somewhat public: colleagues, customers, a local following", 1],
      ["A creator, influencer or public figure", 2], ["A celebrity", 3]] },
    { title: "How many people follow you or see your face online?", choices: [
      ["Fewer than 1,000", 0], ["1,000 to 100,000", 1], ["100,000 to 1 million", 2], ["More than 1 million", 3]] },
    { title: "Have you seen or heard a fake of you made with AI, such as a deepfake or a cloned voice?", choices: [
      ["Yes", 2], ["Not that I know of", 0], ["I would rather not say", 0]] },
  ],
  company: [
    { title: "What does your company make or own?", choices: [
      ["Services or software only", 0], ["A brand with a logo and products", 1],
      ["Characters, games, films, music or other creative works", 2], ["A well-known name or franchise", 3]] },
    { title: "How many customers or fans does it have?", choices: [
      ["Fewer than 1,000", 0], ["1,000 to 100,000", 1], ["100,000 to 1 million", 2], ["More than 1 million", 3]] },
    { title: "Have you seen AI copies of your brand, products or characters?", choices: [
      ["Yes", 2], ["Not that I know of", 0], ["I would rather not say", 0]] },
  ],
};

// 0 to 8 points. Three levels; the number itself is never shown.
export function level(points) { return points <= 2 ? 0 : points <= 5 ? 1 : 2; }
export function points(kind, picks) { return ASK[kind].reduce((sum, q, i) => sum + q.choices[picks[i]][1], 0); }

const RESULT = {
  person: [
    ["Low", "Few people know you, and there is little material for an AI to copy. A fake of you is less likely, but a few photos are enough to make one."],
    ["Medium", "People know you, and there are enough photos or videos of you for an AI to work from. Someone could ask an AI for a video of you today, and the AI has no one to ask."],
    ["High", "You are widely recognised and widely photographed. There is plenty of your face and voice for an AI to copy, and many people who would believe a fake."],
  ],
  company: [
    ["Low", "Few people know the brand, and there is little for an AI to copy. A fake is less likely, but a logo and a few product photos are enough to make one."],
    ["Medium", "The brand is known and there is enough of it for an AI to work from. Someone could ask an AI for your product or characters today, and the AI has no one to ask."],
    ["High", "The brand is widely known, so there is plenty to copy and many people who would believe a fake."],
  ],
};

function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) k === "class" ? (n.className = v) : n.setAttribute(k, v);
  for (const kid of kids) n.append(kid);
  return n;
}

function start(stage) {
  let kind = null; const picks = [];
  const total = 4;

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
      el("span"));   // width set below through the CSSOM: style-src 'self' blocks a style attribute
    bar.firstChild.style.width = `${(step / total) * 100}%`;
    stage.replaceChildren(el("p", { class: "label" }, `Question ${step} of ${total}`), bar, title, list, actions);
    title.focus({ preventScroll: true });
    // A, B, C, D choose; Enter goes on.
    document.onkeydown = (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const i = "abcd".indexOf(e.key.toLowerCase());
      if (e.key.length === 1 && i >= 0 && i < q.choices.length) { list.querySelectorAll("input")[i].click(); }
      else if (e.key === "Enter" && !next.disabled && document.activeElement !== next && !(document.activeElement instanceof HTMLButtonElement)) next.click();
    };
  }

  function who() {
    ask(1, WHO, kind ? WHO.choices.findIndex((c) => c[1] === kind) : undefined, (i) => { kind = WHO.choices[i][1]; picks.length = 0; question(0); }, null);
  }
  function question(n) {
    ask(n + 2, ASK[kind][n], picks[n], (i) => { picks[n] = i; n < 2 ? question(n + 1) : result(); }, () => (n === 0 ? who() : question(n - 1)));
  }
  function result() {
    document.onkeydown = null;
    const lv = level(points(kind, picks));
    const [name, why] = RESULT[kind][lv];
    const yes = ASK[kind][2].choices[picks[2]][0] === "Yes";
    const meter = el("div", { class: "qz-meter", role: "img", "aria-label": `Exposure: ${name.toLowerCase()}` });
    for (let i = 0; i < 3; i++) meter.append(el("span", { class: i <= lv ? "on" : "" }));
    const title = el("h2", { class: "qz-q", tabindex: "-1" }, `Your exposure: ${name}`);
    const primary = el("a", { class: "btn primary", href: REGISTER }, "Get your ToG, free");
    const other = el("a", { class: "btn", href: OTHERS }, "Choose another registry");
    stage.replaceChildren(el("p", { class: "label" }, "Your result"), meter, title,
      el("p", { class: "lede" }, why),
      ...(yes ? [el("p", {}, "You said you have seen a fake. A ToG does not remove fakes that already exist.")] : []),
      el("h3", {}, "What a ToG does"),
      el("p", {}, "A ToG records your answer, no or on your terms, in a registry. AI services that follow PRE-GEN ask the registry before they generate you, and get a signed answer. Registering is free."),
      el("p", { class: "meta" }, "It works where services choose to ask. It does not stop a service that never asks."),
      el("div", { class: "tg-actions" }, primary, other),
      el("p", { class: "meta tg-fine" }, "Your answers stayed on this page. Nothing was sent or saved."));
    title.focus({ preventScroll: true });
  }
  who();
}

if (typeof document !== "undefined") {
  const stage = document.getElementById("qz-stage");
  if (stage) start(stage);
}
