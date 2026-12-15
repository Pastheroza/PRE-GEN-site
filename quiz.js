// /quiz: what do you want to protect, seven questions, a score from 1 to 8 for how likely a fake or a copy is, what to do next.
// Everything stays in this page: no storage, no network call, no cookie, no counter (legal.html: Clarity does not load here; site.js skips this page and
// test/clarity.test.mjs checks it; test/quiz.test.mjs checks the rest). The answers are held in a variable until the page is closed.
const CREATE = "/tog/create";                                // every registry in the signed list, on equal terms: the quiz names none
const REGISTRIES = "/registries";
const ORGS = "/organizations";
const CONNECT = "/connect";

// Seven questions for each kind, one screen each. d: which part of the result it belongs to ("copy": what AI has to work with,
// "reason": why someone would, "past": it has happened). a: three answers worth 0, 1 and 2 points; the last two carry the words
// the result shows back. Facts are checked at their source: ic3.gov/PSA/2024/PSA241203 and arxiv.org/abs/2410.03791.
const q = (d, title, a, fact) => ({ d, title, a, fact });
const CLIPS = "The FBI warns of short AI clips of a loved one\u2019s voice, used to ask for money.";
const VOICES = "In a UC Berkeley study, listeners took an AI copy of a voice for the real speaker about 8 times in 10.";
const past = (title) => q("past", title, [["No"], ["I am not sure", "not sure"], ["Yes", "yes"]]);
const followers = (title) => q("reason", title, [["Under 100"], ["100 to 1,000", "100+ followers"], ["Over 1,000", "1,000+ followers"]]);
const PERSON = [
  q("copy", "Where can your photos be seen?", [["Only people I know see them"], ["A few are public", "a few public photos"], ["Many are public", "many public photos"]]),
  q("copy", "Can your voice be heard online?", [["No"], ["A short clip or two", "short voice clips"], ["Yes, in many videos", "voice in many videos"]], CLIPS),
  q("copy", "Who can see your social profiles?", [["Only people I know"], ["Some posts are public", "some public posts"], ["Anyone", "open profiles"]]),
  q("reason", "If a call in your voice asked for money, who might send it?", [["No one"], ["Maybe someone close", "someone might pay"], ["Family or friends, quickly", "family would pay quickly"]], VOICES),
  q("reason", "Do people at work or school act on what you say?", [["Not really"], ["Sometimes", "people act on your word"], ["Yes, with money or access", "your word moves money"]]),
  followers("How many people follow you online?"),
  past("Has anyone faked you or posed as you?"),
];
const CHILD = [
  q("copy", "Where can your child\u2019s photos be seen?", [["Only family and friends"], ["A few are public", "a few public photos"], ["Many are public", "many public photos"]]),
  q("copy", "Can your child\u2019s voice be heard online?", [["No"], ["A short clip or two", "short voice clips"], ["Yes, in many videos", "voice in many videos"]], CLIPS),
  q("copy", "Can a stranger learn their name or school?", [["No"], ["One of the two", "name or school public"], ["Both", "name and school public"]]),
  q("copy", "Do they post from their own account?", [["No"], ["Yes, a private one", "own account"], ["Yes, a public one", "public account"]]),
  q("reason", "If their voice called asking for help, what would you do?", [["Check first"], ["Probably act", "you might act"], ["Act at once", "you would act at once"]], VOICES),
  q("reason", "Do people beyond family and school know them?", [["No"], ["A little", "somewhat known"], ["Yes, through sport, music or videos", "known publicly"]]),
  past("Has anyone faked them or posed as them?"),
];
const THING = [
  q("copy", "Where can people see {it}?", [["Not online yet"], ["In a few places", "shown in a few places"], ["Everywhere: sites, shops, social", "shown everywhere"]]),
  q("copy", "Can anyone save a good picture or file of it?", [["No"], ["Only small previews", "previews can be saved"], ["Yes, full quality", "full files can be saved"]]),
  q("reason", "Does it earn money?", [["Not yet"], ["A little", "earns a little"], ["It is a main income", "a main income"]]),
  q("reason", "Do people know its look or name?", [["Not really"], ["In its own circle", "known in its circle"], ["Widely", "widely known"]]),
  q("reason", "How many fans or buyers does it have?", [["Under 100"], ["100 to 1,000", "100+ fans or buyers"], ["Over 1,000", "1,000+ fans or buyers"]]),
  q("reason", "Would a copy of it sell?", [["Unlikely"], ["Maybe", "a copy might sell"], ["Yes", "a copy would sell"]]),
  past("Has anyone copied it?"),
];
const TEAM = [
  q("copy", "Where can your team\u2019s photos be seen?", [["Only inside the team"], ["A few are public", "a few public photos"], ["Many are public", "many public photos"]]),
  q("copy", "Can your voices be heard online?", [["No"], ["A short clip or two", "short voice clips"], ["Yes, in many videos", "voices in many videos"]], CLIPS),
  q("copy", "Are your names and faces listed publicly?", [["No"], ["Some of us", "some names and faces listed"], ["All of us", "all names and faces listed"]]),
  q("reason", "Do clients or fans act on your word?", [["Not really"], ["Sometimes", "people act on your word"], ["Often", "a trusted word"]]),
  q("reason", "Can a message from your team move money?", [["No"], ["Small sums", "can move small sums"], ["Large sums", "can move large sums"]]),
  followers("How many people follow your team?"),
  past("Has anyone posed as your team?"),
];

// Only what a ToG can state today.
const ASKS = "Services that follow PRE-GEN ask before they generate.";
const mine = (what) => `A ToG is your dated, signed \u201cno\u201d to AI, or your terms. ${ASKS} If a ${what} appears, your answer is already on record.`;
export const CATS = [
  { id: "face", pick: "My face and voice", noun: "fake", about: "you", qs: PERSON,
    does: mine("fake") },
  { id: "child", pick: "My child\u2019s face and voice", noun: "fake", about: "your child", qs: CHILD,
    does: `A ToG for a child is a dated, signed \u201cno\u201d from a parent or legal guardian. ${ASKS} If a fake appears, that answer is already on record.` },
  { id: "brand", pick: "My company or brand", noun: "copy", about: "your brand", qs: THING, does: mine("copy") },
  { id: "character", pick: "A character or mascot", noun: "copy", about: "your character", qs: THING,
    does: mine("copy") },
  { id: "work", pick: "Art, music, film or design", noun: "copy", about: "your work", qs: THING, does: `${mine("copy")} One ToG covers one work.` },
  { id: "product", pick: "A product or 3D design", noun: "copy", about: "your product", qs: THING, does: mine("copy") },
  { id: "ai", pick: "My AI product or app", noun: "copy", about: "your AI product", qs: THING, does: mine("copy") },
  { id: "team", pick: "My team, band or agency", noun: "fake", about: "your team", qs: TEAM,
    does: "Each person\u2019s answer stays theirs. With their consent, your organization can prepare a dated, signed \u201cno\u201d or terms for them.",
    primary: ["See how it works", ORGS] },
  { id: "provider", pick: "I run an AI service", hint: "I want to ask before generating", ask: true,
    does: "Your service asks a registry before it generates a real person, character or brand, and gets a signed answer.",
    primary: ["Connect your AI", CONNECT] },
];

// The ToG Score: 1, because anyone can be faked and anything copied, plus one for every two points the answers add (14 at most).
// What has happened once is at least a 6. A rough guide from the person's own answers, not a measurement.
const PAST = 6;   // the seventh question in every list
export function score(points) {
  const n = 1 + Math.round(points.reduce((a, b) => a + b, 0) / 2);
  return points[PAST] === 2 ? Math.max(n, 6) : n;
}
export function band(n) { return n <= 2 ? 0 : n <= 5 ? 1 : 2; }
export const VERDICT = [(noun) => `A ${noun} is less likely`, (noun) => `A ${noun} could happen`, (noun) => `A ${noun} is likely`];
export function verdict(cat, points) { return VERDICT[band(score(points))](cat.noun); }
// The score taken apart, with the person's own answers: what there is to copy, why someone would, and whether it happened.
export function parts(cat, points) {
  const part = (d, title, words) => {
    const mine = cat.qs.map((x, i) => [x, points[i]]).filter(([x]) => x.d === d);
    const share = mine.reduce((a, [, p]) => a + p, 0) / (2 * mine.length);
    const level = share <= 1 / 3 ? 0 : share <= 2 / 3 ? 1 : 2;
    return { title, level, word: words[level], named: mine.filter(([, p]) => p).map(([x, p]) => x.a[p][1]) };
  };
  return [part("copy", "What AI can copy", ["Little", "Some", "A lot"]), part("reason", "Why someone would", ["Weak", "Some", "Strong"])];
}
export function history(cat, points) {
  const p = points[PAST];
  return { title: cat.noun === "copy" ? "Copied before" : "Faked before", word: ["No", "Not sure", "Yes"][p],
    note: p === 2 ? "It has happened once, so the score is at least 6." : "" };
}
// What to do that costs nothing. The family code word, private accounts and calling back are the FBI's own advice (PSA241203).
export function steps(cat, points) {
  const open = parts(cat, points)[0].level > 0;
  if (cat.id === "team") return ["Agree a team code word for money requests.", "Confirm any request for money by calling back on a number you already know."];
  if (cat.id === "face") return ["Agree a family code word for urgent calls. The FBI advised this in a 2024 warning.",
    ...(open ? ["Make your profiles private where you can, and post less of your voice."] : [])];
  if (cat.id === "child") return ["Agree a family code word for urgent calls. The FBI advised this in a 2024 warning.",
    ...(open ? ["Make their accounts private where you can, and post less of their voice."] : [])];
  return ["Keep your dated originals. They help show what you made, and when.",
    ...(points[1] === 2 ? ["Post smaller previews instead of full-quality files."] : [])];
}
// The line under the button: where a ToG works, and what it cannot undo.
export function limits(cat, points) {
  return "You choose the registry on the next page. It works only where AI services ask."
    + (points[PAST] === 2 ? ` It does not remove ${cat.noun === "copy" ? "copies" : "fakes"} already made.` : "");
}
// What Share passes on: the score and the quiz address, none of the answers. A parent's result about a child is never offered.
export function shareText(n) { return `PRE-GEN ToG Score: ${n}/8. ${VERDICT[band(n)]("fake or copy").replace(/^A /, "An AI ")}.\nhttps://www.pregen.org/quiz`; }
export function canShare(cat) { return !cat.ask && cat.id !== "child"; }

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
  let cat = null; let points = [];
  const total = 8;   // what to protect, then seven questions
  const PAUSE = 450;   // long enough to see which answer was taken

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

  // One question to a screen; tapping an answer goes on. Back shows the answer that was given.
  function ask(step, label, title, choices, chosen, onPick, onBack, under) {
    const shown = performance.now(); let answered = false;
    const list = el("div", { class: "tg-choices", role: "group", "aria-labelledby": "qz-t" });
    choices.forEach(([text, hint], i) => {
      const b = el("button", { class: "tg-choice qz-a", type: "button", "aria-pressed": String(i === chosen) },
        el("span", { class: "tg-box" }), el("span", { class: "tg-text" }, el("b", {}, text), ...(hint ? [el("small", {}, hint)] : [])));
      b.addEventListener("click", () => {
        if (answered || performance.now() - shown < 300) return;   // a double tap must not answer the next one
        answered = true;
        for (const other of list.children) other.setAttribute("aria-pressed", String(other === b));
        setTimeout(() => { if (list.isConnected) onPick(i); }, PAUSE);   // Back pressed meanwhile wins
      });
      list.append(b);
    });
    const bar = el("div", { class: "qz-bar", role: "progressbar", "aria-valuemin": "1", "aria-valuemax": String(total), "aria-valuenow": String(step), "aria-label": "Progress" },
      el("span"));   // width set below through the CSSOM: style-src 'self' forbids a style attribute
    bar.firstChild.style.width = `${(step / total) * 100}%`;
    const note = under ? [el("p", { class: "meta qz-under" }, under)] : [];
    show(...(onBack ? [backLink(onBack)] : []), el("p", { class: "label" }, `${step} of ${total}${label ? ` \u00b7 ${label}` : ""}`),
      bar, el("h2", { class: "qz-q", id: "qz-t", tabindex: "-1" }, title),
      ...(step === 1 ? note : []), list, ...(step === 1 ? [] : note));   // the promise before the choices, a fact after them
    document.onkeydown = (e) => {   // the letters A, B, C... choose
      if (e.ctrlKey || e.metaKey || e.altKey || e.repeat || e.key.length !== 1) return;
      const i = "abcdefghi".slice(0, choices.length).indexOf(e.key.toLowerCase());
      if (i >= 0) list.children[i].click();
    };
  }

  function who() {
    ask(1, "", "What do you want to protect?", CATS.map((c) => [c.pick, c.hint]), CATS.indexOf(cat), (i) => {
      if (cat !== CATS[i]) points = [];
      cat = CATS[i];
      cat.ask ? result() : question(0);
    }, null, "Eight questions, about a minute. Nothing is stored or sent.");
  }
  function question(n) {
    const x = cat.qs[n];
    ask(n + 2, { copy: "What AI can copy", reason: "Why someone would", past: "Last one" }[x.d], x.title.replace("{it}", cat.about),
      x.a.map(([text]) => [text]), points[n],
      (i) => { points[n] = i; n + 1 < cat.qs.length ? question(n + 1) : result(); },
      () => (n ? question(n - 1) : who()), x.fact);
  }
  function result() {
    document.onkeydown = null;
    const [primaryLabel, primaryHref] = cat.primary || ["Create your ToG", CREATE];
    const doors = el("div", { class: "tg-actions qz-doors" }, el("a", { class: "btn primary", href: primaryHref }, primaryLabel));
    if (cat.primary && !cat.ask) doors.append(el("a", { class: "btn", href: CREATE }, "Create your ToG"));
    const head = [backLink(() => (cat.ask ? who() : question(cat.qs.length - 1)))];
    const free = []; const shareRow = [];
    if (cat.ask) head.push(el("p", { class: "label" }, "For AI services"), el("h2", { class: "qz-q", tabindex: "-1" }, "Ask before you generate"));
    else {
      const n = score(points);
      const meter = el("div", { class: "qz-meter", "aria-hidden": "true" });
      for (let i = 1; i <= 8; i++) meter.append(el("span", { class: i <= n ? "on" : "" }));
      const rows = el("dl", { class: "qz-parts" });
      for (const r of parts(cat, points)) {
        const dots = el("span", { class: "qz-dots", "aria-hidden": "true" });
        for (let i = 0; i < 3; i++) dots.append(el("i", { class: i <= r.level ? "on" : "" }));
        rows.append(el("div", {}, el("dt", {}, r.title), el("dd", {}, dots, r.word),
          el("dd", { class: "meta" }, r.named.length ? r.named.join(" \u00b7 ") : "Nothing you named")));
      }
      const h = history(cat, points);
      rows.append(el("div", {}, el("dt", {}, h.title), el("dd", {}, h.word), ...(h.note ? [el("dd", { class: "meta" }, h.note)] : [])));
      head.push(el("p", { class: "label" }, "Your ToG Score"),
        el("h2", { class: "qz-score", tabindex: "-1", "aria-label": `ToG Score ${n} of 8` }, String(n), el("small", {}, "/8")),
        meter, el("p", { class: "qz-verdict" }, verdict(cat, points)),
        el("p", { class: "meta" }, "A rough guide from your answers, not a measurement."), rows);
      free.push(el("div", { class: "qz-row" }, el("h3", {}, "Do this first"), el("ul", {}, ...steps(cat, points).map((t) => el("li", {}, t)))));
      if (canShare(cat)) {
        const b = el("button", { class: "btn", type: "button" }, "Share my score");
        b.addEventListener("click", () => share(shareText(n), b));
        shareRow.push(el("div", { class: "qz-row" },
          ...(cat.id === "face" ? [el("p", {}, "A fake of you would be aimed at people you know. They can check theirs too.")] : []), b));
      }
    }
    const note = cat.ask ? "No account needed. About a day of developer work." : limits(cat, points);
    const nextStep = el("div", { class: "qz-row" },
      ...(cat.ask ? [] : [el("h3", {}, cat.primary ? "For your organization" : "Put your answer on record")]),
      el("p", {}, cat.does), doors, el("p", { class: "meta" }, note),
      ...(cat.ask ? [el("p", { class: "meta" }, el("a", { href: REGISTRIES }, "See the registries"))] : []));
    show(...head, ...free, nextStep, ...shareRow, el("p", { class: "meta" }, "Your answers were not sent or saved."));
  }
  who();
}

if (typeof document !== "undefined") {
  const stage = document.getElementById("qz-stage");
  if (stage) start(stage);
}
