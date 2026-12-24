// /tog/create: one line for the owner's page. The words of every line stand in the page's own table (#lines), so a
// person without JavaScript and an AI agent read the same text. Nothing is stored and nothing is sent.
const clean = (s) => String(s).replace(/[\s\p{Cc}\p{Cf}]+/gu, " ").trim();
const esc = (s) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/** The template of a line, its fields filled in; null while a field is empty. `{contact}` and `{name}` are the fields. */
export function lineOf(template, fields) {
  let missing = false;
  const text = template.replace(/\{(\w+)\}/g, (_, k) => { const v = clean(fields[k] || ""); if (!v) missing = true; return v; });
  return missing ? null : text;
}

/** The same line as HTML: the licence and the contact are links (mailto, http and https only), everything else is text. */
export function htmlOf(template, fields) {
  if (lineOf(template, fields) === null) return null;
  return template.split(/(\{\w+\}|pregen\.org\/tog\/2\.0)/).map((part) => {
    if (part === "pregen.org/tog/2.0") return `<a rel="license" href="https://pregen.org/tog/2.0">${part}</a>`;
    const m = part.match(/^\{(\w+)\}$/);
    if (!m) return esc(part);
    const v = clean(fields[m[1]]);
    if (m[1] !== "contact") return esc(v);
    if (/^https?:\/\/\S+$/i.test(v)) return `<a href="${esc(v)}">${esc(v)}</a>`;
    if (/^[^\s@:/?&]+@[^\s@:/?&]+\.[^\s@:/?&]+$/.test(v)) return `<a href="mailto:${esc(v)}">${esc(v)}</a>`;
    return esc(v);
  }).join("");
}

const form = typeof document === "undefined" ? null : document.getElementById("ln");
if (form) {
  const $ = (id) => document.getElementById(id);
  const out = $("ln-out");
  const templates = {};
  for (const td of document.querySelectorAll("#lines td[data-answer]")) {
    const cell = td.cloneNode(true);
    for (const f of cell.querySelectorAll("[data-f]")) f.textContent = `{${f.dataset.f}}`;
    templates[`${td.closest("tr").dataset.kind}/${td.dataset.answer}`] = clean(cell.textContent);
  }
  $("lines").open = false;
  const chosen = (name) => (form.querySelector(`input[name="${name}"]:checked`) || {}).value;
  const show = (scope, what, on) => { for (const el of scope.querySelectorAll(`[data-for="${what}"]`)) el.hidden = !on; };
  let state = {};
  const render = () => {
    const kind = chosen("kind"), answer = chosen("answer");
    const template = templates[`${kind}/${answer}`];
    const fields = { contact: $("ln-contact").value, name: $("ln-name").value };
    const needs = { contact: !!template && template.includes("{contact}"), name: !!template && template.includes("{name}") };
    $("ln-2").hidden = !kind;
    $("ln-3").hidden = !(needs.contact || needs.name);
    for (const k of ["contact", "name"]) show(form, k, needs[k]);
    const line = template ? lineOf(template, fields) : null;
    out.hidden = line === null;
    show(out, "ask", answer === "ask");
    show(out, "reach", kind !== "work");
    $("ln-line").textContent = line || "";
    state = line === null ? {} : { "ln-copy": line, "ln-html": htmlOf(template, fields) };
  };
  form.addEventListener("input", render);
  form.addEventListener("submit", (e) => e.preventDefault());
  for (const id of ["ln-copy", "ln-html"]) {
    const btn = $(id), label = btn.textContent;
    btn.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(state[id]); btn.textContent = "Copied"; }
      catch { btn.textContent = "Select and copy the line"; }
      setTimeout(() => { btn.textContent = label; }, 1800);
    });
  }
  render();
}
