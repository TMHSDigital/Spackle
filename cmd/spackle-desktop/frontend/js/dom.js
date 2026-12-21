// DOM helpers. Every string from a run, a scan or a file is untrusted, so
// text is only ever set with textContent: h() has no way to set markup.

// h builds an element: h("td.mono.num", {title: "x"}, "text", child, ...).
// Attributes are set with setAttribute, except on* handlers, which are
// functions attached as listeners. Strings become text nodes.
export function h(spec, attrs, ...children) {
  const [tag, ...classes] = spec.split(".");
  const el = document.createElement(tag || "div");
  if (classes.length) el.className = classes.join(" ");
  if (attrs && (typeof attrs !== "object" || attrs instanceof Node || Array.isArray(attrs))) {
    children.unshift(attrs);
    attrs = null;
  }
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else if (k === "checked") el.checked = !!v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const c of children) {
    if (c === undefined || c === null || c === false) continue;
    if (Array.isArray(c)) append(el, c);
    else if (c instanceof Node) el.appendChild(c);
    else el.appendChild(document.createTextNode(String(c)));
  }
}

// call runs a bound Go method by name.
export async function call(name, ...args) {
  for (let i = 0; i < 100 && !window.wails; i++) await new Promise((r) => setTimeout(r, 20));
  return window.wails.Call.ByName("main." + name, ...args);
}

// on subscribes to an event the Go side emits.
export function on(name, cb) {
  return window.wails.Events.On(name, (e) => cb(e.data));
}

export function message(err) {
  return String(err && err.message ? err.message : err);
}

// The severity label as the CLI prints it, colored by class.
export function sev(label, score) {
  const l = (label || "none").toLowerCase();
  const word = { critical: "CRITICAL", high: "HIGH", medium: "MED", low: "LOW" }[l] || l.toUpperCase();
  return h("span.sev." + l, word + (score ? " " + Number(score).toFixed(1) : ""));
}

// The confidence label: an outline that fills in as the finding holds.
export function lv(level) {
  const l = level || "plausible";
  return h("span.lv" + (l === "high" || l === "demonstrated" ? "." + l : ""), l);
}

export function head(title, sub, ...actions) {
  return h("div.head", h("h1", title), sub ? h("span.sub", sub) : null, actions.length ? h("div.actions", actions) : null);
}

export function problem(text) {
  return h("p.problem", text);
}

// A unified diff, line by line, as text.
export function diff(patch) {
  const box = h("div.diff");
  for (const line of String(patch || "").split("\n")) {
    let cls = "l";
    if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("diff ")) cls += ".file";
    else if (line.startsWith("@@")) cls += ".hunk";
    else if (line.startsWith("+")) cls += ".add";
    else if (line.startsWith("-")) cls += ".del";
    box.appendChild(h("div." + cls, line || " "));
  }
  return box;
}
