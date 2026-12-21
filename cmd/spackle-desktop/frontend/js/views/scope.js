// Scope files and engagements. A scope draft is read by the scope gate's
// own reader as you type; it can be saved only when the gate accepts it.
import { h, call, head, message } from "../dom.js";

const starter = `# Hosts match exactly: no wildcards, aliases or DNS.
hosts = ["localhost:8081"]
path_prefixes = ["/"]
allow_unsafe_methods = false
max_requests = 400
requests_per_second = 5
statement = "Who authorized this, and until when."
`;

export async function scopeView() {
  let path = "";
  const text = h("textarea.input.code", { rows: "18", spellcheck: "false", "aria-label": "Scope file" });
  text.value = starter;
  const where = h("span.sub", "unsaved draft");
  const read = h("pre.term");
  const verdict = h("p");
  let timer = 0;

  async function check() {
    const r = await call("ScopeService.Check", text.value);
    show(r);
  }
  function show(r) {
    if (r.error) {
      verdict.replaceChildren(h("span.sev.critical", "Refused "), h("span.muted", r.error));
      read.textContent = "";
    } else {
      verdict.replaceChildren(h("span.mono", "Accepted by the scope gate"));
      read.textContent = JSON.stringify(r.scope, null, 2);
    }
  }
  text.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(check, 300); });

  const open = h("button.btn", { type: "button", onclick: async () => {
    try {
      const r = await call("ScopeService.Open");
      if (r && r.path) { path = r.path; text.value = r.text; where.textContent = r.path; show(r); }
    } catch (err) { verdict.replaceChildren(h("span.problem", message(err))); }
  } }, "Open file");
  const save = h("button.btn.primary", { type: "button", onclick: async () => {
    try {
      const r = await call("ScopeService.Save", path, text.value);
      if (r && r.path) { path = r.path; where.textContent = r.path + ", saved"; }
      show(r);
    } catch (err) { verdict.replaceChildren(h("span.sev.critical", "Not saved "), h("span.muted", message(err))); }
  } }, "Save");

  await check();
  return h("div.page",
    head("Scope", null, where, open, save),
    h("div.split.wide",
      h("section.form", { "aria-label": "Scope file" }, text, h("p.hint",
        "Keys: hosts, path_prefixes, allow_unsafe_methods, max_requests, requests_per_second, statement, api_spec, and [[auth]] or [[identity]] tables that name environment variables, never values.")),
      h("section.run", { "aria-label": "As the gate reads it" }, h("h2", "As the scope gate reads it"), verdict, read)));
}

export async function engagementsView([name]) {
  const list = await call("EngagementsService.List");
  const items = list.engagements || [];
  const body = h("div.body");
  const form = { name: "", client: "", authorization: "", scope_file: "", start: "", end: "" };
  const input = (label, key, extra) => h("div.field", h("label.f", { for: "e-" + key }, label),
    h("input.input", Object.assign({ id: "e-" + key, oninput: (e) => { form[key] = e.target.value; } }, extra || {})));
  const result = h("p");
  const choose = (key, title) => h("button.btn", { type: "button", onclick: async () => {
    const p = await call("EngagementsService.ChooseFile", title);
    if (p) { form[key] = p; document.getElementById("e-" + key).value = p; }
  } }, "Choose");

  body.append(
    items.length ? h("table", h("thead", h("tr", ["Name", "Client", "Dates", "Status"].map((t) => h("th", t)))),
      h("tbody", items.map((e) => h("tr",
        h("td.mono", h("a", { href: "#engagements/" + encodeURIComponent(e.name) }, e.name)),
        h("td", e.client || ""), h("td.mono", [e.start, e.end].filter(Boolean).join(" to ")),
        h("td", e.closed ? "closed " + (e.closed_at || "") : "open")))))
      : h("p.empty", "No engagements in this folder."),
    h("h2", "New engagement"),
    h("div.row", input("Name", "name"), input("Client", "client")),
    h("div.row", input("Signed authorization file", "authorization"), choose("authorization", "The signed authorization")),
    h("div.row", input("Scope file", "scope_file"), choose("scope_file", "The scope file")),
    h("div.row", input("Start (YYYY-MM-DD)", "start"), input("End (YYYY-MM-DD)", "end")),
    h("p", h("button.btn.primary", { type: "button", onclick: async () => {
      try {
        await call("EngagementsService.New", form);
        location.hash = "#engagements/" + encodeURIComponent(form.name);
      } catch (err) { result.replaceChildren(h("span.problem", message(err))); }
    } }, "Open engagement")), result);

  if (name) {
    try {
      const e = await call("EngagementsService.Show", name);
      body.prepend(h("h2", "Engagement " + name), h("pre.term", JSON.stringify(e, null, 2)),
        h("p", h("button.btn.danger", { type: "button", onclick: async () => {
          try { await call("EngagementsService.Close", name); location.hash = "#engagements"; } catch (err) { result.replaceChildren(h("span.problem", message(err))); }
        } }, "Close engagement")));
    } catch (err) { body.prepend(h("p.problem", message(err))); }
  }
  return h("div.page", head("Engagements", items.length + " in this folder"), body);
}
