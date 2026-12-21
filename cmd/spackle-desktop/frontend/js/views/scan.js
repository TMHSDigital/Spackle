// New scan: every option the screen offers maps to one flag of spackle
// scan. The estimate comes first (scan --dry-run); the scan starts only
// when the operator approves it, and its events stream in as it runs.
import { h, call, on, head, message } from "../dom.js";

let progress = null; // kept across visits while a scan runs
let unsubscribe = [];

export async function scanView() {
  const o = { target: "", authorize: "", engagement: "", since: "", exclude: "", budget_usd: 0, budget_tokens: 0,
    changed: false, offline: false, no_fix: false, pr: false, secrets_history: false };
  const field = (label, key, hint, attrs) => h("div.field",
    h("label.f", { for: "f-" + key }, label),
    h("input.input", Object.assign({ id: "f-" + key, value: o[key] || "", oninput: (e) => {
      o[key] = attrs && attrs.type === "number" ? Number(e.target.value) : e.target.value; } }, attrs || {})),
    hint ? h("div.hint", hint) : null);
  const check = (label, key) => h("label.check", h("input", { type: "checkbox", onchange: (e) => { o[key] = e.target.checked; } }), label);

  const estimateBox = h("div.estimate", h("p.muted", "Nothing is sent until you approve the estimate."));
  const term = progress || h("pre.term.progress", h("span.t-dim", "No scan is running.\n"));
  progress = term;
  const cancelBtn = h("button.btn.danger", { type: "button", onclick: () => call("ScanService.Cancel") }, "Cancel");
  const running = await call("ScanService.Running");
  cancelBtn.disabled = !running;

  async function estimate() {
    estimateBox.replaceChildren(h("p.muted", "Mapping and seeding the target. No model is called and no run is stored."));
    try {
      const plan = await call("ScanService.Estimate", o);
      estimateBox.replaceChildren(
        h("h2", "Estimate before anything is sent"),
        h("p", plan.estimate || ""),
        h("p.muted", plan.files + " files, " + plan.leads + " leads, " + plan.investigations + " investigations, mode " + plan.mode + "."),
        (plan.notes || []).length ? h("ul", plan.notes.map((n) => h("li.muted", n))) : null,
        h("button.btn.primary", { type: "button", onclick: start }, "Approve and start"));
    } catch (err) {
      estimateBox.replaceChildren(h("p.problem", message(err)));
    }
  }

  async function start() {
    term.replaceChildren(h("span.t-mid", "Starting\n"));
    try {
      await call("ScanService.Start", o);
      cancelBtn.disabled = false;
      estimateBox.replaceChildren(h("p.muted", "The scan is running; its events follow."));
    } catch (err) {
      term.appendChild(h("span.t-crit", message(err) + "\n"));
    }
  }

  for (const off of unsubscribe) off();
  unsubscribe = [
    on("scan:event", (ev) => {
      term.appendChild(eventLine(ev));
      term.scrollTop = term.scrollHeight;
    }),
    on("scan:done", (d) => {
      cancelBtn.disabled = true;
      term.appendChild(d && d.error ? h("span.t-crit", "Stopped: " + d.error + "\n") : h("span.t-ok", "Finished.\n"));
    }),
  ];

  return h("div.page",
    head("New scan", "The same scope gate, budget and consent checks as spackle scan"),
    h("div.split.wide",
      h("section.form", { "aria-label": "Options" },
        field("Target", "target", "A folder, a git URL, a running target URL, domain:<name> or image:<ref>"),
        field("Scope file", "authorize", "For a running target: the scope file that authorizes it"),
        field("Engagement", "engagement", "Or scan for an engagement, whose scope replaces the scope file"),
        field("Diff", "since", "Report only on files changed since this revision"),
        field("Exclude", "exclude", "Globs, comma separated"),
        h("div.row",
          field("Budget, USD", "budget_usd", null, { type: "number", min: "0", step: "0.5" }),
          field("Budget, tokens", "budget_tokens", null, { type: "number", min: "0", step: "100000" })),
        check("Only files changed since the last commit", "changed"),
        check("Offline: only a model on loopback", "offline"),
        check("Find and explain only, write no fixes", "no_fix"),
        check("Open a pull request with the fixes", "pr"),
        check("Also scan secrets in git history", "secrets_history"),
        h("p", h("button.btn", { type: "button", onclick: estimate }, "Estimate"))),
      h("section.run", { "aria-label": "Run" },
        estimateBox,
        h("div.row.baseline", h("h2", "Progress"), cancelBtn),
        term)));
}

// eventLine renders one event of the stream as the CLI's progress would.
function eventLine(ev) {
  const d = ev.data || {};
  switch (ev.type) {
    case "run.start":
      return h("span", h("span.t-mid", "run "), (d.run_id || "") + "  " + (d.target || "") + "\n");
    case "map":
      return h("span", h("span.t-mid", "map "), (d.files || 0) + " files, " + (d.languages || []).join(", ") + "\n");
    case "seeder":
      return h("span", h("span.t-mid", "seed "), (d.name || "") + " ", h("span.t-dim", d.available === false ? "not run" : (d.leads || 0) + " leads"), "\n");
    case "lead":
      return h("span.t-dim", "lead " + (d.title || "") + "\n");
    case "finding.upsert": {
      const s = (d.severity && d.severity.label) || "";
      const cls = { critical: "t-crit", high: "t-high", medium: "t-med", low: "t-low" }[s] || "t-mid";
      return h("span", h("span.t-ok", "find "), (d.id || "") + " ", h("span." + cls, "[" + s.toUpperCase() + "]"), " ",
        h("span.t-conf", (d.confidence && d.confidence.level) || ""), "  " + (d.title || "") + "\n");
    }
    case "run.end":
      return h("span", h("span.t-mid", "end "), (d.outcome || "") + "\n");
    case "run.summary":
      return h("span", h("span.t-ok", "summary "), "exit " + d.exit_code + ", run " + (d.run_id || "") + "\n");
    default:
      return h("span.t-dim", ev.type + "\n");
  }
}
