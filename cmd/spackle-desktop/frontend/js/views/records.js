// Baselines and reports.
import { h, call, head, message } from "../dom.js";

async function runPicker(base, runID) {
  const list = await call("RunsService.List");
  if (!runID && list.runs.length) runID = list.runs[0].run_id;
  const sel = h("select", { "aria-label": "Run", onchange: (e) => { location.hash = "#" + base + "/" + encodeURIComponent(e.target.value); } },
    list.runs.map((r) => h("option", { value: r.run_id, selected: r.run_id === runID }, r.run_id + "  " + (r.target || ""))));
  return { runID, sel };
}

export async function baselinesView([run]) {
  const { runID, sel } = await runPicker("baselines", run);
  const current = await call("BaselinesService.Read");
  const reason = h("input.input", { "aria-label": "Reason", placeholder: "Why these findings are accepted" });
  const expires = h("input.input", { "aria-label": "Expires", placeholder: "YYYY-MM-DD (optional)" });
  const ids = h("input.input", { "aria-label": "Finding ids", placeholder: "SPK-XXXXXXXX, ... (empty accepts every unresolved finding)" });
  const result = h("p");
  const entries = current && current.baseline && (current.baseline.entries || current.baseline.accepted || []);
  return h("div.page",
    head("Baselines", current ? current.file : "No baseline file in this folder"),
    h("div.body",
      Array.isArray(entries) && entries.length ? h("table",
        h("thead", h("tr", ["Finding", "Title", "Reason", "Expires"].map((t) => h("th", t)))),
        h("tbody", entries.map((e) => h("tr", h("td.mono", e.id || e.finding || ""), h("td", e.title || ""),
          h("td", e.reason || ""), h("td.mono", e.expires || ""))))) : h("p.empty", "Nothing is accepted yet."),
      h("h2", "Accept findings of a run"),
      h("div.row", h("label.f", "Run "), sel),
      h("div.field", h("label.f", "Reason"), reason),
      h("div.row", h("div.field", h("label.f", "Expires"), expires), h("div.field.grow", h("label.f", "Findings"), ids)),
      h("p", h("button.btn.primary", { type: "button", disabled: !runID, onclick: async () => {
        const list = ids.value.split(",").map((s) => s.trim()).filter(Boolean);
        try {
          const out = await call("BaselinesService.Accept", runID, list, reason.value, expires.value.trim());
          if (out) { result.textContent = "Written to " + out; setTimeout(() => location.reload(), 600); }
        } catch (err) { result.replaceChildren(h("span.problem", message(err))); }
      } }, "Accept with reason")), result));
}

export async function reportsView([run]) {
  const { runID, sel } = await runPicker("reports", run);
  const formats = await call("ReportsService.Formats");
  const chosen = new Set(["html", "markdown"]);
  const result = h("p");
  return h("div.page",
    head("Reports", "Rendered from the run's ledger, as spackle report does"),
    h("div.body",
      h("div.row", h("label.f", "Run "), sel),
      h("h2", "Formats"),
      h("div.checks", formats.map((f) => h("label.check",
        h("input", { type: "checkbox", checked: chosen.has(f), onchange: (e) => { if (e.target.checked) chosen.add(f); else chosen.delete(f); } }), f))),
      h("p", h("button.btn.primary", { type: "button", disabled: !runID, onclick: async () => {
        try {
          const dir = await call("ReportsService.Export", runID, [...chosen]);
          if (dir) result.textContent = "Written to " + dir;
        } catch (err) { result.replaceChildren(h("span.problem", message(err))); }
      } }, "Export to a folder")), result));
}
