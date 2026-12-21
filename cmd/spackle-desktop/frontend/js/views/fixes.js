// Fixes: the patches of a run, with the sandbox's verdict and the branch
// the fixer committed them to. Merging is the operator's call, as on the
// command line; the app retests (spackle verify) and saves a patch.
import { h, call, head, sev, lv, diff, message } from "../dom.js";

export async function fixesView([runID]) {
  const list = await call("RunsService.List");
  if (!runID) runID = list.runs.length ? list.runs[0].run_id : "";
  const picker = h("select", { "aria-label": "Run", onchange: (e) => { location.hash = "#fixes/" + encodeURIComponent(e.target.value); } },
    list.runs.map((r) => h("option", { value: r.run_id, selected: r.run_id === runID }, r.run_id + "  " + (r.target || ""))));
  if (!runID) return h("div.page", head("Fixes", "No runs yet"), h("p.empty", "A scan with a model and a container runtime writes fixes."));

  const report = await call("FindingsService.Report", runID);
  const withPatch = (report.findings || []).filter((f) => f.remediation && f.remediation.patch);
  const out = h("div.verify");
  const verifyBtn = h("button.btn", { type: "button", onclick: verify }, "Verify this run");
  async function verify() {
    verifyBtn.disabled = true;
    out.replaceChildren(h("p.muted", "Re-running stored proofs and the rules that found each finding."));
    try {
      const r = await call("FixesService.Verify", runID);
      out.replaceChildren(h("h2", "Verify"), h("pre.term", JSON.stringify(r, null, 2)));
    } catch (err) {
      out.replaceChildren(h("p.problem", message(err)));
    }
    verifyBtn.disabled = false;
  }

  const items = withPatch.map((f) => {
    const rem = f.remediation;
    const saved = h("span.muted");
    return h("article.fix",
      h("div.mono.faint.small", f.id + " \u00b7 " + ((f.location && f.location.file) || "")),
      h("h3.title", f.title),
      h("p", sev(f.severity && f.severity.label, f.severity && f.severity.cvss_score), " ", lv(f.confidence && f.confidence.level),
        " ", h("span.muted", "verification: " + (rem.verification || "unverified")),
        rem.branch ? [" ", h("span.mono", "branch " + rem.branch)] : null),
      rem.why ? h("p.prose", rem.why) : null,
      diff(rem.patch),
      h("p", h("button.btn", { type: "button", onclick: async () => {
        try {
          const p = await call("FixesService.SavePatch", runID, f.id);
          saved.textContent = p ? " saved to " + p : "";
        } catch (err) { saved.textContent = " " + message(err); }
      } }, "Save patch"), saved));
  });

  return h("div.page",
    head("Fixes", withPatch.length + " patch(es) in " + runID, picker, verifyBtn),
    h("div.body",
      withPatch.length ? items : h("p.empty", "This run has no patch. Fixes need a model and a container runtime; a deterministic scan writes none."),
      out));
}
