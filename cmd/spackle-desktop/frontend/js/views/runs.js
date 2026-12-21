// Runs, and one run's findings.
import { h, call, head, sev, lv, diff, message } from "../dom.js";

export async function runsView() {
  const list = await call("RunsService.List");
  const selected = new Set();
  const compareOut = h("div");
  const compareBtn = h("button.btn", { type: "button", disabled: true, onclick: compare }, "Compare 2 selected");

  async function compare() {
    const [a, b] = [...selected].sort();
    compareOut.replaceChildren(h("p.empty", "Comparing"));
    try {
      const r = await call("RunsService.Compare", a, b);
      compareOut.replaceChildren(h("h2", "Compare " + a + " to " + b), compareTerm(r));
    } catch (err) {
      compareOut.replaceChildren(h("p.problem", message(err)));
    }
  }

  const rows = list.runs.map((r) => {
    const box = h("input", {
      type: "checkbox",
      "aria-label": "Select " + r.run_id,
      onchange: (e) => {
        if (e.target.checked) selected.add(r.run_id);
        else selected.delete(r.run_id);
        compareBtn.disabled = selected.size !== 2;
      },
    });
    return h("tr",
      h("td", box),
      h("td.mono", h("a", { href: "#run/" + encodeURIComponent(r.run_id) }, r.run_id)),
      h("td.mono.target", r.target || ""),
      h("td.mono.muted", r.started || ""),
      h("td.num.mono", String(r.findings)),
      h("td.mono", [[r.critical, "critical"], [r.high, "high"], [r.medium, "medium"], [r.low, "low"]]
        .filter(([n]) => n).map(([n, c]) => h("span.sev." + c, n + " "))),
      h("td.num.mono", String(r.demonstrated)),
      h("td.num.mono", r.cost || ""),
      h("td" + (r.error ? ".muted" : ""), r.error ? "unreadable: " + r.error : r.outcome || ""));
  });

  return h("div.page",
    head("Runs", list.runs.length + " stored in " + list.state_dir, compareBtn,
      h("a.btn.primary", { href: "#scan" }, "New scan")),
    h("div.body",
      list.runs.length === 0 ? h("p.empty", "No runs yet. A scan stores its run here.") :
        h("table",
          h("thead", h("tr", ["", "Run", "Target", "Started", "Findings", "By severity", "Demonstrated", "Cost", "Outcome"]
            .map((t, i) => h("th" + ([4, 6, 7].includes(i) ? ".num" : ""), t)))),
          h("tbody", rows)),
      compareOut));
}

function compareTerm(r) {
  const pre = h("pre.term");
  for (const [k, cls] of [["new", "t-crit"], ["gone", "t-ok"], ["still_present", "t-mid"], ["changed", "t-mid"]]) {
    const items = (r && r[k]) || [];
    if (!Array.isArray(items)) continue;
    pre.appendChild(h("span." + cls, (k.replace("_", " ") + "        ").slice(0, 14)));
    pre.appendChild(document.createTextNode(String(items.length) + "\n"));
    for (const f of items.slice(0, 8)) {
      pre.appendChild(h("span.t-dim", "  " + (f.id || "") + "  " + (f.title || "") + "\n"));
    }
  }
  if (!pre.childNodes.length) pre.textContent = JSON.stringify(r, null, 2);
  return pre;
}

// The findings of one run: a filtered list and the selected finding.
export async function runView([runID]) {
  const report = await call("FindingsService.Report", runID);
  const findings = report.findings || [];
  const filters = { severity: "", confidence: "", status: "", text: "" };
  const listBox = h("tbody");
  const detail = h("section.detail", { "aria-label": "Finding" });
  let current = findings[0] ? findings[0].id : null;

  function matches(f) {
    if (filters.severity && (f.severity && f.severity.label) !== filters.severity) return false;
    if (filters.confidence && (f.confidence && f.confidence.level) !== filters.confidence) return false;
    if (filters.status && f.status !== filters.status) return false;
    if (filters.text) {
      const t = filters.text.toLowerCase();
      const hay = [f.id, f.title, f.class, f.location && f.location.file].join(" ").toLowerCase();
      if (!hay.includes(t)) return false;
    }
    return true;
  }

  function renderList() {
    const shown = findings.filter(matches);
    listBox.replaceChildren(...shown.map((f) => h("tr" + (f.id === current ? ".sel" : ""), {
      tabindex: "0",
      onclick: () => select(f.id),
      onkeydown: (e) => { if (e.key === "Enter") select(f.id); },
    },
    h("td", sev(f.severity && f.severity.label, f.severity && f.severity.cvss_score)),
    h("td", f.title, h("div.mono.faint", where(f))),
    h("td", lv(f.confidence && f.confidence.level)))));
    if (!shown.length) listBox.replaceChildren(h("tr", h("td.empty", { colspan: "3" }, "No finding matches the filters.")));
  }

  function select(id) {
    current = id;
    renderList();
    const f = findings.find((x) => x.id === id);
    detail.replaceChildren(f ? findingDetail(runID, f) : h("p.empty", "No finding."));
  }

  function pick(label, key, values) {
    return h("label.f.inline", label + " ",
      h("select", { onchange: (e) => { filters[key] = e.target.value; renderList(); } },
        h("option", { value: "" }, "all"), values.map((v) => h("option", { value: v }, v))));
  }

  document.onkeydown = (e) => {
    if (e.target.matches && e.target.matches("input, select, textarea")) return;
    if (e.key !== "j" && e.key !== "k") return;
    const shown = findings.filter(matches);
    const i = shown.findIndex((f) => f.id === current);
    const next = shown[Math.max(0, Math.min(shown.length - 1, i + (e.key === "j" ? 1 : -1)))];
    if (next) select(next.id);
  };

  renderList();
  if (current) select(current);
  const run = report.run || {};
  return h("div.page",
    head(runID, (run.target || "") + ", " + findings.length + " findings",
      h("a.btn", { href: "#reports/" + encodeURIComponent(runID) }, "Reports"),
      h("a.btn", { href: "#baselines/" + encodeURIComponent(runID) }, "Accept with reason")),
    h("div.split",
      h("section.list", { "aria-label": "Findings" },
        h("div.filters",
          h("input.input", { type: "search", placeholder: "Filter by id, title, class or file", "aria-label": "Filter",
            oninput: (e) => { filters.text = e.target.value; renderList(); } }),
          pick("severity", "severity", ["critical", "high", "medium", "low"]),
          pick("confidence", "confidence", ["demonstrated", "high", "plausible"]),
          pick("status", "status", ["open", "fixed", "accepted", "dismissed"]),
          h("span.tag", h("kbd", "j"), " ", h("kbd", "k"), " move")),
        h("table", listBox)),
      detail));
}

function where(f) {
  const l = f.location || {};
  if (l.file) return l.file + (l.start_line ? ":" + l.start_line : "");
  return [l.method, l.endpoint, l.parameter ? "(" + l.parameter + ")" : ""].filter(Boolean).join(" ");
}

function findingDetail(runID, f) {
  const s = f.severity || {};
  const c = f.confidence || {};
  const proof = f.proof || {};
  const rem = f.remediation || {};
  const ex = f.exploitation || {};
  const flow = (f.flaw && f.flaw.flow) || [];
  const exchanges = (proof.artifacts || []).filter((a) => /^evidence\/exchanges\/X-\d+\.json$/.test(a));
  const evidence = h("div");
  for (const ref of exchanges.slice(0, 3)) {
    const box = h("pre.term", "Loading " + ref);
    evidence.appendChild(h("h2", "Evidence: " + ref));
    evidence.appendChild(box);
    call("FindingsService.Exchange", runID, ref).then((x) => box.replaceChildren(...exchangeText(x)))
      .catch((err) => { box.textContent = message(err); });
  }
  return h("div",
    h("div.mono.faint.small", [f.id, f.class, (f.cwe || []).join(", "), (f.origin || []).join(", ")].filter(Boolean).join(" \u00b7 ")),
    h("h3.title", f.title),
    h("p", sev(s.label, s.cvss_score), " ", h("span.mono.faint", s.cvss_vector || ""), " ", lv(c.level), " ", h("span.muted", f.status || "")),
    f.flaw && f.flaw.description ? h("p.prose", f.flaw.description) : null,
    flow.length ? [h("h2", "Flow"), h("pre.term", flow.map((st) => [h("span.t-mid", (st.role || "") + "  "), (st.file || "") + ":" + (st.line || "") + "\n", h("span.t-dim", "  " + (st.quote || "") + "\n")]))] : null,
    evidence,
    h("h2", "Proof"),
    h("p.prose", h("b", proof.status || "not-run"), ". ", proof.summary || proof.reason || ""),
    proof.result ? h("pre.term", proof.result) : null,
    h("div.cols",
      h("div", h("h2", "Chains into"), h("ul", (ex.chains_into || []).map((x) => h("li", x)))),
      h("div", h("h2", "Fix"), h("p.prose", rem.summary || ""), h("p.muted", "Verification: " + (rem.verification || "unverified")))),
    rem.patch ? [h("h2", "Patch"), diff(rem.patch)] : null,
    h("h2", "Confidence"),
    h("p.prose", c.reason || ""),
    f.reachability ? h("p.muted", "Reachability: " + f.reachability.level + ". " + (f.reachability.detail || "")) : null,
    h("p.note", "Text from the target is shown as text: nothing it returned is rendered as markup or followed as a link."));
}

function exchangeText(x) {
  const out = [];
  out.push(h("span.t-mid", (x.method || "") + " "), (x.url || "") + "\n");
  for (const [k, v] of Object.entries(x.request_headers || {})) out.push(h("span.t-dim", k + ": " + v + "\n"));
  if (x.request_body) out.push("\n" + x.request_body + "\n");
  out.push("\n", h("span" + (x.status >= 200 && x.status < 400 ? ".t-ok" : ".t-crit"), "HTTP " + (x.status || "no response")), h("span.t-dim", "  " + (x.duration_ms || 0) + " ms\n"));
  for (const [k, v] of Object.entries(x.response_headers || {})) out.push(h("span.t-dim", k + ": " + v + "\n"));
  if (x.response_body) out.push("\n" + String(x.response_body).slice(0, 4000));
  if (x.note) out.push(h("span.t-dim", "\n" + x.note));
  return out;
}
