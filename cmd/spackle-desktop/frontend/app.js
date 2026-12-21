// The Runs screen. Every value from a run is untrusted text (a target is
// whatever the operator scanned), so it is only ever set with textContent,
// never parsed as markup.

const runsBody = document.getElementById("runs-body");
const runsSub = document.getElementById("runs-sub");

function cell(text, className) {
  const td = document.createElement("td");
  td.textContent = text;
  if (className) td.className = className;
  return td;
}

function severities(r) {
  const td = document.createElement("td");
  td.className = "mono";
  for (const [n, cls] of [[r.critical, "critical"], [r.high, "high"], [r.medium, "medium"], [r.low, "low"]]) {
    if (!n) continue;
    const s = document.createElement("span");
    s.className = "sev " + cls;
    s.textContent = String(n) + " ";
    td.appendChild(s);
  }
  return td;
}

function render(list) {
  document.getElementById("state-dir").textContent = list.state_dir;
  document.getElementById("run-count").textContent = String(list.runs.length);
  runsSub.textContent = list.runs.length + " stored in " + list.state_dir;
  runsBody.replaceChildren();
  if (list.runs.length === 0) {
    const p = document.createElement("p");
    p.className = "empty";
    p.textContent = "No runs yet. A scan stores its run here.";
    runsBody.appendChild(p);
    return;
  }
  const table = document.createElement("table");
  const head = table.createTHead().insertRow();
  for (const [label, cls] of [["Run", ""], ["Target", ""], ["Started", ""], ["Findings", "num"], ["By severity", ""], ["Demonstrated", "num"], ["Cost", "num"], ["Outcome", ""]]) {
    const th = document.createElement("th");
    th.textContent = label;
    if (cls) th.className = cls;
    head.appendChild(th);
  }
  const body = table.createTBody();
  for (const r of list.runs) {
    const tr = body.insertRow();
    tr.append(
      cell(r.run_id, "mono"),
      cell(r.target || "", "mono target"),
      cell(r.started || "", "mono muted"),
      cell(String(r.findings), "num mono"),
      severities(r),
      cell(String(r.demonstrated), "num mono"),
      cell(r.cost || "", "num mono"),
      cell(r.error ? "unreadable: " + r.error : r.outcome || "", r.error ? "muted" : ""),
    );
  }
  runsBody.appendChild(table);
}

function problem(err) {
  runsBody.replaceChildren();
  const p = document.createElement("p");
  p.className = "problem";
  p.textContent = "The runs could not be listed: " + String(err && err.message ? err.message : err);
  runsBody.appendChild(p);
  runsSub.textContent = "";
}

async function load() {
  // The runtime module defines window.wails; wait for it.
  for (let i = 0; i < 100 && !window.wails; i++) {
    await new Promise((r) => setTimeout(r, 20));
  }
  try {
    render(await window.wails.Call.ByName("main.RunsService.List"));
  } catch (err) {
    problem(err);
  }
}

load();
