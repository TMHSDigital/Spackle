// The shell: the rail switches views; each view renders into #view. The
// location hash names the view (#runs, #run/<id>, #scan, ...), so a view
// can link to another.
import { h, call, message } from "./dom.js";
import { runsView, runView } from "./views/runs.js";
import { scanView } from "./views/scan.js";
import { fixesView } from "./views/fixes.js";
import { scopeView, engagementsView } from "./views/scope.js";
import { baselinesView, reportsView } from "./views/records.js";
import { doctorView, settingsView } from "./views/machine.js";

const views = {
  runs: runsView,
  run: runView,
  scan: scanView,
  fixes: fixesView,
  scope: scopeView,
  engagements: engagementsView,
  baselines: baselinesView,
  reports: reportsView,
  doctor: doctorView,
  settings: settingsView,
};

const view = document.getElementById("view");
let generation = 0;

async function show() {
  const [name, ...rest] = (location.hash.slice(1) || "runs").split("/");
  const render = views[name] || views.runs;
  for (const a of document.querySelectorAll(".rail a[data-view]")) {
    const current = a.dataset.view === name || (name === "run" && a.dataset.view === "runs");
    if (current) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  const mine = ++generation;
  view.replaceChildren(h("p.empty", "Loading"));
  try {
    const node = await render(rest.map(decodeURIComponent));
    if (mine === generation) view.replaceChildren(node);
  } catch (err) {
    if (mine === generation) view.replaceChildren(h("p.problem", message(err)));
  }
}

async function workspace() {
  try {
    document.getElementById("workspace").textContent = await call("WorkspaceService.Current");
  } catch {
    // the status line stays empty
  }
}

document.getElementById("choose-folder").addEventListener("click", async () => {
  try {
    await call("WorkspaceService.Choose");
  } catch (err) {
    view.prepend(h("p.problem", message(err)));
  }
  await workspace();
  show();
});

window.addEventListener("hashchange", show);
workspace();
show();
