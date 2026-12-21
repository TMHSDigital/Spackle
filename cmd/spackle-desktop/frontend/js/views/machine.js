// Doctor and settings.
import { h, call, head, message } from "../dom.js";

export async function doctorView() {
  const body = h("div.body", h("p.empty", "Checking. A configured provider gets one free round trip."));
  const again = h("button.btn.primary", { type: "button", onclick: () => run() }, "Check again");
  async function run() {
    again.disabled = true;
    try {
      const d = await call("DoctorService.Check");
      let area = "";
      body.replaceChildren(
        h("p", d.ready ? h("span.mono", "Ready.") : h("span.sev.critical", "Not ready."),
          h("span.muted", " Lines marked missing are optional and only reduce coverage.")),
        h("table", h("tbody", (d.checks || []).map((c) => {
          const first = c.area !== area;
          area = c.area;
          const cls = { ok: ".ok", missing: ".sev.medium", warn: ".sev.medium", fail: ".sev.critical", off: ".muted" }[c.status] || "";
          return h("tr", h("td.muted", first ? c.area : ""), h("td.mono", c.name), h("td", h("span.mono" + cls, c.status)), h("td.muted", c.note || ""));
        }))));
    } catch (err) {
      body.replaceChildren(h("p.problem", message(err)));
    }
    again.disabled = false;
  }
  run();
  return h("div.page", head("Doctor", "What spackle doctor checks on this machine", again), body);
}

export async function settingsView() {
  const s = await call("SettingsService.Settings");
  const cfg = s.config || {};
  const settings = cfg.settings || [];
  const interesting = (k) => /^(model|stages|budget|scan\.scanners|offline|state_dir|sandbox\.runtime)/.test(k);
  return h("div.page",
    head("Settings", cfg.file ? "From " + cfg.file : "No configuration file: built-in defaults"),
    h("div.split.wide",
      h("section.form", { "aria-label": "Configuration" },
        h("h2", "Provider, budget and the rest that shapes a run"),
        h("table", h("tbody", settings.filter((x) => interesting(x.key)).map((x) =>
          h("tr", h("td.mono", x.key), h("td.mono", x.value), h("td.muted", x.origin))))),
        h("p.hint", "Edit spackle.toml in the workspace, or a file you name with --config, to change these; the CLI and this app read the same file. See docs/config.md.")),
      h("section.run", { "aria-label": "API keys" },
        h("h2", "API keys"),
        h("table", h("tbody", (s.keys || []).map((k) => h("tr", h("td", k.provider), h("td.mono", k.env),
          h("td", k.set ? h("span.mono.ok", "set") : h("span.muted", "not set")))))),
        h("p.hint", "Keys are read from the environment when a run starts. This app never shows a key's value and never writes one to a file."),
        h("h2", "Everything else"),
        h("details", h("summary", settings.length + " settings"),
          h("table", h("tbody", settings.map((x) => h("tr", h("td.mono", x.key), h("td.mono", x.value), h("td.muted", x.origin)))))))));
}
