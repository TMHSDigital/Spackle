import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { escapeHtml, page, parseCookies } from "./render.ts";
import { defaultSettings, mergeSettings, type Settings } from "./settings.ts";

const HOST = "127.0.0.1";
const PORT = Number(process.env.PORT ?? "8083");
const API_URL = process.env.API_URL ?? "http://127.0.0.1:8081";
const SESSION_SECRET = "fixture-web-s3ssion-9Kq2Wv7Lz4Rt1Xp";
const API_PATHS = new Set(["/shared", "/notes", "/note", "/search"]);

type Session = { username: string; token: string; settings: Settings };
const sessions = new Map<string, Session>();

function signSid(sid: string): string {
  return sid + "." + createHmac("sha256", SESSION_SECRET).update(sid).digest("base64url");
}

function session(req: IncomingMessage): Session | undefined {
  const cookie = parseCookies(req.headers.cookie).sid ?? "";
  const sid = cookie.split(".")[0];
  const want = Buffer.from(signSid(sid));
  const got = Buffer.from(cookie);
  if (want.length !== got.length || !timingSafeEqual(want, got)) {
    return undefined;
  }
  return sessions.get(sid);
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function send(res: ServerResponse, status: number, type: string, body: string): void {
  res.writeHead(status, { "Content-Type": type });
  res.end(body);
}

async function sharedNotes(): Promise<{ id: number; title: string; body: string }[]> {
  const resp = await fetch(API_URL + "/shared");
  return resp.json();
}

async function home(res: ServerResponse): Promise<void> {
  const body = `<h1>Lathboard</h1>
<form action="/search"><input name="q"><button>Search</button></form>
<p><a href="/widget?formula=note.body.length">Note lengths</a></p>
<ul id="shared"></ul>`;
  send(res, 200, "text/html; charset=utf-8", page("Lathboard", body));
}

async function search(res: ServerResponse, q: string): Promise<void> {
  const hits = (await sharedNotes()).filter((n) => n.title.toLowerCase().includes(q.toLowerCase()));
  const items = hits.map((n) => `<li>${escapeHtml(n.title)}</li>`).join("");
  send(res, 200, "text/html; charset=utf-8", page("Search", `<h1>Results for ${q}</h1><ul>${items}</ul>`));
}

async function widget(res: ServerResponse, formula: string): Promise<void> {
  const compute = new Function("note", "return " + formula);
  const rows = (await sharedNotes()).map((n) => `<tr><td>${escapeHtml(n.title)}</td><td>${escapeHtml(String(compute(n)))}</td></tr>`);
  send(res, 200, "text/html; charset=utf-8", page("Widget", `<table>${rows.join("")}</table>`));
}

function loginForm(res: ServerResponse, next: string): void {
  const body = `<form method="post" action="/login">
<input name="username"><input name="password" type="password">
<input type="hidden" name="next" value="${escapeHtml(next)}"><button>Sign in</button></form>`;
  send(res, 200, "text/html; charset=utf-8", page("Sign in", body));
}

async function login(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const form = new URLSearchParams(await readBody(req));
  const resp = await fetch(API_URL + "/login", {
    method: "POST",
    body: JSON.stringify({ username: form.get("username"), password: form.get("password") }),
  });
  if (!resp.ok) {
    loginForm(res, form.get("next") ?? "/");
    return;
  }
  const { token } = (await resp.json()) as { token: string };
  const sid = randomUUID();
  sessions.set(sid, { username: form.get("username") ?? "", token, settings: defaultSettings() });
  const next = form.get("next") || "/";
  const target = next + "#token=" + encodeURIComponent(token);
  res.writeHead(302, { Location: target, "Set-Cookie": `sid=${signSid(sid)}; HttpOnly; SameSite=Lax; Path=/` });
  res.end();
}

async function saveSettings(req: IncomingMessage, res: ServerResponse, s: Session): Promise<void> {
  mergeSettings(s.settings, JSON.parse(await readBody(req)) as Settings);
  send(res, 200, "application/json", JSON.stringify(s.settings));
}

function adminPage(res: ServerResponse, s: Session): void {
  if (!s.settings.isAdmin) {
    send(res, 403, "text/plain; charset=utf-8", "admins only");
    return;
  }
  const users = [...sessions.values()].map((x) => `<li>${escapeHtml(x.username)}</li>`).join("");
  send(res, 200, "text/html; charset=utf-8", page("Admin", `<h1>Signed-in users</h1><ul>${users}</ul>`));
}

async function proxy(req: IncomingMessage, res: ServerResponse, url: URL, s: Session | undefined): Promise<void> {
  const path = url.pathname.slice("/api".length);
  if (!API_PATHS.has(path)) {
    send(res, 404, "text/plain; charset=utf-8", "not found");
    return;
  }
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin ?? "*");
  res.setHeader("Access-Control-Allow-Credentials", "true");
  const headers: Record<string, string> = s ? { Authorization: "Bearer " + s.token } : {};
  const resp = await fetch(API_URL + path + url.search, { headers });
  send(res, resp.status, resp.headers.get("content-type") ?? "text/plain", await resp.text());
}

async function route(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? "/", `http://${HOST}`);
  const s = session(req);
  if (url.pathname.startsWith("/api/")) {
    return proxy(req, res, url, s);
  }
  switch (`${req.method} ${url.pathname}`) {
    case "GET /":
      return home(res);
    case "GET /search":
      return search(res, url.searchParams.get("q") ?? "");
    case "GET /widget":
      return widget(res, url.searchParams.get("formula") ?? "0");
    case "GET /login":
      return loginForm(res, url.searchParams.get("next") ?? "/");
    case "POST /login":
      return login(req, res);
    case "GET /static/app.js":
      return send(res, 200, "text/javascript", await readFile(new URL("./public/app.js", import.meta.url), "utf8"));
  }
  if (!s) {
    return send(res, 401, "text/plain; charset=utf-8", "sign in required");
  }
  if (req.method === "POST" && url.pathname === "/settings") {
    return saveSettings(req, res, s);
  }
  if (req.method === "GET" && url.pathname === "/admin") {
    return adminPage(res, s);
  }
  send(res, 404, "text/plain; charset=utf-8", "not found");
}

createServer((req, res) => {
  route(req, res).catch((err: Error) => send(res, 500, "text/plain; charset=utf-8", err.message));
}).listen(PORT, HOST, () => {
  console.log(`web listening on http://${HOST}:${PORT}`);
});
