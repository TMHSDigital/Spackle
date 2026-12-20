import * as http from "http";
import { effectiveRole, sessionFor } from "./auth";

const accounts = new Map<string, { name: string }>([
  ["u1", { name: "ana" }],
  ["u2", { name: "ben" }],
]);

function readJSON(req: http.IncomingMessage): Promise<{ role?: string }> {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (c) => (data += c));
    req.on("end", () => {
      try {
        resolve(JSON.parse(data || "{}"));
      } catch {
        resolve({});
      }
    });
  });
}

http
  .createServer(async (req, res) => {
    const session = sessionFor(req.headers.authorization);
    const m = /^\/accounts\/([^/]+)$/.exec(req.url ?? "");
    if (!session || !m || req.method !== "DELETE") {
      res.writeHead(session ? 404 : 401).end();
      return;
    }
    const body = await readJSON(req);
    if (effectiveRole(session, body) !== "admin") {
      res.writeHead(403).end();
      return;
    }
    accounts.delete(m[1]);
    res.writeHead(204).end();
  })
  .listen(8080, "127.0.0.1");
