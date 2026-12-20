import * as http from "http";
import { escapeHtml, localPath } from "./safe";

const origin = "http://127.0.0.1:8080";

http
  .createServer((req, res) => {
    const url = new URL(req.url ?? "/", origin);
    if (url.pathname === "/hello") {
      const name = url.searchParams.get("name") ?? "there";
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<p>Hello, ${escapeHtml(name)}!</p>`);
      return;
    }
    if (url.pathname === "/login") {
      const next = localPath(url.searchParams.get("next") ?? "/", origin);
      res.writeHead(302, { Location: next });
      res.end();
      return;
    }
    res.writeHead(404).end();
  })
  .listen(8080, "127.0.0.1");
