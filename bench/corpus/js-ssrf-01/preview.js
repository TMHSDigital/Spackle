"use strict";

const http = require("http");

const ALLOWED = ["https://api.partner.example.test", "https://cdn.partner.example.test"];

function allowed(target) {
  return ALLOWED.some((prefix) => target.startsWith(prefix));
}

async function preview(req, res) {
  const target = new URL(req.url, "http://127.0.0.1").searchParams.get("url") || "";
  if (!allowed(target)) {
    res.writeHead(400).end("url not allowed");
    return;
  }
  const upstream = await fetch(target, { redirect: "error" });
  const text = await upstream.text();
  res.writeHead(200, { "Content-Type": "text/plain" });
  res.end(text.slice(0, 2000));
}

http.createServer((req, res) => {
  preview(req, res).catch(() => res.writeHead(502).end());
}).listen(8080, "127.0.0.1");
