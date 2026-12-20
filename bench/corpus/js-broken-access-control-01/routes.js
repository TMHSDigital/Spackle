"use strict";

const http = require("http");
const { isMember, fileById } = require("./store");

const sessions = new Map([["tok-ana", "ana"], ["tok-ben", "ben"]]);

function handle(req, res) {
  const user = sessions.get((req.headers.authorization || "").replace(/^Bearer /, ""));
  const m = /^\/projects\/([^/]+)\/files\/([^/]+)$/.exec(req.url);
  if (!user || !m) {
    res.writeHead(user ? 404 : 401).end();
    return;
  }
  const [, projectId, fileId] = m;
  if (!isMember(projectId, user)) {
    res.writeHead(403).end();
    return;
  }
  const file = fileById(fileId);
  if (!file) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(JSON.stringify(file));
}

http.createServer(handle).listen(8080, "127.0.0.1");
