"use strict";

const projects = new Map([
  ["p1", { id: "p1", members: ["ana"] }],
  ["p2", { id: "p2", members: ["ben"] }],
]);

const files = new Map([
  ["f1", { id: "f1", projectId: "p1", name: "plan.txt", body: "p1 plan" }],
  ["f2", { id: "f2", projectId: "p2", name: "keys.txt", body: "p2 secrets" }],
]);

function isMember(projectId, user) {
  const p = projects.get(projectId);
  return Boolean(p && p.members.includes(user));
}

function fileById(id) {
  return files.get(id);
}

module.exports = { isMember, fileById };
