import assert from "node:assert/strict";
import { test } from "node:test";
import { escapeHtml, parseCookies } from "../render.ts";

test("escapeHtml escapes markup characters", () => {
  assert.equal(escapeHtml(`<a href="x">Tom & 'Jo'</a>`), "&lt;a href=&quot;x&quot;&gt;Tom &amp; &#39;Jo&#39;&lt;/a&gt;");
});

test("parseCookies reads every pair", () => {
  assert.deepEqual(parseCookies("sid=abc.def; theme=dark%20blue"), { sid: "abc.def", theme: "dark blue" });
  assert.deepEqual(parseCookies(undefined), {});
});
