// SPDX-License-Identifier: MPL-2.0
// T2-19: local website-shortcut sanitization + CRUD.
//
// Moved here from frontend/home/nodetests/ (OB6 home bloat): frontend/home held
// only re-export shims pointing at these SHIPPING sources, so the suite now
// imports ../src/shortcuts.js directly and there is no second path to keep in
// sync. What the UI does with a rejected address (retrying a bare host or
// host:port with https://) is covered in home.nodetest.ts, against the real
// controller — this file pins the sanitizer itself, which never guesses.
import test from "node:test";
import assert from "node:assert/strict";
import {
  sanitizeShortcutUrl, sanitizeTitle, addShortcut, removeShortcut,
  renameShortcut, reorderShortcut, isOpenable, type Shortcut
} from "../src/shortcuts.js";

let n = 0;
const idGen = () => `id${++n}`;

test("only http(s) URLs are accepted; dangerous schemes rejected", () => {
  assert.equal(sanitizeShortcutUrl("https://example.com/"), "https://example.com/");
  assert.equal(sanitizeShortcutUrl("http://example.com"), "http://example.com/");
  for (const bad of [
    "javascript:alert(1)", "data:text/html,<script>1</script>", "file:///etc/passwd",
    "chrome://settings", "about:config", "blob:https://x/y", "vbscript:msgbox", "  ", "",
    "not a url", "ftp://host/file",
  ]) {
    assert.equal(sanitizeShortcutUrl(bad), null, `must reject ${JSON.stringify(bad)}`);
  }
});

test("addShortcut rejects a javascript: tile and accepts a real site", () => {
  let list: Shortcut[] = [];
  const bad = addShortcut(list, "evil", "javascript:alert(1)", idGen);
  assert.equal(bad.ok, false);
  assert.equal(bad.error, "invalid-url");
  assert.equal(bad.list.length, 0);

  const good = addShortcut(list, "Example", "https://example.com", idGen);
  assert.equal(good.ok, true);
  assert.equal(good.list.length, 1);
  assert.equal(good.list[0].url, "https://example.com/");
  assert.equal(good.list[0].title, "Example");
});

test("title is control-char stripped and length-capped; empty falls back to URL", () => {
  const r = addShortcut([], "a\nb\tc", "https://x.test", idGen);
  assert.equal(r.list[0].title, "a b c");
  const r2 = addShortcut([], "   ", "https://y.test", idGen);
  assert.equal(r2.list[0].title, "https://y.test/", "blank title falls back to the URL");
  assert.equal(sanitizeTitle("x".repeat(500)).length, 100);
});

test("edit / reorder / delete preserve a clean list", () => {
  let list: Shortcut[] = [];
  list = addShortcut(list, "A", "https://a.test", idGen).list;
  list = addShortcut(list, "B", "https://b.test", idGen).list;
  list = addShortcut(list, "C", "https://c.test", idGen).list;
  const ids = list.map((s) => s.id);
  list = renameShortcut(list, ids[0], "Alpha");
  assert.equal(list.find((s) => s.id === ids[0])!.title, "Alpha");
  list = reorderShortcut(list, ids[2], 0); // move C to front
  assert.deepEqual(list.map((s) => s.title), ["C", "Alpha", "B"]);
  list = removeShortcut(list, ids[1]); // remove B
  assert.deepEqual(list.map((s) => s.title), ["C", "Alpha"]);
});

test("isOpenable is a defense-in-depth open-time gate", () => {
  assert.equal(isOpenable("https://ok.test"), true);
  assert.equal(isOpenable("javascript:1"), false);
});

test("renaming a shortcut to a javascript: string cannot inject a scheme (title only)", () => {
  let list = addShortcut([], "t", "https://x.test", idGen).list;
  list = renameShortcut(list, list[0].id, "javascript:alert(1)");
  // title is just text; the URL is unchanged and still http(s).
  assert.equal(list[0].url, "https://x.test/");
  assert.equal(isOpenable(list[0].url), true);
});
