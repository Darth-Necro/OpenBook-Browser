// SPDX-License-Identifier: MPL-2.0
// OB-PERM regressions: the settings transaction around optional host grants.
//
// Item 1 — "Forget saved settings" must report record deletion and host-access
//          revocation INDEPENDENTLY, verify revocation against the effective
//          grants, and offer a retry that works after the record is gone.
// Item 2 — switching provider A -> B must keep A's persisted record AND A's
//          grant until B is committed; a failure at any step must be reported
//          as what actually happened, never as "Nothing was changed" unless that
//          is observably true.
//
// Verification level: the REAL src/settings.ts + src/grants.ts driven through
// the shipped settings.html ids, against a FAKE `browser` (nodetests/harness.ts).
// It is not a real Firefox runtime; see the README "Verification levels".
import test from "node:test";
import assert from "node:assert/strict";
import { openSettingsPage, flush } from "./harness.js";
import { parseSettings, getActiveProvider } from "../src/registry.js";

const KEY = "assistantSettings";
const LOCAL = "http://localhost/*";
const OPENAI = "https://api.openai.com/*";
type Page = Awaited<ReturnType<typeof openSettingsPage>>;

const recordA = {
  v: 2,
  enabled: true,
  provider: { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" },
  acknowledgedEgress: true // every Ollama model is acknowledged (where it runs is not verified)
};
const recordB = {
  v: 2,
  enabled: true,
  provider: { id: "byok", model: "gpt-4o-mini", baseUrl: "https://api.openai.com/v1", apiKey: "fixture-key-not-real" },
  acknowledgedEgress: true
};

const status = (p: Page) => p.doc.el("status").textContent;
const retryVisible = (p: Page) => !p.doc.el("retry-revoke").hidden;
function activeLabel(p: Page): string | null {
  const parsed = parseSettings(p.fb.data[KEY]);
  return getActiveProvider(parsed.settings)?.label ?? null;
}

async function switchToB(p: Page): Promise<void> {
  p.doc.el("provider").value = "byok";
  p.doc.el("provider").dispatch("change");
  p.doc.el("model").value = "gpt-4o-mini";
  p.doc.el("base-url").value = "https://api.openai.com/v1";
  p.doc.el("api-key").value = "fixture-key-not-real";
  p.doc.el("enabled").checked = true;
  p.doc.el("ack-egress").checked = true;
  p.doc.el("ack-egress").dispatch("change"); // the person ticks the box for THIS provider
  p.doc.el("save").click();
  await flush();
}
async function forget(p: Page): Promise<void> {
  p.doc.el("forget").click();
  await flush();
}
async function retry(p: Page): Promise<void> {
  p.doc.el("retry-revoke").click();
  await flush();
}

// ----------------------------------------------------------------- item 1 ---

test("OB-PERM-1a: Forget, everything works -> both halves reported, verified", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordB }, granted: [OPENAI] });
  await forget(p);
  assert.equal(p.fb.data[KEY], undefined);
  assert.equal(p.fb.granted.size, 0);
  assert.match(status(p), /Saved settings removed/);
  assert.match(status(p), /revoked \(verified/i);
  assert.equal(retryVisible(p), false);
});

test("OB-PERM-1b: remove() returns false -> NOT reported as revoked, retry offered, retry works with the record already gone", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordB }, granted: [OPENAI] });
  p.fb.faults.removeReturnsFalse = true;
  await forget(p);
  assert.equal(p.fb.data[KEY], undefined, "record deletion is independent and succeeded");
  assert.ok(p.fb.granted.has(OPENAI), "grant really remains");
  assert.match(status(p), /Saved settings removed/);
  assert.match(status(p), /NOT revoked: still granted for api\.openai\.com/);
  assert.doesNotMatch(status(p), /revoked \(verified/i);
  assert.equal(retryVisible(p), true);

  p.fb.faults.removeReturnsFalse = false;
  await retry(p);
  assert.equal(p.fb.granted.size, 0);
  assert.match(status(p), /revoked \(verified/i);
  assert.equal(retryVisible(p), false);
  assert.equal(p.fb.data[KEY], undefined, "retry did not need or recreate the record");
});

test("OB-PERM-1c: remove() throws -> failure shown with the reason, retry offered", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordB }, granted: [OPENAI] });
  p.fb.faults.removeThrows = new Error("permission is managed by policy");
  await forget(p);
  assert.match(status(p), /NOT revoked/);
  assert.match(status(p), /managed by policy/);
  assert.equal(retryVisible(p), true);
  assert.ok(p.fb.granted.has(OPENAI));
});

test("OB-PERM-1d: grants cannot be enumerated -> unknown, never 'verified'", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordB }, granted: [OPENAI] });
  p.fb.faults.getAllThrows = new Error("getAll unavailable");
  await forget(p);
  assert.equal(p.fb.data[KEY], undefined);
  assert.match(status(p), /may still be granted/i);
  assert.match(status(p), /could not be verified/i);
  assert.doesNotMatch(status(p), /revoked \(verified|No host access was granted/i);
  assert.equal(retryVisible(p), true);
});

test("OB-PERM-1e: enumeration works before removal but not after -> unknown, not revoked", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordB }, granted: [OPENAI] });
  p.fb.faults.getAllThrowsAfter = 1; // the pre-removal read succeeds, the verification read fails
  await forget(p);
  assert.equal(p.fb.granted.size, 0, "it was in fact removed ...");
  assert.match(status(p), /may still be granted/i, "... but the page must not claim what it could not verify");
  assert.doesNotMatch(status(p), /revoked \(verified/i);
  assert.equal(retryVisible(p), true);
});

test("OB-PERM-1f: retry that fails again stays honest, then a later retry succeeds", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordB }, granted: [OPENAI] });
  p.fb.faults.stickyOrigins = new Set([OPENAI]);
  await forget(p);
  await retry(p);
  assert.match(status(p), /NOT revoked/);
  assert.equal(retryVisible(p), true);
  p.fb.faults.stickyOrigins = new Set();
  await retry(p);
  assert.match(status(p), /revoked \(verified/i);
  assert.equal(retryVisible(p), false);
});

test("OB-PERM-1g: record deletion failure is reported separately from a verified revocation", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordB }, granted: [OPENAI] });
  const real = (globalThis as unknown as { browser: { storage: { local: { remove: unknown } } } }).browser.storage.local;
  real.remove = async () => {
    throw new Error("disk I/O error");
  };
  await forget(p);
  assert.match(status(p), /Could not remove the saved settings: .*disk I\/O error/);
  assert.match(status(p), /revoked \(verified/i);
  assert.ok(p.fb.data[KEY], "record still present and the page says so");
});

test("OB-PERM-1h: reopening the page surfaces a leftover grant and offers the retry", async () => {
  const p = await openSettingsPage({ granted: [OPENAI] }); // no saved settings at all
  assert.equal(retryVisible(p), true);
  assert.match(status(p), /still granted for api\.openai\.com/);
  await retry(p);
  assert.equal(p.fb.granted.size, 0);
  assert.equal(retryVisible(p), false);
});

test("OB-PERM-1i: reopening with unreadable grants says 'unknown', not 'none'", async () => {
  const p = await openSettingsPage({ faults: { getAllThrows: new Error("getAll unavailable") } });
  assert.match(status(p), /state is unknown/i);
  assert.doesNotMatch(status(p), /No host access|revoked \(verified/i);
  assert.equal(retryVisible(p), true);
});

// ----------------------------------------------------------------- item 2 ---

test("OB-PERM-2a: A works, B's permission is granted, saving B fails -> A persisted, A's grant intact, B's grant released, message truthful", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordA }, granted: [LOCAL] });
  assert.equal(activeLabel(p) !== null, true, "precondition: A is a working configuration");
  const before = JSON.stringify(p.fb.data[KEY]);
  p.fb.setFailSet(new Error("QuotaExceededError"));
  const mark = p.fb.log.length;
  await switchToB(p);

  // What actually happened
  assert.equal(JSON.stringify(p.fb.data[KEY]), before, "persisted record is still exactly A");
  assert.deepEqual([...p.fb.granted], [LOCAL], "A's grant survives, B's acquired grant is gone");
  assert.deepEqual(p.fb.requests, [[OPENAI]]);
  assert.ok(!p.fb.removals.some((r) => r.includes(LOCAL)), "A's grant was never touched");
  assert.ok(activeLabel(p), "A still resolves to an active provider");
  // First call after the click is the permission request (user-gesture rule).
  assert.match(p.fb.log[mark], /^permissions\.request:/, `gesture: request must be first, got ${p.fb.log[mark]}`);

  // What the user is told
  const s = status(p);
  assert.match(s, /Could not save settings: QuotaExceededError/);
  assert.doesNotMatch(s, /Nothing was changed/i);
  assert.match(s, /released again/);
  assert.match(s, /unchanged and its host access is still granted/);
  assert.doesNotMatch(s, /Assistant enabled/);
  assert.match(p.doc.el("active-line").textContent, /Status: ON/, "UI still shows A active (true)");
  assert.ok(!JSON.stringify(p.fb.data).includes("fixture-key-not-real"));
});

test("OB-PERM-2b: denied permission -> nothing saved, A intact and still working", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordA }, granted: [LOCAL], requestResult: false });
  const before = JSON.stringify(p.fb.data[KEY]);
  await switchToB(p);
  assert.equal(JSON.stringify(p.fb.data[KEY]), before);
  assert.deepEqual([...p.fb.granted], [LOCAL]);
  assert.deepEqual(p.fb.removals, [], "no grant was removed");
  assert.match(status(p), /denied/i);
  assert.match(status(p), /still granted/);
  assert.ok(activeLabel(p));
});

test("OB-PERM-2c: successful switch -> B committed first, then A's obsolete grant removed", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordA }, granted: [LOCAL] });
  await switchToB(p);
  assert.equal((p.fb.data[KEY] as { provider: { id: string } }).provider.id, "byok");
  assert.deepEqual([...p.fb.granted], [OPENAI]);
  const iSet = p.fb.log.findIndex((l) => l.startsWith("storage.set"));
  const iRem = p.fb.log.findIndex((l) => l === `permissions.remove:${LOCAL}`);
  assert.ok(iSet >= 0 && iRem > iSet, `A's grant removed only after the commit (set@${iSet}, remove@${iRem})`);
  assert.match(status(p), /^Assistant enabled\.$/);
  assert.equal(retryVisible(p), false);
});

test("OB-PERM-2d: B committed but A's obsolete grant cannot be removed -> commit stands, leftover reported, retry works", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordA }, granted: [LOCAL] });
  p.fb.faults.stickyOrigins = new Set([LOCAL]);
  await switchToB(p);
  assert.equal((p.fb.data[KEY] as { provider: { id: string } }).provider.id, "byok", "B is committed");
  assert.ok(p.fb.granted.has(LOCAL) && p.fb.granted.has(OPENAI));
  assert.match(status(p), /Assistant enabled\./);
  assert.match(status(p), /NOT revoked: still granted for localhost/);
  assert.equal(retryVisible(p), true);

  p.fb.faults.stickyOrigins = new Set();
  await retry(p);
  assert.deepEqual([...p.fb.granted], [OPENAI]);
  assert.match(status(p), /revoked \(verified/i);
});

test("OB-PERM-2e: B's save fails AND releasing B's grant fails -> both stated, retry offered, A still persisted", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordA }, granted: [LOCAL] });
  p.fb.setFailSet(new Error("disk full"));
  p.fb.faults.stickyOrigins = new Set([OPENAI]);
  await switchToB(p);
  assert.equal((p.fb.data[KEY] as { provider: { id: string } }).provider.id, "ollama");
  assert.match(status(p), /Could not save settings: disk full/);
  assert.match(status(p), /NOT revoked: still granted for api\.openai\.com/);
  assert.equal(retryVisible(p), true);
  assert.ok(p.fb.granted.has(LOCAL), "A's grant still present");
  // retry removes the unneeded B grant but keeps what the persisted record (A) needs
  p.fb.faults.stickyOrigins = new Set();
  await retry(p);
  assert.deepEqual([...p.fb.granted], [LOCAL]);
});

test("OB-PERM-2f: prior grants unreadable -> a grant that may be A's is NOT revoked after a failed save, and the page says so", async () => {
  const p = await openSettingsPage({
    stored: { [KEY]: recordA },
    granted: [LOCAL],
    faults: { getAllThrows: new Error("getAll unavailable") }
  });
  p.fb.setFailSet(new Error("QuotaExceededError"));
  await switchToB(p);
  assert.deepEqual(p.fb.removals, [], "nothing removed on a guess");
  assert.match(status(p), /could not be determined whether this host was already granted/);
  assert.ok(p.fb.granted.has(LOCAL), "A's grant intact");
  assert.equal((p.fb.data[KEY] as { provider: { id: string } }).provider.id, "ollama");
  assert.doesNotMatch(status(p), /Nothing was changed|released again/);
});

test("OB-PERM-2g: re-saving the SAME provider with a failed write never removes its own grant", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordA }, granted: [LOCAL] });
  p.fb.setFailSet(new Error("QuotaExceededError"));
  p.doc.el("model").value = "llama3.2";
  p.doc.el("enabled").checked = true;
  p.doc.el("save").click();
  await flush();
  assert.deepEqual([...p.fb.granted], [LOCAL]);
  assert.deepEqual(p.fb.removals, []);
  assert.match(status(p), /unchanged and its host access is still granted/);
});
