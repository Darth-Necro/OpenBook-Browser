// SPDX-License-Identifier: MPL-2.0
// The owner's protocol, one rule per test, driven through the REAL owner
// (src/owner.ts) with fake storage/permissions. Each test pins a rule that a
// mutation of the production code used to leave unnoticed (see the stream's
// ADR for the mutation -> killed table).
import test from "node:test";
import assert from "node:assert/strict";
import { installFakeBrowser, send, flush, consented, openSettingsPage, newSettingsContext } from "./harness.js";
import { identityOf } from "../src/registry.js";
import { loadSettingsResult, SETTINGS_KEY, REV_KEY } from "../src/storage.js";
import { OPENAI, GROQ, KEY_A, SETTINGS, fillByok, latch } from "./schedules.js";

const ORIGIN = "https://api.openai.com/*";
const GROQ_ORIGIN = "https://api.groq.com/*";
const cand = (key = "fixture-key-0001-not-real", baseUrl = OPENAI, enabled = true) =>
  consented({
    enabled,
    provider: { id: "byok", model: "gpt-4o-mini", baseUrl, apiKey: key },
    acknowledgedEgress: true,
    keyStorage: "remember" as const
  });
const FAIL_SESSION_RM = (op: { area: string; op: string; keys: string[] }): void => {
  if (op.area === "local" && op.op === "set" && op.keys.includes(SETTINGS_KEY)) throw new Error("write fail");
  if (op.area === "local" && op.op === "remove" && op.keys.some((k) => k.startsWith("assistantCred."))) throw new Error("remove fail");
};

/** Run `fn` with Date.now() shifted by `ms`. */
async function withClockAt(offset: () => number, fn: () => Promise<void>): Promise<void> {
  const real = Date.now;
  Date.now = () => real() + offset();
  try {
    await fn();
  } finally {
    Date.now = real;
  }
}

// ---------------------------------------------------------------- Forget (S1, S2, A8, A9)

test("S1: a page that read DURING Forget (new counter, old record still present) cannot Save over the forgotten configuration", async () => {
  const fb = installFakeBrowser({ granted: [ORIGIN] });
  const first = await send(fb, { cmd: "commit", expectedRev: 0, candidate: cand("fixture-key-AAAA-not-real") });
  assert.equal(first.ok, true, JSON.stringify(first));
  let inWindow: Awaited<ReturnType<typeof loadSettingsResult>> | null = null;
  fb.setStorageHook(async (op) => {
    if (op.area === "local" && op.op === "remove" && op.keys.includes(SETTINGS_KEY) && inWindow === null) {
      fb.setStorageHook(undefined);
      inWindow = await loadSettingsResult(); // a settings page opening right now
    }
  });
  const forgot = await send(fb, { cmd: "forget" });
  assert.equal(forgot.ok, true);
  assert.ok(inWindow, "the window was exercised");
  const seen = inWindow as Awaited<ReturnType<typeof loadSettingsResult>>;
  assert.equal(seen.settings.enabled, false, "the superseded record is not presented as the committed configuration");
  assert.equal(seen.settings.provider, null);
  fb.granted.add(ORIGIN);
  const resurrect = await send(fb, { cmd: "commit", expectedRev: seen.rev, candidate: cand("fixture-key-AAAA-not-real") });
  assert.equal(resurrect.ok, false, "the window reader's form is stale");
  assert.equal(resurrect.code, "stale");
  assert.equal(fb.data[SETTINGS_KEY], undefined, "nothing was resurrected");
});

test("S1: even a reader that did see the OLD record at the intermediate counter is refused after Forget (counter bumped again after the removal)", async () => {
  const fb = installFakeBrowser({ granted: [ORIGIN] });
  const first = await send(fb, { cmd: "commit", expectedRev: 0, candidate: cand() });
  const rev = first.load!.rev;
  fb.setStorageHook((op) => {
    if (op.area === "local" && op.op === "remove" && op.keys.includes(SETTINGS_KEY)) fb.setStorageHook(undefined);
  });
  await send(fb, { cmd: "forget" });
  assert.ok((fb.data[REV_KEY] as number) >= rev + 2, `the counter ends at least two ahead of the forgotten record (${String(fb.data[REV_KEY])} vs ${rev})`);
  fb.granted.add(ORIGIN);
  const s = await send(fb, { cmd: "commit", expectedRev: rev + 1, candidate: cand() });
  assert.equal(s.code, "stale", "a form based on the intermediate counter is refused");
});

test("S2: Forget whose credential scan fails still bumps the counter, so stale pages are refused", async () => {
  const fb = installFakeBrowser({ granted: [ORIGIN] });
  const r = await send(fb, { cmd: "commit", expectedRev: 0, candidate: cand() });
  const staleRev = r.load!.rev;
  fb.setStorageHook((op) => {
    if (op.area === "local" && op.op === "get" && op.keys.length === 0) throw new Error("scan failed");
  });
  const f = await send(fb, { cmd: "forget" });
  fb.setStorageHook(undefined);
  assert.equal(f.ok, false, "the failure is reported");
  assert.equal(fb.data[SETTINGS_KEY], undefined, "the record is gone");
  assert.ok((fb.data[REV_KEY] as number) > staleRev, "the counter moved past the forgotten revision");
  fb.granted.add(ORIGIN);
  const s = await send(fb, { cmd: "commit", expectedRev: staleRev, candidate: cand() });
  assert.equal(s.code, "stale");
});

test("S2: Forget while the stored settings cannot be read refuses before changing anything and says so", async () => {
  const fb = installFakeBrowser({ granted: [ORIGIN] });
  await send(fb, { cmd: "commit", expectedRev: 0, candidate: cand() });
  const before = JSON.stringify(fb.data);
  fb.setStorageHook((op) => {
    if (op.area === "local" && op.op === "get") throw new Error("unreadable");
  });
  const f = await send(fb, { cmd: "forget" });
  fb.setStorageHook(undefined);
  assert.equal(f.ok, false);
  assert.match(f.message ?? "", /could not be read/);
  assert.equal(JSON.stringify(fb.data), before, "no counter guess, no partial removal");
});

test("A8: Forget advances the revision (the counter alone refuses a stale Save)", async () => {
  const fb = installFakeBrowser({ granted: [ORIGIN] });
  const r = await send(fb, { cmd: "commit", expectedRev: 0, candidate: cand() });
  const rev = r.load!.rev;
  await send(fb, { cmd: "forget" });
  assert.ok((fb.data[REV_KEY] as number) > rev);
  fb.granted.add(ORIGIN);
  assert.equal((await send(fb, { cmd: "commit", expectedRev: rev, candidate: cand() })).code, "stale");
});

test("A9: Forget clears a rollback-failed quarantine and leaves no orphan credential", async () => {
  const fb = installFakeBrowser({ granted: [ORIGIN] });
  fb.setStorageHook(FAIL_SESSION_RM);
  await send(fb, { cmd: "commit", expectedRev: 0, candidate: cand() });
  fb.setStorageHook(undefined);
  assert.ok(fb.session["assistantQuarantine"], "precondition: the failed rollback left a quarantine marker");
  const f = await send(fb, { cmd: "forget" });
  assert.equal(f.ok, true);
  assert.equal(fb.session["assistantQuarantine"], undefined);
  assert.deepEqual(Object.keys(fb.data).filter((k) => k.startsWith("assistantCred.")), []);
});

test("A10: the next successful commit lifts the quarantine", async () => {
  const fb = installFakeBrowser({ granted: [ORIGIN] });
  fb.setStorageHook(FAIL_SESSION_RM);
  await send(fb, { cmd: "commit", expectedRev: 0, candidate: cand() });
  fb.setStorageHook(undefined);
  const l = await loadSettingsResult();
  const r2 = await send(fb, { cmd: "commit", expectedRev: l.rev, candidate: cand("fixture-key-BBBB-not-real") });
  assert.equal(r2.ok, true);
  assert.equal(fb.session["assistantQuarantine"], undefined, "the marker is removed, not merely outranked");
  assert.equal(r2.load!.blocked, undefined);
});

// ------------------------------------------------- pending Save lifetime (S3, S9, A2, A3, A13)

test("S3: a Save whose pending request the owner no longer knows (restart) is told so accurately, and its grant is released", async () => {
  const fb = installFakeBrowser();
  await send(fb, { cmd: "begin", token: "t1", origin: ORIGIN });
  fb.granted.add(ORIGIN);
  fb.restartOwner();
  const s = await send(fb, { cmd: "commit", token: "t1", expectedRev: 0, candidate: cand(), acquired: [ORIGIN] });
  assert.equal(s.ok, false);
  assert.equal(s.code, "restarted", "not 'cancelled': nothing overtook this Save");
  assert.equal(fb.granted.size, 0, "the grant this attempt acquired is not leaked");
});

test("S3 (UI): the settings page says the extension restarted, not that another window changed the settings", async () => {
  const gate = latch();
  const a = await openSettingsPage({ requestResult: async () => (await gate.wait, true) });
  fillByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  a.doc.el("save").click();
  await flush();
  a.fb.restartOwner();
  gate.open();
  await flush(20);
  const status = a.doc.el("status").textContent;
  assert.match(status, /extension restarted/i);
  assert.doesNotMatch(status, /another place|somewhere else|other window/i);
  assert.equal(a.fb.data[SETTINGS], undefined, "nothing was saved");
});

test("S9: the pending-request lifetime applies at commit: 31 minutes after begin the Save is refused as expired and its grant released; 29 minutes is fine", async () => {
  for (const [minutes, ok] of [[29, true], [31, false]] as const) {
    const fb = installFakeBrowser();
    let offset = 0;
    await withClockAt(() => offset, async () => {
      await send(fb, { cmd: "begin", token: "t9", origin: ORIGIN });
      fb.granted.add(ORIGIN);
      offset = minutes * 60 * 1000;
      const s = await send(fb, { cmd: "commit", token: "t9", expectedRev: 0, candidate: cand(), acquired: [ORIGIN] });
      assert.equal(s.ok, ok, `${minutes} min: ${JSON.stringify([s.code, s.message])}`);
      if (!ok) {
        assert.equal(s.code, "expired");
        assert.equal(fb.granted.size, 0);
      }
    });
  }
});

test("A13: an aged-out pending request no longer protects its grant from reconcile", async () => {
  const fb = installFakeBrowser();
  let offset = 0;
  await withClockAt(() => offset, async () => {
    await send(fb, { cmd: "begin", token: "tA", origin: ORIGIN });
    fb.granted.add(ORIGIN);
    await send(fb, { cmd: "reconcile" });
    assert.ok(fb.granted.has(ORIGIN), "a live pending request keeps its grant");
    offset = 31 * 60 * 1000;
    await send(fb, { cmd: "reconcile" });
    assert.equal(fb.granted.has(ORIGIN), false, "after the lifetime it is just an unused grant and is revoked");
  });
});

test("A2: Forget cancels a pending Save: its late commit is refused as cancelled", async () => {
  const fb = installFakeBrowser();
  await send(fb, { cmd: "begin", token: "tF", origin: ORIGIN });
  fb.granted.add(ORIGIN);
  await send(fb, { cmd: "forget" });
  const rev = (await loadSettingsResult()).rev; // a page that reloaded after the Forget, so only the token can refuse it
  const s = await send(fb, { cmd: "commit", token: "tF", expectedRev: rev, candidate: cand(), acquired: [ORIGIN] });
  assert.equal(s.ok, false);
  assert.equal(s.code, "cancelled");
  assert.equal(fb.data[SETTINGS_KEY], undefined);
});

test("W2/A2: Disable cancels a pending Save even when nothing is enabled yet (the page is still waiting on the permission prompt)", async () => {
  const fb = installFakeBrowser();
  await send(fb, { cmd: "begin", token: "tD", origin: ORIGIN });
  fb.granted.add(ORIGIN);
  await send(fb, { cmd: "disable" });
  const s = await send(fb, { cmd: "commit", token: "tD", expectedRev: 0, candidate: cand(), acquired: [ORIGIN] });
  assert.equal(s.code, "cancelled");
  assert.equal(fb.data[SETTINGS_KEY], undefined, "the assistant was not enabled behind the Disable");
});

test("W2 (UI): Disable in another window while this Save waits on the permission prompt: the Save does not enable afterwards", async () => {
  const gate = latch();
  const a = await openSettingsPage({ requestResult: async () => (await gate.wait, true) });
  const b = await newSettingsContext();
  fillByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  a.doc.el("save").click();
  await flush();
  b.doc.el("enabled").checked = false;
  b.doc.el("enabled").dispatch("change");
  await flush();
  gate.open();
  await flush(20);
  assert.notEqual((a.fb.data[SETTINGS] as { enabled?: boolean } | undefined)?.enabled, true);
});

// ------------------------------------------------- the owner re-checks everything itself

test("W3: the owner re-checks that the host permission is still held at commit", async () => {
  const fb = installFakeBrowser();
  await send(fb, { cmd: "begin", token: "t8", origin: ORIGIN });
  // never granted (or revoked in about:addons while the form was open)
  const s = await send(fb, { cmd: "commit", token: "t8", expectedRev: 0, candidate: cand() });
  assert.equal(s.code, "permission-missing");
  assert.equal(fb.data[SETTINGS_KEY], undefined);
});

test("W3 (UI): a grant revoked between the request and the commit refuses the Save", async () => {
  const gate = latch();
  const a = await openSettingsPage({ requestResult: async () => (await gate.wait, true) });
  fillByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  a.fb.setMessageHook((m) => {
    if (m.cmd === "commit") a.fb.granted.clear();
  });
  a.doc.el("save").click();
  await flush();
  gate.open();
  await flush(20);
  assert.notEqual((a.fb.data[SETTINGS] as { enabled?: boolean } | undefined)?.enabled, true);
});

test("W5: consent is derived by the owner from the validated endpoint; a page-forged identity/locality/origin is ignored", async () => {
  const fb = installFakeBrowser({ granted: [ORIGIN] });
  const forged = {
    ...cand(),
    acknowledgedIdentity: identityOf("byok", GROQ),
    acknowledgedLocality: "unknown" as const,
    acknowledgedOrigin: GROQ_ORIGIN
  };
  const r = await send(fb, { cmd: "commit", expectedRev: 0, candidate: forged });
  assert.equal(r.ok, true, JSON.stringify(r));
  const s = fb.data[SETTINGS_KEY] as Record<string, unknown>;
  assert.equal(s["acknowledgedIdentity"], identityOf("byok", OPENAI));
  assert.equal(s["acknowledgedLocality"], "cloud");
  assert.equal(s["acknowledgedOrigin"], ORIGIN);
});

test("W5: an acknowledgement for an endpoint nobody validated is dropped, not stored", async () => {
  const fb = installFakeBrowser();
  const c = { ...cand(), enabled: false, provider: { id: "byok", model: "m", baseUrl: "https://evil.example/v1" }, acknowledgedIdentity: "x" };
  await send(fb, { cmd: "commit", expectedRev: 0, candidate: c });
  const s = fb.data[SETTINGS_KEY] as Record<string, unknown>;
  assert.equal(s["acknowledgedEgress"], false);
  assert.equal(s["acknowledgedIdentity"], undefined);
});

test("W6: acknowledgedEgress:false with an identity and locality present does not activate (the flag itself is checked)", async () => {
  const { parseSettings, getActiveProvider } = await import("../src/registry.js");
  const rec = {
    v: 3, rev: 1, enabled: true,
    provider: { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" },
    acknowledgedEgress: false,
    acknowledgedIdentity: identityOf("ollama", "http://localhost:11434"),
    acknowledgedLocality: "unknown",
    keyStorage: "session"
  };
  assert.equal(getActiveProvider(parseSettings(rec).settings), null);
  assert.ok(getActiveProvider(parseSettings({ ...rec, acknowledgedEgress: true }).settings), "control: the same record with the flag set is active");
});

// ------------------------------------------------- keep-set and ordering (A12, A14, A15, A25)

test("A12: a grant a page has just acquired for its pending Save survives another commit's cleanup", async () => {
  const fb = installFakeBrowser({ granted: [ORIGIN] });
  await send(fb, { cmd: "begin", token: "tG", origin: GROQ_ORIGIN });
  fb.granted.add(GROQ_ORIGIN);
  const r = await send(fb, { cmd: "commit", expectedRev: 0, candidate: cand() });
  assert.equal(r.ok, true);
  assert.ok(fb.granted.has(GROQ_ORIGIN), "the other window's pending grant was not swept away");
  assert.ok(fb.granted.has(ORIGIN));
});

test("A14: `begin` is registered on arrival, before a command already running decides what to revoke", async () => {
  const fb = installFakeBrowser({ granted: [ORIGIN] });
  const hold = latch();
  fb.setStorageHook(async (op) => {
    if (op.area === "local" && op.op === "set" && op.keys.includes(SETTINGS_KEY)) {
      fb.setStorageHook(undefined);
      await hold.wait;
    }
  });
  const running = send(fb, { cmd: "commit", expectedRev: 0, candidate: cand() });
  await flush();
  const began = send(fb, { cmd: "begin", token: "tB", origin: GROQ_ORIGIN }); // arrives while the commit is mid-flight
  fb.granted.add(GROQ_ORIGIN); // the page's prompt was answered meanwhile
  hold.open();
  assert.equal((await running).ok, true);
  await began;
  assert.ok(fb.granted.has(GROQ_ORIGIN), "the running commit's final cleanup knew about the pending request");
});

test("A25: releasing what a failed attempt acquired never drops an origin the CURRENT configuration needs", async () => {
  const fb = installFakeBrowser({ granted: [ORIGIN] });
  const ok = await send(fb, { cmd: "commit", expectedRev: 0, candidate: cand() });
  assert.equal(ok.ok, true);
  const stale = await send(fb, { cmd: "commit", expectedRev: 0, candidate: cand("fixture-key-BBBB-not-real"), acquired: [ORIGIN] });
  assert.equal(stale.code, "stale");
  assert.ok(fb.granted.has(ORIGIN), "the committed configuration still has its host access");
});

test("A15: Disable never overwrites a configuration that changed after it was read (revision enforced)", async () => {
  const fb = installFakeBrowser({ granted: [ORIGIN] });
  await send(fb, { cmd: "commit", expectedRev: 0, candidate: cand() });
  const newer = { ...(fb.data[SETTINGS_KEY] as Record<string, unknown>), rev: 50 };
  let configGets = 0;
  fb.setStorageHook((op) => {
    if (op.area === "local" && op.op === "get" && op.keys.includes(SETTINGS_KEY)) {
      configGets++;
      // Disable reads twice (two gets per read); the change lands after its own read, before its commit's.
      if (configGets === 3) {
        fb.data[SETTINGS_KEY] = newer;
        fb.data[REV_KEY] = 50;
      }
    }
  });
  const d = await send(fb, { cmd: "disable" });
  fb.setStorageHook(undefined);
  assert.notEqual((fb.data[SETTINGS_KEY] as { rev: number }).rev, 51, "Disable did not write a new record on top of the newer one");
  assert.equal(d.ok, false);
  assert.equal(d.code, "stale");
});
