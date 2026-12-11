// SPDX-License-Identifier: MPL-2.0
// Locality / consent and the port-CSP-permission contract (items 3 and 4,
// schedule 12). Locality is never "verified local": a local TRANSPORT does not
// prove local INFERENCE, so acknowledgement is required for cloud and unknown
// alike, and a previously given acknowledgement never carries across a change
// of destination or locality. One contract: normalised endpoint, the URL really
// requested, the optional host permission and the shipped CSP agree, or the
// configuration is refused BEFORE any permission prompt or write.
import test from "node:test";
import assert from "node:assert/strict";
import { openSettingsPage, readManifest, flush, newSidebarContext } from "./harness.js";
import { OPENAI, GROQ, KEY_A, SETTINGS, fillByok, saveByok, recordingFetch, ask, everything } from "./schedules.js";
import { checkEndpointContract, requestUrlFor, cspAllowsConnect, type ManifestLike } from "../src/contract.js";
import { classifyEndpoint, inferenceLocality, getActiveProvider, parseSettings, identityOf, REMOTE_PROVIDER_ORIGINS } from "../src/registry.js";
import { loadSettingsResult } from "../src/storage.js";
import { BringYourOwnKeyProvider } from "../src/providers/byok.js";
import { LocalOllamaProvider } from "../src/providers/ollama.js";

const manifest = readManifest() as unknown as ManifestLike;
const csp = String(manifest.content_security_policy);

test("locality matrix: no model or provider is ever classified as verified local", () => {
  const cases: Array<[string, string | undefined, string]> = [
    ["byok", "gpt-4o", "cloud"],
    ["byok", "llama3", "cloud"],
    ["ollama", "llama3", "unknown"],
    ["ollama", "qwen2.5:7b", "unknown"],
    ["ollama", "gpt-oss:120b-cloud", "cloud"],
    ["ollama", "kimi-k2:cloud", "cloud"],
    ["ollama", "llama3-Cloud", "cloud"],
    ["ollama", "my-alias", "unknown"], // an alias can point at a cloud model: the name cannot prove otherwise
    ["ollama", "", "unknown"],
    ["ollama", undefined, "unknown"]
  ];
  for (const [id, model, want] of cases) assert.equal(inferenceLocality(id, model), want, `${id}/${model}`);
  for (const [id, model] of cases) assert.notEqual(inferenceLocality(id, model), "local" as never);
});

test("every provider needs the acknowledgement; it is bound to destination AND locality", async () => {
  const consent = { acknowledgedEgress: true } as const;
  const base = { enabled: true, provider: { id: "ollama", model: "llama3", baseUrl: "http://localhost:11434" } };
  assert.equal(getActiveProvider(parseSettings({ v: 3, ...base, rev: 1 }).settings), null, "no ack: inactive");
  const ep = classifyEndpoint("ollama", "http://localhost:11434");
  assert.ok(ep.ok);
  const acked = { v: 3, rev: 1, ...base, ...consent, acknowledgedIdentity: ep.identity, acknowledgedLocality: "unknown" };
  assert.ok(getActiveProvider(parseSettings(acked).settings), "acknowledged for this destination and locality");
  // the same flag does not authorise a different locality ...
  const cloudModel = { ...acked, provider: { ...base.provider, model: "x-cloud" } };
  assert.equal(getActiveProvider(parseSettings(cloudModel).settings), null, "unknown -> cloud needs a new acknowledgement");
  // ... a different port ...
  const port = classifyEndpoint("ollama", "http://localhost:11435");
  assert.ok(port.ok);
  assert.notEqual(port.identity, ep.identity);
  assert.equal(getActiveProvider(parseSettings({ ...acked, provider: { ...base.provider, baseUrl: "http://localhost:11435" } }).settings), null);
  // ... a different host ...
  assert.equal(getActiveProvider(parseSettings({ ...acked, provider: { ...base.provider, baseUrl: "http://127.0.0.1:11434" } }).settings), null);
  // ... or a legacy acknowledgement with no binding at all
  assert.equal(getActiveProvider(parseSettings({ v: 3, rev: 1, ...base, ...consent }).settings), null);
});

test("an acknowledgement given for one destination is cleared when the person edits the address, and the Save is refused until it is given again", async () => {
  const { doc, fb } = await openSettingsPage();
  await saveByok(doc, { baseUrl: OPENAI, key: KEY_A });
  assert.equal(doc.el("ack-egress").checked, true);
  doc.el("base-url").value = GROQ;
  doc.el("base-url").dispatch("input");
  assert.equal(doc.el("ack-egress").checked, false, "the acknowledgement does not follow the address");
  doc.el("api-key").value = KEY_A;
  doc.el("api-key").dispatch("input");
  const before = fb.requests.length;
  doc.el("save").click();
  await flush();
  assert.equal(fb.requests.length, before, "no permission was requested without a fresh acknowledgement");
  assert.equal((await loadSettingsResult()).settings.provider?.baseUrl, OPENAI, "nothing was committed");
});

test("user-facing text does not claim verified locality or leak internal terms (en and es)", async () => {
  const { readPkgFile } = await import("./harness.js");
  for (const loc of ["en", "es"]) {
    const m = JSON.parse(readPkgFile(`_locales/${loc}/messages.json`)) as Record<string, { message: string }>;
    for (const k of ["settings_egress_unknown", "settings_ack_label_unknown", "status_on_unverified", "sb_provider_unverified", "sb_asking_unverified", "settings_local_note"]) {
      assert.ok(m[k], `${loc}:${k} exists`);
      assert.doesNotMatch(m[k]!.message, /verified local|100% local|runs entirely|private by default|only on your (device|computer)\.?$/i, `${loc}:${k}`);
      assert.doesNotMatch(m[k]!.message, /rev(ision)?\b|identity|credRev|quarantine|owner|token/i, `${loc}:${k} leaks internals`);
    }
  }
});

// ------------------------------------------------------------------- port contract
const accepted: Array<[string, string, string]> = [
  ["byok", "https://api.openai.com/v1", "https://api.openai.com/v1/chat/completions"],
  ["byok", "https://api.openai.com:443/v1/", "https://api.openai.com/v1/chat/completions"],
  ["byok", "https://api.groq.com/openai/v1", "https://api.groq.com/openai/v1/chat/completions"],
  ["ollama", "http://localhost:11434", "http://localhost:11434/api/chat"],
  ["ollama", "http://127.0.0.1:9999/", "http://127.0.0.1:9999/api/chat"],
  ["ollama", "http://localhost", "http://localhost/api/chat"]
];
test("accepted endpoints: normalised endpoint, request URL, optional permission and CSP form one contract, and the real request goes there", async () => {
  for (const [id, url, want] of accepted) {
    const c = checkEndpointContract(id, url, manifest);
    assert.ok(c.ok, `${id} ${url}: ${c.ok ? "" : c.message}`);
    assert.equal(c.requestUrl, want);
    assert.equal(requestUrlFor(id, c.url), want);
    assert.ok(cspAllowsConnect(csp, new URL(want)), `CSP allows ${want}`);
    assert.ok((manifest.optional_permissions ?? []).includes(c.origin), `manifest declares ${c.origin}`);
    // the URL the provider ACTUALLY requests
    const sent: Array<{ url: string; init: RequestInit }> = [];
    const f = (async (u: string, init: RequestInit) => { sent.push({ url: u, init }); return { ok: true, status: 200, body: { getReader: () => ({ async read() { return { done: true, value: undefined }; }, async cancel() {}, releaseLock() {} }) } }; }) as unknown as typeof fetch;
    const p = id === "byok" ? new BringYourOwnKeyProvider(c.url, "k", "m", f) : new LocalOllamaProvider("m", c.url, f);
    try { for await (const _ of p.complete({ messages: [] })) void _; } catch { /* an unterminated empty body is an interruption; irrelevant here */ }
    assert.ok(sent.length > 0);
    assert.equal(sent[0]!.url, want, "the contract's request URL is the one fetch received");
    assert.equal(sent[0]!.init.redirect, "error", "redirects are refused, so a credential cannot be replayed elsewhere");
  }
});

test("unsupported ports are refused by the classifier and the contract", () => {
  for (const url of ["https://api.openai.com:8443/v1", "https://api.openai.com:444/v1", "https://api.groq.com:80/v1", "http://api.openai.com/v1", "https://user:pw@api.openai.com/v1"]) {
    assert.equal(classifyEndpoint("byok", url).ok, false, url);
    assert.equal(checkEndpointContract("byok", url, manifest).ok, false, url);
  }
  // a look-alike host passes syntax but not the allowlist, so the contract (the gate used before any permission prompt) refuses it
  const evil = checkEndpointContract("byok", "https://api.openai.com.evil.test/v1", manifest);
  assert.ok(!evil.ok && evil.reason === "allowlist");
  const p = classifyEndpoint("byok", "https://api.openai.com:8443/v1");
  assert.ok(!p.ok && p.reason === "port");
});

test("the CSP is checked, not assumed: a manifest without the host (or with a port-less source for a ported URL) fails the contract", () => {
  const strip = (m: ManifestLike, host: string): ManifestLike => ({ ...m, content_security_policy: String(m.content_security_policy).replace(` https://${host}`, "") });
  const r = checkEndpointContract("byok", OPENAI, strip(manifest, "api.openai.com"));
  assert.ok(!r.ok && r.reason === "csp");
  const noPerm: ManifestLike = { ...manifest, optional_permissions: (manifest.optional_permissions ?? []).filter((p) => !p.includes("api.openai.com")) };
  const r2 = checkEndpointContract("byok", OPENAI, noPerm);
  assert.ok(!r2.ok && r2.reason === "permission");
  // a host-source with no port allows the default port only
  assert.equal(cspAllowsConnect("connect-src https://api.openai.com", new URL("https://api.openai.com:8443/v1/chat/completions")), false);
  assert.equal(cspAllowsConnect("connect-src https://api.openai.com", new URL("https://api.openai.com/v1/chat/completions")), true);
});

test("an unsupported port is rejected BEFORE any permission request or write", async () => {
  const { doc, fb } = await openSettingsPage();
  const writes = () => JSON.stringify([fb.data, fb.session]);
  const before = writes();
  fillByok(doc, { baseUrl: "https://api.openai.com:8443/v1", key: KEY_A });
  doc.el("save").click();
  await flush();
  assert.equal(fb.requests.length, 0, "permissions.request was never called");
  assert.equal(writes(), before, "nothing was written");
  assert.ok(!everything(fb).includes(KEY_A), "the key went nowhere");
  assert.match(doc.el("status").textContent, /port/i);
  const s = await newSidebarContext({ fetch: recordingFetch().fetch });
  assert.equal(s.doc.el("composer").hidden, true);
});

test("the shipped manifest opens no unrestricted host and every optional permission is in the provider allowlist or loopback", () => {
  const perms = manifest.optional_permissions ?? [];
  for (const p of perms) {
    assert.doesNotMatch(p, /^(\*|<all_urls>|https?:\/\/\*)/, p);
    assert.match(p, /^https?:\/\/[a-z0-9.-]+\/\*$/, p);
  }
  const remote = perms.filter((p) => p.startsWith("https://")).map((p) => p.replace("/*", "").replace(/$/, ""));
  assert.deepEqual([...remote].sort(), [...REMOTE_PROVIDER_ORIGINS].map((o) => o.replace("/*", "")).sort());
  assert.doesNotMatch(csp, /\*\./, "no wildcard host in the CSP");
  assert.doesNotMatch(csp, /unsafe-|https:(?!\/\/)|\shttps:\s|\sdata:|\sblob:/);
  for (const o of REMOTE_PROVIDER_ORIGINS) assert.ok(csp.includes(o.replace("/*", "")), `CSP names ${o}`);
  assert.deepEqual((manifest as { permissions?: string[] }).permissions, ["storage"]);
});

test("identity differs per provider id even for the same URL, and normalises scheme, host case, default port and trailing slashes", () => {
  assert.equal(identityOf("byok", "https://API.openai.com:443/v1//"), identityOf("byok", "https://api.openai.com/v1"));
  assert.notEqual(identityOf("byok", "http://localhost:11434"), identityOf("ollama", "http://localhost:11434"));
  assert.notEqual(identityOf("byok", "https://api.openai.com/v1"), identityOf("byok", "https://api.openai.com/v2"));
  assert.notEqual(identityOf("ollama", "http://localhost:11434"), identityOf("ollama", "http://localhost:11435"));
});
void SETTINGS; void ask; void flush;
